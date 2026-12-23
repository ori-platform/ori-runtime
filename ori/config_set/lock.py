# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The acceptance lock: one `flock` on the record directory.

The runtime's start and the installer's pre-check both hold it from reading
the record to the end of their decision, so neither decides over a record the
other is changing. Only `acquire` builds an `AcceptanceLock`, and the record's
writer takes one, so the record is only written by a holder of this lock, in
the directory the lock was taken on.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import os
import stat
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Final

from ori.config_set.record import ReadOutcome, open_directory, read_at
from ori.utils.path_utils import shown

DEFAULT_WAIT_S: Final = 10.0
_POLL_S: Final = 0.05
_TOKEN: Final = object()


class RecordLockError(Exception):
    """The record directory cannot be locked, or is not one only this account controls."""


class AcceptanceLock:
    """A held lock on an open record directory."""

    def __init__(self, token: object, directory: Path, fd: int) -> None:
        if token is not _TOKEN:
            raise TypeError("an AcceptanceLock is only built by acquire()")
        self.directory = directory
        self._fd = fd

    @property
    def directory_fd(self) -> int:
        return self._fd

    def read(self) -> ReadOutcome:
        """The record as it stands under this lock."""
        return read_at(self._fd)


def _open_controlled(directory: Path, service_uid: int | None) -> int:
    """Create the directory owner-only if absent, then open it and check who controls it.

    It must be owned by this account. Running as root, a directory owned by
    *service_uid*, the installation's service account, is accepted too; no
    other owner ever is. A directory root has just created is handed to
    *service_uid* through its no-follow descriptor, once that descriptor shows
    the directory root created: root's own, mode 0700.
    """
    euid = os.geteuid()
    service = service_uid if euid == 0 else None
    created = False
    with contextlib.suppress(FileExistsError):
        os.makedirs(directory.parent, mode=0o700, exist_ok=True)
        os.mkdir(directory, 0o700)
        created = True
    try:
        fd = open_directory(directory)
    except OSError as exc:
        raise RecordLockError(
            f"the record directory {shown(directory)} cannot be opened as a "
            f"directory: {os.strerror(exc.errno or 0)}"
        ) from None
    try:
        info = os.fstat(fd)
        if created and service is not None:
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != euid
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise RecordLockError(
                    f"the record directory {shown(directory)} changed while it "
                    "was being created"
                )
            os.fchown(fd, service, -1)
            info = os.fstat(fd)
        if info.st_uid not in {euid, service} or stat.S_IMODE(info.st_mode) & 0o022:
            raise RecordLockError(
                f"the record directory {shown(directory)} is not owned by this "
                "account, or others may write to it"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.asynccontextmanager
async def acquire(
    directory: Path,
    *,
    wait_s: float = DEFAULT_WAIT_S,
    service_uid: int | None = None,
) -> AsyncGenerator[AcceptanceLock, None]:
    """Hold the acceptance lock on *directory*, waiting at most *wait_s*.

    *service_uid* matters only to root: see `_open_controlled`.
    """
    fd = await asyncio.to_thread(_open_controlled, directory, service_uid)
    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if loop.time() >= deadline:
                    raise RecordLockError(
                        f"the record directory {shown(directory)} stayed locked "
                        f"for {wait_s:g} s: another acceptance is in progress"
                    ) from None
                await asyncio.sleep(_POLL_S)
            except OSError as exc:
                raise RecordLockError(
                    f"the record directory {shown(directory)} cannot be locked: "
                    f"{os.strerror(exc.errno or 0)}"
                ) from None
        yield AcceptanceLock(_TOKEN, directory, fd)
    finally:
        os.close(fd)
