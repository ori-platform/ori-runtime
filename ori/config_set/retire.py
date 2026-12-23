# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Retire the configuration record of an identity being replaced.

evidence-exchange's identity replacement re-provisions the device under a new
`device_id` on the same installation. Under the acceptance lock this renames
`record.json` to its `retired_name`, kept for audit. A record directory that
then holds only retired records starts fresh for a new `device_id`, never for
a retired one (`start._retired_only`, `transitions._bound`). It is a local
operator act: a system installation's record is retired by root only, and no
remote or configuration route reaches it.
"""

from __future__ import annotations

import asyncio
import os

from ori.config_set.location import RecordLocation, service_uid
from ori.config_set.lock import DEFAULT_WAIT_S, AcceptanceLock, acquire
from ori.config_set.record import RECORD_NAME, Corrupt, Missing, retired_name


class RetireError(Exception):
    """The record cannot be retired; nothing was changed."""


async def retire_identity(
    location: RecordLocation, *, wait_s: float = DEFAULT_WAIT_S
) -> str:
    """Retire the installation's record and return the retired device_id.

    Raises `RetireError` when there is no readable record, or when a system
    installation's record is retired by anyone but root.
    """
    if location.service_user is not None and os.geteuid() != 0:
        raise RetireError("a system installation's record is retired by root only")
    async with acquire(
        location.directory, wait_s=wait_s, service_uid=service_uid(location)
    ) as lock:
        return await asyncio.to_thread(_retire_under, lock)


def _retire_under(lock: AcceptanceLock) -> str:
    read = lock.read()
    if isinstance(read, Missing):
        raise RetireError("there is no configuration record to retire")
    if isinstance(read, Corrupt):
        raise RetireError(f"the configuration record is refused: {read.reason}")
    fd = lock.directory_fd
    name = retired_name(read.device_id)
    try:
        # A link never replaces an existing file, so no retired record is lost.
        os.link(RECORD_NAME, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    except FileExistsError:
        if not _same_file(fd, name):
            raise RetireError(
                f"a retired record for device {read.device_id!r} already exists"
            ) from None
    os.unlink(RECORD_NAME, dir_fd=fd)
    os.fsync(fd)
    return read.device_id


def _same_file(fd: int, name: str) -> bool:
    """Whether *name* is the record itself: an earlier retire stopped after its link."""
    live = os.stat(RECORD_NAME, dir_fd=fd, follow_symlinks=False)
    retired = os.stat(name, dir_fd=fd, follow_symlinks=False)
    return (live.st_dev, live.st_ino) == (retired.st_dev, retired.st_ino)
