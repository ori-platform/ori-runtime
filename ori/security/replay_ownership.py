# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Ownership of the gateway replay store: one cache per database file.

The lock is named by the file's device and inode and taken with flock, so every
name that reaches the file reaches the same lock.
"""

from __future__ import annotations

import errno
import fcntl
import os
from typing import Any

from ori.utils.path_utils import shown


class ReplayStoreOwnedError(RuntimeError):
    """Another replay cache, in this process or another, owns this store."""


class ReplayStoreAccessError(OSError):
    """The store, or the lock beside it, cannot be opened: a storage fault,
    not another owner. The cache refuses until it can be."""


def own_replay_store(path: str) -> Any | None:
    """An exclusive, non-blocking lock owning the database at *path*.

    Ownership follows the database file, never the name it was given. The
    lock is named by the file's device and inode, in the file's directory, so
    every name that reaches that file - a symlink, a case variant on a
    case-insensitive filesystem, a second mount of the directory - reaches the
    same lock; a hard link, a second directory entry for the file, is refused.
    flock is per open file, so a second cache in this process is refused as
    surely as one in another. None only where no store can exist, a missing
    directory; any other failure to take ownership raises rather than becoming
    a second, independent receiver.
    """
    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        return None
    try:
        # Created here only if new, so the lock can be named by the file
        # itself. An existing store is never opened here: closing any
        # descriptor on it releases every POSIX lock this process holds on it,
        # SQLite's included (fcntl(2)).
        try:
            os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            effective = os.access in os.supports_effective_ids
            if not os.access(path, os.R_OK | os.W_OK, effective_ids=effective):
                raise PermissionError(
                    errno.EACCES, os.strerror(errno.EACCES), path
                ) from None
        identity = os.stat(path)
        lock_path = os.path.join(
            directory,
            f".ori-gateway-replay-{identity.st_dev}-{identity.st_ino}.lock",
        )
        lock = open(lock_path, "a+b")  # noqa: SIM115
    except OSError as exc:
        raise ReplayStoreAccessError(
            exc.errno, f"cannot open {shown(path)} to own it: {exc.strerror}"
        ) from exc
    try:
        if identity.st_nlink != 1:
            raise ReplayStoreOwnedError(
                f"gateway replay store {shown(path)} is hard-linked; ownership "
                "cannot be established"
            )
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            # The lock is the file at its path: one replaced while it was
            # being taken would be a lock nobody else is looking at.
            if os.fstat(lock.fileno()).st_ino != os.stat(lock_path).st_ino:
                raise OSError("lock file replaced while it was taken")
        except OSError as exc:
            raise ReplayStoreOwnedError(
                f"another gateway replay cache owns {shown(path)}"
            ) from exc
    except ReplayStoreOwnedError:
        lock.close()
        raise
    return lock
