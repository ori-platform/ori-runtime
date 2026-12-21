# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The record's one writer. Only the runtime's start step may call it.

The commit point is one `rename` of a synced temporary file over the record,
inside the directory the held lock opened, followed by a sync of that
directory. A crash before the rename leaves the previous record; after it,
the new one. A temporary file a crash left behind holds nothing accepted, and
the next commit removes it. `tests/config_set/test_writer_boundary.py` holds
the caller set.
"""

from __future__ import annotations

import contextlib
import os
import secrets

from ori.config_set.lock import AcceptanceLock
from ori.config_set.record import RECORD_NAME, TEMPORARY, Record, encode


def commit_record(lock: AcceptanceLock, record: Record) -> None:
    """Replace the record under *lock* with *record*, durably."""
    fd = lock.directory_fd
    data = encode(record)
    for stale in os.listdir(fd):
        if TEMPORARY.match(stale):
            os.unlink(stale, dir_fd=fd)
    temporary = f".{RECORD_NAME}.{secrets.token_hex(8)}.tmp"
    out = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=fd,
    )
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(out, view) :]
            os.fsync(out)
        finally:
            os.close(out)
        os.replace(temporary, RECORD_NAME, src_dir_fd=fd, dst_dir_fd=fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary, dir_fd=fd)
        raise
    os.fsync(fd)
