# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Connections that never outlive a failed open, or create the file they open."""

from __future__ import annotations

import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any


@contextmanager
def closed_on_failure(
    conn: sqlite3.Connection,
) -> Generator[sqlite3.Connection, None, None]:
    """Yield *conn*, closing it if anything inside raises.

    Whatever runs between a connect and the connection's hand-off (pragmas,
    a schema, a migration) can fail, and a connection dropped there holds its
    file open, and any write transaction its statements began, until the
    collector finds it. A failure always closes it here, its cause propagating.
    """
    try:
        yield conn
    except BaseException:
        conn.close()
        raise


def connect_existing(path: str, **kwargs: Any) -> sqlite3.Connection:
    """Open the database at *path* for reading and writing, never creating it.

    A plain connect creates an absent file, which would rebuild a lost state
    database that the next start must find absent (alert-delivery/v1
    *Destructive reset*). Only the runtime's start creates it. An empty file
    is refused too: a write here would make it look present.
    """
    if not database_present(path):
        raise sqlite3.OperationalError(f"no database at {path}")
    uri = f"{Path(path).absolute().as_uri()}?mode=rw"
    conn: sqlite3.Connection = sqlite3.connect(uri, uri=True, **kwargs)
    return conn


def database_present(path: str | Path) -> bool:
    """A database exists at *path*: a file with something in it.

    An empty file is what SQLite would build a database from, not one anything
    wrote, so it counts as absent (alert-delivery/v1 *Destructive reset*).
    """
    candidate = Path(path)
    return candidate.is_file() and candidate.stat().st_size > 0
