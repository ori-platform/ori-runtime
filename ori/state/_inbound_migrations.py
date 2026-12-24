# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The inbound message table: each row carries the phone ingress that wrote it."""

from __future__ import annotations

import sqlite3

from ori.security.approvers.forms import PhoneIngress

_INGRESS_CHECK = "CHECK (ingress IN ({}))".format(
    ", ".join(f"'{value.value}'" for value in PhoneIngress)
)
# The same on a fresh store and a migrated one: a release from before the
# column, rolled back onto either, still stores its replies, as the webhook's.
_INGRESS_COLUMN = (
    f"ingress TEXT NOT NULL DEFAULT '{PhoneIngress.WEBHOOK.value}' {_INGRESS_CHECK}"
)

_COLUMNS = f"""(
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    channel             TEXT    NOT NULL,
    from_number         TEXT    NOT NULL,
    message             TEXT    NOT NULL,
    received_at         INTEGER NOT NULL,
    consumed_at         INTEGER,
    {_INGRESS_COLUMN}
)"""

INBOUND_DDL = f"""
CREATE TABLE IF NOT EXISTS inbound_messages {_COLUMNS};

CREATE INDEX IF NOT EXISTS idx_inbound_lookup
    ON inbound_messages (channel, from_number, received_at, consumed_at);

CREATE INDEX IF NOT EXISTS idx_inbound_age
    ON inbound_messages (channel, received_at);
"""

# The second refuses a write onto an existing row, which INSERT OR REPLACE
# would otherwise make without an UPDATE.
_INGRESS_FIXED = """
CREATE TRIGGER IF NOT EXISTS inbound_messages_ingress_fixed
BEFORE UPDATE OF ingress ON inbound_messages
BEGIN
    SELECT RAISE(ABORT, 'inbound_messages.ingress is fixed at write');
END;

CREATE TRIGGER IF NOT EXISTS inbound_messages_row_not_replaced
BEFORE INSERT ON inbound_messages
WHEN EXISTS (SELECT 1 FROM inbound_messages WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'inbound_messages.ingress is fixed at write');
END;
"""


def migrate_inbound_messages(conn: sqlite3.Connection) -> None:
    """Create the table, or bring an earlier one to this column and its values.

    A row written before the column is marked as the webhook's, the only SMS
    ingress that wrote one then. An earlier run wrote it, so it answers no
    ask: every listener reads only what arrived after its own ask opened.
    """
    conn.executescript(INBOUND_DDL)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(inbound_messages)")}
    if "ingress" not in columns:
        conn.execute(f"ALTER TABLE inbound_messages ADD COLUMN {_INGRESS_COLUMN}")
    elif not _admits_every_ingress(conn):
        _rebuild(conn)
    conn.executescript(_INGRESS_FIXED)


def _admits_every_ingress(conn: sqlite3.Connection) -> bool:
    (sql,) = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'inbound_messages'"
    ).fetchone()
    return all(f"'{value.value}'" in sql for value in PhoneIngress)


def _rebuild(conn: sqlite3.Connection) -> None:
    """Copy every row into a table with this CHECK, which SQLite cannot alter."""
    if conn.in_transaction:
        conn.commit()
    names = "id, channel, from_number, message, received_at, consumed_at, ingress"
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DROP TABLE IF EXISTS inbound_messages_rebuilt")
        conn.execute(f"CREATE TABLE inbound_messages_rebuilt {_COLUMNS}")
        conn.execute(
            f"INSERT INTO inbound_messages_rebuilt ({names})"
            f" SELECT {names} FROM inbound_messages"
        )
        conn.execute("DROP TABLE inbound_messages")
        conn.execute("ALTER TABLE inbound_messages_rebuilt RENAME TO inbound_messages")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    conn.executescript(INBOUND_DDL)
