# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The device policy cache's schema, which holds device-policy/v4's version floor.

A row is a payload applied for one recipient, a (site_id, device_id) pair. The
floor for a pair is the highest `policy_version` among its rows, so rows are
never removed and their key columns never change: the triggers refuse both,
including the row a REPLACE conflict would delete, which fires no delete trigger.
"""

import sqlite3

DEVICE_POLICY_CACHE_DDL = """
CREATE TABLE IF NOT EXISTS device_policy_cache (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id           TEXT    NOT NULL,
    device_id         TEXT    NOT NULL,
    policy_version    INTEGER NOT NULL CHECK (typeof(policy_version) = 'integer'),
    tier              TEXT    NOT NULL,
    relay_b_enabled   INTEGER NOT NULL,
    relay_c_enabled   INTEGER NOT NULL,
    cloud_llm_enabled INTEGER NOT NULL,
    valid_until       INTEGER NOT NULL,
    issued_at         INTEGER NOT NULL,
    signature         TEXT    NOT NULL,
    raw_payload       TEXT    NOT NULL,
    cached_at         INTEGER NOT NULL,
    UNIQUE (site_id, device_id, policy_version)
);

CREATE TRIGGER IF NOT EXISTS device_policy_cache_no_delete
BEFORE DELETE ON device_policy_cache
BEGIN
    SELECT RAISE(ABORT, 'device_policy_cache rows hold the version floor and are never removed');
END;

CREATE TRIGGER IF NOT EXISTS device_policy_cache_key_immutable
BEFORE UPDATE ON device_policy_cache
WHEN NEW.id IS NOT OLD.id
  OR NEW.site_id IS NOT OLD.site_id
  OR NEW.device_id IS NOT OLD.device_id
  OR NEW.policy_version IS NOT OLD.policy_version
BEGIN
    SELECT RAISE(ABORT, 'a device_policy_cache row keeps its recipient and version');
END;

CREATE TRIGGER IF NOT EXISTS device_policy_cache_no_id_reuse
BEFORE INSERT ON device_policy_cache
WHEN EXISTS (SELECT 1 FROM device_policy_cache WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'a device_policy_cache row is never replaced by id');
END;
"""


def migrate_device_policy_cache(conn: sqlite3.Connection) -> None:
    """Create the cache; a table from before v4 is replaced, not converted.

    Its rows name no recipient, and a policy applied under v3 sets no floor,
    so there is nothing in them v4 may keep.
    """
    columns = {row[1] for row in conn.execute("PRAGMA table_info(device_policy_cache)")}
    if columns and "site_id" not in columns:
        conn.execute("DROP TABLE device_policy_cache")
    conn.executescript(DEVICE_POLICY_CACHE_DDL)


class DevicePolicyFloorError(Exception):
    """The floor refuses a write: `below_floor`, or `floor_unavailable` when corrupt."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


def floor_sync(conn: sqlite3.Connection, site_id: str, device_id: str) -> int | None:
    row = conn.execute(
        """
        SELECT MAX(policy_version) AS floor,
               SUM(typeof(policy_version) != 'integer') AS corrupt
        FROM device_policy_cache
        WHERE site_id = ? AND device_id = ?
        """,
        (site_id, device_id),
    ).fetchone()
    if row["corrupt"]:
        raise DevicePolicyFloorError(
            "floor_unavailable", "a device_policy_cache version is not an integer"
        )
    return None if row["floor"] is None else int(row["floor"])
