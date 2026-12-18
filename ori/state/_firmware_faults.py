# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Accepted firmware faults: their table, its bound, and the count of what the bound drops.

Each accepted fault is signed, fresh and verified, so a node that keeps faulting
needs no attacker to grow the store. Each device keeps its newest
``FAULT_EVENTS_KEPT_PER_DEVICE`` faults; an older one is deleted in the
transaction that records a newer one, and counted, so a loss is never silent.
Nothing reads a fault back after ingest except this count and audits of the
newest rows.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from ori.utils.time_utils import now_ms

#: Faults kept per device: enough for an audit of a long faulting run, small
#: enough that a fleet's worth stays a few megabytes.
FAULT_EVENTS_KEPT_PER_DEVICE = 1000

# A device's (boot_id, seq) restarts with a new key, so a fault is keyed under
# the key epoch it was verified against.
FIRMWARE_FAULT_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS firmware_fault_events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id         TEXT    NOT NULL,
    key_epoch_id      TEXT    NOT NULL DEFAULT '',
    boot_id           INTEGER NOT NULL,
    seq               INTEGER NOT NULL,
    grade             TEXT    NOT NULL,
    posture           TEXT    NOT NULL,
    capability_hash   TEXT    NOT NULL,
    code              TEXT    NOT NULL,
    subject           TEXT    NOT NULL DEFAULT '',
    detail            TEXT    NOT NULL DEFAULT '',
    device_uptime_ms  INTEGER NOT NULL,
    received_at_ms    INTEGER NOT NULL,
    fault_json        TEXT    NOT NULL,
    UNIQUE(device_id, key_epoch_id, boot_id, seq)
);
"""

# One row per device that has lost a fault to the bound.
FIRMWARE_FAULT_PRUNED_DDL = """
CREATE TABLE IF NOT EXISTS firmware_fault_pruned (
    device_id          TEXT    PRIMARY KEY,
    pruned             INTEGER NOT NULL DEFAULT 0,
    last_pruned_at_ms  INTEGER NOT NULL
);
"""


def record_fault(
    conn: sqlite3.Connection,
    device_id: str,
    key_epoch_id: str,
    boot_id: int,
    seq: int,
    fault: tuple[Any, ...],
) -> None:
    """Insert one accepted fault and hold its device to the bound, in the caller's transaction."""
    # Plain INSERT: the mark is strictly monotonic within an epoch, so a
    # collision is a defect and must refuse the advance.
    conn.execute(
        """
        INSERT INTO firmware_fault_events
            (device_id, key_epoch_id, boot_id, seq, grade, posture,
             capability_hash, code, subject, detail, device_uptime_ms,
             received_at_ms, fault_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (device_id, key_epoch_id, boot_id, seq, *fault),
    )
    # Newest by id: ids only rise, across key epochs and reboots alike.
    pruned = conn.execute(
        """
        DELETE FROM firmware_fault_events
        WHERE id IN (
            SELECT id FROM firmware_fault_events
            WHERE device_id = ?
            ORDER BY id DESC
            LIMIT -1 OFFSET ?
        )
        """,
        (device_id, FAULT_EVENTS_KEPT_PER_DEVICE),
    ).rowcount
    if pruned > 0:
        conn.execute(
            """
            INSERT INTO firmware_fault_pruned (device_id, pruned, last_pruned_at_ms)
            VALUES (?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                pruned            = pruned + excluded.pruned,
                last_pruned_at_ms = excluded.last_pruned_at_ms
            """,
            (device_id, pruned, now_ms()),
        )


def migrate_firmware_fault_events(conn: sqlite3.Connection) -> None:
    """Rebuild a pre-epoch fault table under the epoch key, every row and id kept."""
    columns = {
        row[1] for row in conn.execute("PRAGMA table_info(firmware_fault_events)")
    }
    if "key_epoch_id" in columns:
        return
    kept = (
        "id, device_id, boot_id, seq, grade, posture, capability_hash, code, "
        "subject, detail, device_uptime_ms, received_at_ms, fault_json"
    )
    conn.commit()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "ALTER TABLE firmware_fault_events RENAME TO _firmware_fault_events_unkeyed"
        )
        conn.execute(FIRMWARE_FAULT_EVENTS_DDL)
        conn.execute(
            f"INSERT INTO firmware_fault_events ({kept}, key_epoch_id) "
            f"SELECT {kept}, '' FROM _firmware_fault_events_unkeyed"
        )
        # AUTOINCREMENT never reissues an id the old table spent.
        spent = conn.execute(
            "SELECT seq FROM sqlite_sequence "
            "WHERE name = '_firmware_fault_events_unkeyed'"
        ).fetchone()
        if spent is not None:
            conn.execute(
                "DELETE FROM sqlite_sequence WHERE name = 'firmware_fault_events'"
            )
            conn.execute(
                "INSERT INTO sqlite_sequence (name, seq) "
                "VALUES ('firmware_fault_events', ?)",
                (int(spent[0]),),
            )
        conn.execute("DROP TABLE _firmware_fault_events_unkeyed")
        conn.commit()
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
