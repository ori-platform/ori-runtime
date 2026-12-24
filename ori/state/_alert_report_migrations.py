# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""alert-delivery/v1's tables: attempts and observations beside the outbox,
withholding tallies, the report queue apart from both, and app-notice/v1's
sealed records with the store epoch that names them."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

_SIDECARS = ("-journal", "-wal", "-shm")

#: One row when this database was created at a start while the evidence key
#: already existed: no key signs an alert report over it until the
#: re-commission act, which no contract names yet, clears it.
RESET_DDL = """
CREATE TABLE IF NOT EXISTS alert_report_reset (
    id INTEGER PRIMARY KEY CHECK (id = 1)
);
"""

ALERT_REPORT_DDL = (
    RESET_DDL
    + """
CREATE TABLE IF NOT EXISTS alert_attempts (
    attempt_seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_attempt_id TEXT    NOT NULL UNIQUE,
    alert_id            TEXT    NOT NULL,
    report_alert_id     TEXT    NOT NULL,
    notice              TEXT    NOT NULL,
    alert_class         TEXT,
    channel             TEXT    NOT NULL,
    attempted_at_ms     INTEGER NOT NULL,
    key_identity        TEXT,   -- the epoch; NULL until a key loads
    provider_message_id TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_alert_attempts_alert
    ON alert_attempts (alert_id, channel);

CREATE TABLE IF NOT EXISTS alert_observations (
    attempt_seq     INTEGER NOT NULL,
    observation_seq INTEGER NOT NULL,
    prior_outcome   TEXT,
    outcome         TEXT    NOT NULL,
    detail          TEXT,
    queued          INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (attempt_seq, observation_seq)
);

CREATE INDEX IF NOT EXISTS idx_alert_observations_unqueued
    ON alert_observations (queued, attempt_seq);

CREATE TABLE IF NOT EXISTS alert_withheld_tallies (
    key_identity TEXT    NOT NULL,
    channel      TEXT    NOT NULL,
    class        TEXT    NOT NULL,  -- '' for no class
    reason       TEXT    NOT NULL,
    month        TEXT    NOT NULL,
    count        INTEGER NOT NULL,
    signed_count INTEGER NOT NULL DEFAULT 0,
    acked_count  INTEGER NOT NULL DEFAULT 0,
    signed_at_ms INTEGER,
    PRIMARY KEY (key_identity, channel, class, reason, month)
);

CREATE TABLE IF NOT EXISTS alert_report_queue (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    identity        TEXT    NOT NULL UNIQUE,
    kind            TEXT    NOT NULL,   -- 'submission' | 'withheld_tally'
    notice          TEXT,               -- a submission's notice
    key_identity    TEXT,               -- the epoch; NULL until bound
    attempt_seq     INTEGER,
    observation_seq INTEGER,
    count           INTEGER,            -- a tally snapshot's count
    record          BLOB,               -- the signed bytes, written once
    digest          TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_attempt_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_alert_report_queue_digest
    ON alert_report_queue (digest);

CREATE TABLE IF NOT EXISTS alert_report_counters (
    name  TEXT    PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0
);

-- gateway-cloud-hop/v2 *Identity*: 128 random bits minted once, with this
-- store, whose reuse for another store would name two records alike.
CREATE TABLE IF NOT EXISTS record_store_epoch (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    epoch TEXT    NOT NULL
);
INSERT OR IGNORE INTO record_store_epoch (id, epoch)
    VALUES (1, lower(hex(randomblob(16))));

-- One row per `app` attempt. The record is sealed once and kept after its
-- handover ends, for the record relay. An attempt is `reported` only when it
-- was made while reports were signed at a `v` that names `app`.
CREATE TABLE IF NOT EXISTS app_notices (
    record_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id      TEXT    NOT NULL UNIQUE,
    attempt_seq   INTEGER NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL,
    record        BLOB    NOT NULL,
    reported      INTEGER NOT NULL DEFAULT 0,
    publications  INTEGER NOT NULL DEFAULT 0,
    ended         INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_app_notices_open
    ON app_notices (record_id) WHERE ended = 0;
"""
)


def migrate_alert_reports(conn: sqlite3.Connection) -> None:
    """Create the report tables, and give every outbox row its published id.

    The outbox's own id is a digest of the notice and its recipient, so it is
    never published; each row carries an opaque random one instead.
    """
    conn.executescript(ALERT_REPORT_DDL)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(alert_outbox)")}
    if "report_alert_id" not in columns:
        conn.execute("ALTER TABLE alert_outbox ADD COLUMN report_alert_id TEXT")
    if "alert_class" not in columns:
        conn.execute("ALTER TABLE alert_outbox ADD COLUMN alert_class TEXT")
    conn.execute(
        "UPDATE alert_outbox SET report_alert_id = lower(hex(randomblob(16)))"
        " WHERE report_alert_id IS NULL"
    )
    conn.commit()


def create_reset_database(db_path: str) -> None:
    """Create the absent database *db_path* holding only the reset record.

    It is built under a staging name and renamed into place once the record
    has committed, so no database exists at *db_path* without it. A start
    stopped before the rename, or a rename a power cut loses, leaves the
    database absent, and the next start detects the reset again.
    """
    staging = db_path + ".reset"
    for suffix in ("", *_SIDECARS):
        Path(staging + suffix).unlink(missing_ok=True)
    conn = sqlite3.connect(staging)
    try:
        conn.executescript(RESET_DDL)
        conn.execute("INSERT INTO alert_report_reset (id) VALUES (1)")
        conn.commit()
    finally:
        conn.close()
    os.chmod(staging, 0o600)
    # SQLite replays a WAL or hot journal it finds beside a database, so the
    # lost database's own would restore it over the record. The directory is
    # synced so no power cut keeps the rename but loses a removal.
    for suffix in _SIDECARS:
        Path(db_path + suffix).unlink(missing_ok=True)
    directory = os.open(Path(db_path).parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    os.replace(staging, db_path)
