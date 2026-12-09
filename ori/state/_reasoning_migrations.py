# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The reasoning and Tier C decision logs' in-place migrations."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

#: Adds a column to a table when it is missing: (conn, table, column, typedef).
AddColumn = Callable[[sqlite3.Connection, str, str, str], None]

_REASONING_LOG_COLUMNS = (
    ("device_id", "TEXT    NOT NULL DEFAULT ''"),
    ("model", "TEXT    NOT NULL DEFAULT ''"),
    ("tokens_used", "INTEGER NOT NULL DEFAULT 0"),
    ("latency_ms", "INTEGER NOT NULL DEFAULT 0"),
    ("proposed_action", "TEXT"),
    ("reasoning_status", "TEXT NOT NULL DEFAULT ''"),
    ("correlation_id", "TEXT NOT NULL DEFAULT ''"),
    ("reasoning_source", "TEXT NOT NULL DEFAULT ''"),
)

# A row written without a source (before the column, or by an earlier release
# after a rollback) takes the one its own tier and model record: a stub or a
# post-action fallback produced no explanation, and any other row is the text
# of the tier that ran. Runs at every open, so no such row is ever exported.
_SOURCE_FROM_TIER = """
    UPDATE reasoning_log SET reasoning_source = CASE
        WHEN model IN ('stub', 'post_action_fallback', 'post_action_skipped')
            THEN 'unavailable'
        WHEN tier_used = 'rule' THEN 'rule'
        WHEN tier_used = 'local_slm' THEN 'local_model'
        WHEN tier_used = 'gateway' THEN 'gateway_model'
        ELSE 'unavailable'
    END
    WHERE reasoning_source = ''
"""


def migrate_reasoning_records(conn: sqlite3.Connection, add_column: AddColumn) -> None:
    """Bring `reasoning_log` and `tier_c_decision_log` to this release's columns."""
    for column, typedef in _REASONING_LOG_COLUMNS:
        add_column(conn, "reasoning_log", column, typedef)
    conn.execute(_SOURCE_FROM_TIER)
    add_column(
        conn, "tier_c_decision_log", "requested_approval_timeout_seconds", "INTEGER"
    )
