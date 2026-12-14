# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The Tier C approver registry's SQLite schema (tier-c-approvers/v1), and
the relayed LAN replies admitted against it (lan-app-api/v2).

Held apart from `_migrations.py` so the migrations stay within their size
ceiling; nothing here runs, it is the text the migrations execute.
"""

#: tier-c-approvers/v1: the approver registry. A missing header row is a
#: locked registry. Challenges, phone authorizations and pending phone
#: operations belong to the run that created them (`run_id`); every query is
#: scoped to the run, and other runs' rows are deleted when a run's registry
#: is prepared.
APPROVER_DDL = """
CREATE TABLE IF NOT EXISTS approver_registry (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    device_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    identity_epoch TEXT NOT NULL,
    revision INTEGER NOT NULL,
    last_external_revision INTEGER NOT NULL,
    last_external_document_sha256 TEXT,
    credential_sequence INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approver_credentials (
    credential_id TEXT PRIMARY KEY,
    approver_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    value TEXT NOT NULL,
    value_key TEXT NOT NULL UNIQUE,
    -- lan_ed25519 only: the RFC 8410 SubjectPublicKeyInfo DER SHA-256, hex.
    spki_sha256 TEXT,
    sequence INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approver_tombstones (
    kind TEXT NOT NULL CHECK (kind IN ('credential', 'approver', 'value')),
    name TEXT NOT NULL,
    approver_id TEXT,
    value TEXT,
    PRIMARY KEY (kind, name)
);
CREATE TABLE IF NOT EXISTS approver_challenges (
    challenge_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    canonical BLOB NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    credential_sequence_at_issue INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    code_sha256 TEXT,
    -- 1 when the runtime minted the candidate's approver ID.
    approver_minted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS approver_phone_authorizations (
    arrival INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    challenge_id TEXT NOT NULL,
    challenge_sha256 TEXT NOT NULL,
    authorizer_credential_id TEXT
);
CREATE TABLE IF NOT EXISTS approver_pending_phone (
    value TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    challenge_id TEXT NOT NULL UNIQUE,
    channel TEXT NOT NULL,
    candidate_json TEXT NOT NULL,
    code_sha256 TEXT,
    window_start_ms INTEGER NOT NULL,
    authorizer_credential_id TEXT NOT NULL,
    registry_revision INTEGER NOT NULL,
    identity_epoch TEXT NOT NULL,
    site_id TEXT NOT NULL,
    approver_minted INTEGER NOT NULL DEFAULT 0
);
-- Pending phone operations a recovery ended, so a late reply to one is told
-- its epoch changed rather than that nothing was pending.
CREATE TABLE IF NOT EXISTS approver_invalidated_phone (
    challenge_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    PRIMARY KEY (challenge_id, run_id)
);
-- lan-app-api/v2: relayed LAN replies, recorded before the broker is
-- acknowledged and decided only at admission. The key makes a republished
-- reply idempotent and refuses a used nonce carrying other bytes; rows go
-- when their proposal is no longer open.
CREATE TABLE IF NOT EXISTS lan_tier_c_replies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id TEXT NOT NULL,
    app_spki_b64 TEXT NOT NULL,
    client_nonce TEXT NOT NULL,
    reply_json TEXT NOT NULL,
    reply_sha256 TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    UNIQUE (proposal_id, app_spki_b64, client_nonce)
);
"""


#: The columns a proposal carries for admission: who may answer, fixed when it
#: opened (NULL when the registry could not be read then, and no reply but a
#: token can approve), and the credential that did.
TIER_C_ADMISSION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("cutoff_credential_sequence", "INTEGER"),
    ("cutoff_identity_epoch", "TEXT"),
    ("admitted_credential_id", "TEXT"),
    ("admitted_identity_epoch", "TEXT"),
    ("admitted_registry_revision", "INTEGER"),
)
