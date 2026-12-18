# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Accepted firmware faults are held to a per-device bound, and what it drops is counted."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ori.security.firmware.ingest import FirmwareTelemetryGate
from ori.state import _firmware_faults
from ori.state._firmware_faults import (
    FAULT_EVENTS_KEPT_PER_DEVICE,
    FIRMWARE_FAULT_EVENTS_DDL,
    FIRMWARE_FAULT_PRUNED_DDL,
    record_fault,
)
from ori.state.store import StateStore
from tests.firmware.test_telemetry import (
    SEALED_DEVICE,
    provision_and_approve,
    signed_fault_message,
)


def _fault(received_at_ms: int = 1) -> tuple[Any, ...]:
    return (
        "integrity",
        "sealed_flash",
        "hash",
        "command_rejected",
        "relay0",
        "replayed",
        925_000,
        received_at_ms,
        "{}",
    )


@pytest.fixture
def conn() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(FIRMWARE_FAULT_EVENTS_DDL + FIRMWARE_FAULT_PRUNED_DDL)
    return db


def _seqs(db: sqlite3.Connection, device_id: str) -> list[int]:
    rows = db.execute(
        "SELECT seq FROM firmware_fault_events WHERE device_id = ? ORDER BY id",
        (device_id,),
    )
    return [int(row[0]) for row in rows]


def _pruned(db: sqlite3.Connection) -> dict[str, int]:
    rows = db.execute("SELECT device_id, pruned FROM firmware_fault_pruned")
    return {str(row[0]): int(row[1]) for row in rows}


def test_a_device_keeps_its_newest_faults_and_counts_each_one_dropped(
    conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_firmware_faults, "FAULT_EVENTS_KEPT_PER_DEVICE", 3)
    for seq in range(1, 6):
        record_fault(conn, "node-a", "epoch-1", 41, seq, _fault())

    assert _seqs(conn, "node-a") == [3, 4, 5]
    assert _pruned(conn) == {"node-a": 2}


def test_the_bound_is_per_device(
    conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A faulting node never pushes another node's faults out."""
    monkeypatch.setattr(_firmware_faults, "FAULT_EVENTS_KEPT_PER_DEVICE", 2)
    record_fault(conn, "node-b", "epoch-1", 7, 1, _fault())
    for seq in range(1, 10):
        record_fault(conn, "node-a", "epoch-1", 41, seq, _fault())

    assert _seqs(conn, "node-b") == [1]
    assert _seqs(conn, "node-a") == [8, 9]
    assert _pruned(conn) == {"node-a": 7}


def test_newest_is_by_arrival_across_epochs_and_reboots(
    conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new key epoch restarts (boot_id, seq), so the order kept is arrival."""
    monkeypatch.setattr(_firmware_faults, "FAULT_EVENTS_KEPT_PER_DEVICE", 2)
    record_fault(conn, "node-a", "epoch-1", 41, 900, _fault())
    record_fault(conn, "node-a", "epoch-2", 1, 1, _fault())
    record_fault(conn, "node-a", "epoch-2", 1, 2, _fault())

    assert _seqs(conn, "node-a") == [1, 2]


def test_nothing_is_counted_while_a_device_is_within_the_bound(
    conn: sqlite3.Connection,
) -> None:
    for seq in range(1, 4):
        record_fault(conn, "node-a", "epoch-1", 41, seq, _fault())

    assert _seqs(conn, "node-a") == [1, 2, 3]
    assert _pruned(conn) == {}
    assert FAULT_EVENTS_KEPT_PER_DEVICE >= 100


async def test_an_ingested_fault_past_the_bound_drops_the_oldest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the real gate: the store stays bounded, and the store reports the loss."""
    monkeypatch.setattr(_firmware_faults, "FAULT_EVENTS_KEPT_PER_DEVICE", 2)
    store = StateStore(db_path=str(tmp_path / "state.db"))
    await store.open()
    try:
        gate = FirmwareTelemetryGate(store)
        await provision_and_approve(gate, "manifest_full_sealed")
        for seq in (130_486, 130_487, 130_488):
            verification = await gate.ingest_fault(
                signed_fault_message(seq=seq), received_at_ms=1
            )
            assert verification.accepted, verification.error_detail

        def kept(db: sqlite3.Connection) -> list[int]:
            return [
                int(r[0])
                for r in db.execute("SELECT seq FROM firmware_fault_events ORDER BY id")
            ]

        assert await store._run_read(kept) == [130_487, 130_488]
        assert await store.firmware_faults_pruned() == {SEALED_DEVICE: 1}
    finally:
        await store.close()


async def test_a_backlog_above_the_bound_is_pruned_and_counted_whole(
    tmp_path: Path,
) -> None:
    """A store from before the bound: the first new fault drops the whole
    backlog at once, and the count records every row, across a reopen."""
    path = tmp_path / "state.db"
    store = StateStore(db_path=str(path))
    await store.open()
    await store.close()

    backlog = FAULT_EVENTS_KEPT_PER_DEVICE + 500
    db = sqlite3.connect(path)
    try:
        db.executemany(
            """
            INSERT INTO firmware_fault_events
                (device_id, key_epoch_id, boot_id, seq, grade, posture,
                 capability_hash, code, subject, detail, device_uptime_ms,
                 received_at_ms, fault_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("node-a", "epoch-1", 41, seq, *_fault())
                for seq in range(1, backlog + 1)
            ],
        )
        record_fault(db, "node-b", "epoch-1", 7, 1, _fault())
        with db:
            record_fault(db, "node-a", "epoch-1", 41, backlog + 1, _fault())
    finally:
        db.close()

    store = StateStore(db_path=str(path))
    await store.open()
    try:

        def kept(conn: sqlite3.Connection) -> list[int]:
            rows = conn.execute(
                "SELECT seq FROM firmware_fault_events"
                " WHERE device_id = 'node-a' ORDER BY id"
            )
            return [int(r[0]) for r in rows]

        expected = list(range(backlog + 2 - FAULT_EVENTS_KEPT_PER_DEVICE, backlog + 2))
        assert await store._run_read(kept) == expected
        assert await store.firmware_faults_pruned() == {"node-a": 501}
    finally:
        await store.close()


async def test_an_existing_store_gains_the_loss_count_at_open(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    store = StateStore(db_path=str(path))
    await store.open()
    await store.close()
    db = sqlite3.connect(path)
    try:
        db.execute("DROP TABLE firmware_fault_pruned")
        db.commit()
    finally:
        db.close()

    store = StateStore(db_path=str(path))
    await store.open()
    try:
        assert await store.firmware_faults_pruned() == {}
    finally:
        await store.close()
