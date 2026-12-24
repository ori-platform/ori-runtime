# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""An action is attested only by the identity that performed it.

evidence-exchange's identity replacement gives the device a new `device_id` and
keeps the state store, so the new identity starts over rows the retired one
wrote. The signed payload names no original device: signing one would claim the
act as the new identity's own.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from ori.network.events import ActionResult
from ori.runtime import OriRuntime
from ori.security.evidence.first_party import (
    FirstPartyEvidenceAttestor,
    ForeignIdentityError,
)
from ori.state.store import StateStore
from tests.test_tier_d_never_waits_on_evidence import (
    _build,
    _firmware_event,
    _settle,
    _Skill,
)

RETIRED = "energy-monitor-ikeja-01"
REPLACEMENT = "energy-monitor-ikeja-02"


@asynccontextmanager
async def _identity(
    tmp_path: Path, device_id: str
) -> AsyncGenerator[tuple[OriRuntime, StateStore, FirstPartyEvidenceAttestor], None]:
    """A runtime started as *device_id*: one state store shared by every identity,
    and an evidence chain and key of its own."""
    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    attestor = FirstPartyEvidenceAttestor(
        db_path=str(tmp_path / f"{device_id}.db"),
        key_path=str(tmp_path / f"{device_id}.key"),
        device_secret="install-secret-for-replacement-tests",
        device_id=device_id,
    )
    assert await attestor.start()
    runtime = OriRuntime(config_path=str(tmp_path / "ori.yaml"))
    runtime._state_store = store
    runtime._evidence_attestor = attestor
    runtime._config = SimpleNamespace(  # type: ignore[assignment]
        evidence=SimpleNamespace(enabled=True)
    )
    try:
        yield runtime, store, attestor
    finally:
        attestor.close()
        await store.close()


async def _tier_c_action(
    store: StateStore, device_id: str, status: str = "pending"
) -> int:
    """An approved Tier C action *device_id* performed and did not get signed."""
    proposal_id = uuid.uuid4().hex[:8].upper()
    row_id = await store.log_action_for_event(
        ActionResult(
            action_name="trip_relay",
            tier="C",
            executed=True,
            approved=True,
            action_taken="trip_relay",
            timestamp=1787000000000,
            proposal_id=proposal_id,
        ),
        trigger_name="overload",
        device_id=device_id,
        attestation_pending=True,
        authority_json=json.dumps(
            {"kind": "tier_c_approval", "proposal_id": proposal_id}
        ),
        record_key=uuid.uuid4().hex,
    )
    if status != "pending":
        await store.set_action_attestation(row_id, status=status)
    return row_id


def _chain(tmp_path: Path, device_id: str) -> list[int]:
    """The action_log ids *device_id*'s chain attests."""
    conn = sqlite3.connect(str(tmp_path / f"{device_id}.db"))
    try:
        rows = conn.execute("SELECT payload_json FROM evidence_chain ORDER BY seq")
        return [json.loads(row[0])["action_log_id"] for row in rows.fetchall()]
    finally:
        conn.close()


def _statuses(tmp_path: Path) -> dict[int, tuple[str, int | None]]:
    conn = sqlite3.connect(str(tmp_path / "state.db"))
    try:
        return {
            int(row[0]): (str(row[1]), row[2])
            for row in conn.execute(
                "SELECT id, attestation_status, attestation_seq FROM action_log"
            )
        }
    finally:
        conn.close()


@pytest.mark.parametrize("status", ["pending", "failed"])
async def test_a_replacement_identity_leaves_the_retired_ones_action_unattested(
    tmp_path: Path, status: str, caplog: pytest.LogCaptureFixture
) -> None:
    async with _identity(tmp_path, RETIRED) as (_, store, _attestor):
        theirs = await _tier_c_action(store, RETIRED, status)

    with caplog.at_level(logging.WARNING):
        async with _identity(tmp_path, REPLACEMENT) as (runtime, store, _attestor):
            ours = await _tier_c_action(store, REPLACEMENT)
            for _ in range(2):
                await runtime._reconcile_pending_attestations()
            health = await runtime._evidence_health()

    assert _chain(tmp_path, REPLACEMENT) == [ours]
    assert _statuses(tmp_path) == {theirs: (status, None), ours: ("reconciled", 1)}
    # Counted as unattested, in the counts health already carries.
    assert health["attestation_gap_count"] == 1
    assert health["status_counts"] == {status: 1, "reconciled": 1}
    assert "1 action(s) of another device identity" in caplog.text
    assert RETIRED not in caplog.text

    # The row was signable all along: the identity that performed it signs it.
    async with _identity(tmp_path, RETIRED) as (runtime, _store, _attestor):
        await runtime._reconcile_pending_attestations()
    assert _chain(tmp_path, RETIRED) == [theirs]


async def test_more_foreign_rows_than_one_pass_reads_do_not_starve_an_own_row(
    tmp_path: Path,
) -> None:
    async with _identity(tmp_path, REPLACEMENT) as (runtime, store, _attestor):
        first = await _tier_c_action(store, RETIRED)
        assert store._conn is not None
        names = [
            row[1]
            for row in store._conn.execute("PRAGMA table_info(action_log)")
            if row[1] not in ("id", "record_key")
        ]
        columns = ", ".join(names)
        store._conn.executemany(
            f"INSERT INTO action_log ({columns}, record_key)"
            f" SELECT {columns}, ? FROM action_log WHERE id = {first}",
            [(f"copy-{n}",) for n in range(600)],
        )
        store._conn.commit()
        ours = await _tier_c_action(store, REPLACEMENT)
        await runtime._reconcile_pending_attestations()
        summary = await store.get_attestation_summary()

    assert _chain(tmp_path, REPLACEMENT) == [ours]
    assert summary["attestation_gap_count"] == 601


@pytest.mark.parametrize(
    "recorded",
    ["", " ", f"{REPLACEMENT} ", REPLACEMENT.upper(), f"{REPLACEMENT}\x00"],
)
async def test_a_row_that_does_not_name_this_identity_exactly_is_never_signed(
    tmp_path: Path, recorded: str
) -> None:
    async with _identity(tmp_path, REPLACEMENT) as (runtime, store, _attestor):
        row_id = await _tier_c_action(store, recorded)
        await runtime._reconcile_pending_attestations()
        assert await store.count_foreign_actions_needing_attestation(REPLACEMENT) == 1
        assert await store.get_actions_needing_attestation("") == []
        health = await runtime._evidence_health()

    assert _chain(tmp_path, REPLACEMENT) == []
    assert _statuses(tmp_path) == {row_id: ("pending", None)}
    assert health["attestation_gap_count"] == 1


async def test_the_signer_refuses_a_foreign_row_the_query_let_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The signing boundary holds alone, and the pass goes on to its own rows."""
    async with _identity(tmp_path, REPLACEMENT) as (runtime, store, _attestor):
        theirs = await _tier_c_action(store, RETIRED)
        nobodys = await _tier_c_action(store, "")
        ours = await _tier_c_action(store, REPLACEMENT)
        read = store.get_actions_needing_attestation

        async def unfiltered(_device_id: str) -> list[dict[str, object]]:
            rows = [*await read(RETIRED), *await read(REPLACEMENT)]
            return [{**rows[0], "id": nobodys, "device_id": ""}, *rows]

        monkeypatch.setattr(store, "get_actions_needing_attestation", unfiltered)
        await runtime._reconcile_pending_attestations()

    assert _chain(tmp_path, REPLACEMENT) == [ours]
    assert _statuses(tmp_path) == {
        theirs: ("pending", None),
        nobodys: ("pending", None),
        ours: ("reconciled", 1),
    }


@pytest.mark.parametrize("recorded", [RETIRED, "", None, 7, b"x"])
@pytest.mark.parametrize("started", [True, False])
async def test_the_signer_refuses_both_kinds_of_foreign_record(
    tmp_path: Path, recorded: object, started: bool
) -> None:
    """Refused before availability is read, so it is never marked `failed`."""
    async with _identity(tmp_path, REPLACEMENT) as (_runtime, _store, attestor):
        if not started:
            attestor.close()
        for record in ({"id": 1, "device_id": recorded}, {"id": 1}):
            with pytest.raises(ForeignIdentityError):
                await attestor.attest_action(record, reconciled=True)
            with pytest.raises(ForeignIdentityError):
                await attestor.attest_tier_c_declined(record, late=True)
    assert _chain(tmp_path, REPLACEMENT) == []


async def test_the_query_leaves_a_foreign_row_out(tmp_path: Path) -> None:
    """The query holds alone too."""
    async with _identity(tmp_path, REPLACEMENT) as (_runtime, store, _attestor):
        await _tier_c_action(store, RETIRED)
        await _tier_c_action(store, "")
        ours = await _tier_c_action(store, REPLACEMENT)
        rows = await store.get_actions_needing_attestation(REPLACEMENT)
        foreign = await store.count_foreign_actions_needing_attestation(REPLACEMENT)
    assert [row["id"] for row in rows] == [ours]
    assert foreign == 2


@pytest.mark.parametrize("own", [True, False])
async def test_a_dispatched_act_is_signed_at_emission_only_under_its_own_identity(
    tmp_path: Path, own: bool
) -> None:
    """The act runs either way; only its attestation depends on the identity."""
    event = _firmware_event()
    assert event.reading is not None
    event.reading.metadata = {}  # a local reading: no firmware source to confirm
    event.device_id = REPLACEMENT if own else RETIRED
    async with _identity(tmp_path, REPLACEMENT) as (_runtime, store, attestor):
        coordinator, dispatcher, ran = _build(store, signer=attestor)
        coordinator.add_skill(_Skill("protector", "D", ["trip_relay"]))
        await coordinator.dispatch_event(event)
        await _settle(coordinator, dispatcher)
        assert ran["trip_relay"].is_set()
        summary = await store.get_attestation_summary()

    assert list(_statuses(tmp_path).values()) == [
        ("signed", 1) if own else ("pending", None)
    ]
    assert len(_chain(tmp_path, REPLACEMENT)) == int(own)
    assert summary["attestation_gap_count"] == int(not own)
