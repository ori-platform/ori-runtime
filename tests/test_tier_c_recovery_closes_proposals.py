# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Recovery closes every open Tier C proposal before its new epoch is visible.

tier-c-approvers/v1: no old cutoff crosses identity recovery. Each open
proposal closes `approval_binding_changed` with its one safe-default intent in
recovery's own transaction; a refused recovery closes nothing, and a listener
still waiting on a closed proposal applies the safe default, never the action.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ori.reasoning import tier_c_admission as adm
from ori.security.approvers.registry import RegistryRefusedError
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.approvers_seed import seed_sms_approver
from tests.test_approver_registry_engine import Site
from tests.test_tier_c_governed_approval import (
    _dispatcher,
    _Operator,
    _propose,
    _settle,
)
from tests.waiting import wait_until

pytestmark = pytest.mark.asyncio


async def _open(store: StateStore, proposal_id: str, registry: Any) -> None:
    assert (
        await store.create_tier_c_proposal(
            registry=registry,
            proposal_id=proposal_id,
            device_id="edge-1",
            action="trip_relay",
            target="relay-gpio-26",
            zone_id=f"zone-{proposal_id}",
            outcome="open_protected_circuit",
            safe_default_action="log_to_dashboard",
            binding_digest="sha256:" + "b" * 64,
            authority_json="{}",
            created_at_ms=now_ms(),
            expires_at_ms=now_ms() + 300_000,
        )
        == "committed"
    )


async def _lose_registry(store: StateStore) -> None:
    def lose() -> None:
        assert store._conn is not None
        store._conn.execute("DELETE FROM approver_registry")
        store._conn.commit()

    await store._run_write(lose)


async def _recover(store: StateStore) -> None:
    site = Site(store)
    challenge = await site.issue("recover", None)
    await site.op("recover", {"challenge_id": challenge["challenge_id"]})


async def _intents(store: StateStore) -> dict[str, tuple[str, str]]:
    return {
        str(row["proposal_id"]): (str(row["action"]), str(row["outcome"]))
        for row in await store.get_tier_c_safe_default_intents()
    }


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def test_recovery_closes_every_open_proposal_with_its_safe_default(
    store: StateStore,
) -> None:
    seeded = await seed_sms_approver(store)
    await _open(store, "P1", seeded.registry)
    await _open(store, "P2", seeded.registry)
    await _open(store, "P3", seeded.registry)
    assert (
        await store.advance_tier_c_proposal(
            "P3", adm.REJECTED, from_states=(adm.PROPOSED,)
        )
        is True
    )
    await _lose_registry(store)
    await _recover(store)
    rows = {r["proposal_id"]: r for r in await store.get_tier_c_proposals()}
    for proposal_id in ("P1", "P2"):
        assert rows[proposal_id]["decision_state"] == adm.APPROVAL_BINDING_CHANGED
        assert rows[proposal_id]["state_reason"] == "identity_recovery"
        assert await store.get_tier_c_proposal_records(proposal_id) == [
            adm.PROPOSED,
            adm.APPROVAL_BINDING_CHANGED,
        ]
    assert rows["P3"]["decision_state"] == adm.REJECTED
    assert await _intents(store) == {
        "P1": ("log_to_dashboard", "pending"),
        "P2": ("log_to_dashboard", "pending"),
    }


async def test_a_refused_recovery_closes_nothing(store: StateStore) -> None:
    seeded = await seed_sms_approver(store)
    await _open(store, "P1", seeded.registry)
    await _lose_registry(store)
    site = Site(store)
    challenge = await site.issue("recover", None)
    site.now += 61_000  # past the challenge's 60-second window
    with pytest.raises(RegistryRefusedError, match="challenge_expired"):
        await site.op("recover", {"challenge_id": challenge["challenge_id"]})
    assert (await store.get_tier_c_proposal("P1") or {})[
        "decision_state"
    ] == adm.PROPOSED
    assert await _intents(store) == {}


async def test_a_waiting_listener_applies_the_safe_default_and_loses_nothing(
    tmp_path: Path,
) -> None:
    store = StateStore(db_path=str(tmp_path / "s.db"))
    await store.open()
    journal: list[str] = []
    try:
        operator = _Operator(reply=None)
        dispatcher = await _dispatcher(store, operator, journal)
        # The window runs on the dispatcher's clock, held until the recovery
        # has committed, and is long enough that its wall-clock backstop
        # cannot end the listener first on a loaded host.
        clock = {"now": 0.0}
        dispatcher._clock = lambda: clock["now"]  # type: ignore[method-assign]
        dispatch = asyncio.ensure_future(_propose(dispatcher, store, timeout=30))
        # The ask reads the enrolled approvers after the proposal commits, so
        # the registry is lost only once the ask has gone out.
        await wait_until(lambda: operator.proposals, what="the approval ask")
        await _lose_registry(store)
        await _recover(store)
        clock["now"] = float("inf")
        outcome = await dispatch
        await _settle(dispatcher)
        (row,) = await store.get_tier_c_proposals()
    finally:
        await store.close()
    assert row["decision_state"] == adm.APPROVAL_BINDING_CHANGED
    assert dispatcher.decision_records_lost() == 0
    assert not outcome.approved
    assert journal.count("act:log_to_dashboard") == 1
    assert "act:trip_relay" not in journal
