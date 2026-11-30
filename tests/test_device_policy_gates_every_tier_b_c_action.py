# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""device-policy/v3: every Tier B and C action consults the policy, whatever it
drives, at dispatch and again before an approved action executes.

`relay.enabled` is site wiring: it withholds relay outcomes and nothing else.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any

import pytest

import ori.reasoning.tier_c_admission as adm
from ori.network.events import ActionTier, ReasoningResult
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.elevator import SkillContext
from ori.state.store import StateStore
from tests.host_tier_c_approver import install
from tests.test_late_refused_approval_record import PROPOSAL, _event, _harness
from tests.test_tier_c_governed_approval import (
    _dispatcher,
    _Operator,
    _propose,
    _settle,
    _states,
)
from tests.waiting import drained, wait_until

NON_RELAY = ("coap_command", "terminate_process", "reset_kernel_subsystem")


@pytest.fixture(autouse=True)
def _enrolled_host_approver(monkeypatch: pytest.MonkeyPatch) -> None:
    install(monkeypatch)


def _held() -> DevicePolicy:
    return DevicePolicy(
        tier="cloud",
        relay_b_enabled=True,
        relay_c_enabled=True,
        cloud_llm_enabled=True,
        valid_until=int(time.time()) + 600,
        policy_version=3,
        issued_at=int(time.time()) - 10,
        signature="ed25519:test",
    )


def _lapse(monkeypatch: pytest.MonkeyPatch) -> None:
    """The held policy's lease runs out: only the policy module's clock moves."""
    monkeypatch.setattr(
        "ori.policy.device_policy.time",
        SimpleNamespace(time=lambda: time.time() + 3600),
    )


class _Skill:
    name = "site-guard"
    version = "1.0.0"
    first_party = True
    config: dict[str, Any] = {}
    triggers: list[Any] = [{"name": "t"}]

    def __init__(self, action: str, tier: str) -> None:
        self.actions = {
            "available": [{"name": action, "tier": tier}],
            "defaults": {"t": [action]},
        }


async def _dispatch_b(dispatcher: ActionDispatcher, store: Any, action: str) -> Any:
    outcome = await dispatcher.dispatch(
        action=action,
        tier="B",
        context=SkillContext(
            skill=_Skill(action, "B"),
            event=_event(),
            state_store=store,
            trigger_name="t",
        ),
        result=ReasoningResult(
            text="", tier="rule", model="m", tokens_used=0, latency_ms=0
        ),
        safe_default_action="log_to_dashboard",
    )
    await drained(dispatcher)
    return outcome


def _recording(store: StateStore, ran: list[str], **config: Any) -> ActionDispatcher:
    dispatcher = ActionDispatcher(state_store=store, config=config)
    for name in (*NON_RELAY, "log_to_dashboard"):

        async def act(*_a: Any, _name: str = name, **_k: Any) -> bool:
            ran.append(_name)
            return True

        dispatcher.register_executor(name, act)
    return dispatcher


@pytest.mark.parametrize("action", NON_RELAY)
async def test_a_non_relay_tier_b_action_is_suppressed_without_a_policy(
    tmp_path: Any, action: str
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    ran: list[str] = []
    try:
        dispatcher = _recording(
            store, ran, relay_enabled=True, device_policy_enabled=True
        )
        await _dispatch_b(dispatcher, store, action)
        rows = await store.get_action_log(limit=20)
    finally:
        await store.close()
    assert ran == ["log_to_dashboard"]
    assert any(
        r["action_name"] == action
        and r["action_taken"] == "suppressed"
        and r["operator_response"] == "policy_suppression"
        for r in rows
    ), rows


@pytest.mark.parametrize("action", NON_RELAY)
async def test_a_non_relay_tier_b_action_runs_under_a_policy_with_the_relay_off(
    tmp_path: Any, action: str
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    ran: list[str] = []
    try:
        dispatcher = _recording(
            store, ran, relay_enabled=False, device_policy_enabled=True
        )
        dispatcher.update_policy(_held())
        await _dispatch_b(dispatcher, store, action)
    finally:
        await store.close()
    assert ran == [action]


def test_relay_enabled_still_withholds_a_relay_outcome_and_nothing_else() -> None:
    dispatcher = ActionDispatcher(config={"relay_enabled": False})
    for tier in (ActionTier.SOFT_PHYSICAL, ActionTier.HARD_PHYSICAL):
        assert dispatcher.permits_tier_b_c_action("trip_relay", tier) is False
        for action in NON_RELAY:
            assert dispatcher.permits_tier_b_c_action(action, tier) is True
    for tier in (ActionTier.INFORMATIONAL, ActionTier.SAFETY_CRITICAL):
        assert dispatcher.permits_tier_b_c_action("trip_relay", tier) is True


@pytest.mark.parametrize("tier", ["B", "C"])
async def test_a_lease_that_lapses_during_the_ask_refuses_the_approved_action(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, tier: str
) -> None:
    h = await _harness(tmp_path, device_policy_enabled=True)
    h.dispatcher.update_policy(_held())

    async def listen(**_k: Any) -> str:
        _lapse(monkeypatch)
        return f"YES-{PROPOSAL}"

    try:
        outcome = await h.run(listen, tier=tier)
        decisions = await h.decision_rows()
        actions = await h.action_rows()
    finally:
        await h.store.close()
    assert h.ran == []
    assert outcome.action_taken == "refused_policy"
    assert outcome.approved is True
    assert outcome.executed is False
    assert [r["action_taken"] for r in actions] == ["refused_policy"]
    assert [d["action_taken"] for d in decisions] == ["refused_policy"]


async def test_a_governed_proposal_whose_lease_lapses_is_not_admitted(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The admission snapshot covers the lease: same version, tier and flags,
    but expired, is a changed authority."""
    journal: list[str] = []
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    operator = _Operator(delay_s=0.05)
    try:
        dispatcher = await _dispatcher(store, operator, journal)
        dispatcher.update_policy(_held())
        task = asyncio.create_task(_propose(dispatcher, store))
        await wait_until(lambda: operator.proposals, what="operator.proposals")
        _lapse(monkeypatch)
        outcome = await asyncio.wait_for(task, 10)
        await _settle(dispatcher)
        states = await _states(store)
    finally:
        await store.close()
    assert "act:trip_relay" not in journal
    assert outcome.approved is False
    assert states == [(outcome.proposal_id, adm.APPROVAL_BINDING_CHANGED)]
