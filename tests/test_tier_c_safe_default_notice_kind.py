# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A Tier C safe default's notice is protection_degraded unless it was rejected.

alert-delivery/v3 *Notices*: the rule holds whatever closure applied the safe
default, a closure with no proposal row included. Each case runs the real
dispatcher against a real store and reads the kind the alert executors give
the context the safe default ran under.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.network.events import ActionResult, ReasoningResult
from ori.reasoning import tier_c_admission as adm
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_recovery_context import recovery_context
from ori.reasoning.tier_c_safe_default_notice import (
    proposal_rejected,
    run_safe_default,
)
from ori.runtime._alert_text import resolve_notice_kind
from ori.state.store import StateStore
from tests.host_tier_c_approver import install
from tests.targets import FixedTarget
from tests.test_tier_c_governed_approval import (
    _dispatcher,
    _event,
    _facts,
    _HostSkill,
    _Operator,
    _propose,
    _settle,
    _states,
)
from tests.waiting import wait_until

pytestmark = pytest.mark.asyncio

DEGRADED = "protection_degraded"
OPTIONAL = "optional"


def _watch(dispatcher: ActionDispatcher) -> list[str]:
    """The notice kind of each context the safe default ran under."""
    kinds: list[str] = []

    async def safe_default(_action: str, ctx: SkillContext) -> bool:
        kinds.append(resolve_notice_kind(ctx))
        return True

    dispatcher.register_executor("log_to_dashboard", safe_default)
    return kinds


async def _governed(
    tmp_path: Path,
    operator: _Operator,
    *,
    timeout: int = 30,
    prepare: Callable[[ActionDispatcher, StateStore], None] | None = None,
) -> tuple[list[str], list[tuple[str, str]]]:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, operator, [])
        kinds = _watch(dispatcher)
        if prepare is not None:
            prepare(dispatcher, store)
        await asyncio.wait_for(_propose(dispatcher, store, timeout=timeout), 15)
        await _settle(dispatcher)
        return kinds, await _states(store)
    finally:
        await store.close()


async def test_a_rejection_s_notice_is_optional(tmp_path: Path) -> None:
    kinds, states = await _governed(tmp_path, _Operator(reply="NO"))
    assert [state for _, state in states] == [adm.REJECTED]
    assert kinds == [OPTIONAL]


async def test_an_expiry_s_notice_is_protection_degraded(tmp_path: Path) -> None:
    kinds, states = await _governed(tmp_path, _Operator(reply=None), timeout=1)
    assert [state for _, state in states] == [adm.PROPOSAL_EXPIRED]
    assert kinds == [DEGRADED]


async def test_a_changed_binding_s_notice_is_protection_degraded(
    tmp_path: Path,
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    operator = _Operator(delay_s=0.05)
    try:
        dispatcher = await _dispatcher(store, operator, [])
        kinds = _watch(dispatcher)
        task = asyncio.create_task(_propose(dispatcher, store))
        await wait_until(lambda: operator.proposals, what="operator.proposals")
        dispatcher.facts_holder["facts"] = _facts(binding="sha256:" + "c" * 64)  # type: ignore[attr-defined]
        await asyncio.wait_for(task, 10)
        await _settle(dispatcher)
        states = await _states(store)
    finally:
        await store.close()
    assert [state for _, state in states] == [adm.APPROVAL_BINDING_CHANGED]
    assert kinds == [DEGRADED]


@pytest.mark.parametrize("refusal", ["uncommissioned", "not_committed"])
async def test_a_closure_with_no_proposal_row_is_protection_degraded(
    tmp_path: Path, refusal: str
) -> None:
    def prepare(dispatcher: ActionDispatcher, store: StateStore) -> None:
        if refusal == "uncommissioned":
            dispatcher.facts_holder["facts"] = None  # type: ignore[attr-defined]
            return

        async def refuse(**_kwargs: object) -> str:
            raise sqlite3.OperationalError("disk I/O error")

        store.create_tier_c_proposal = refuse  # type: ignore[method-assign]

    kinds, states = await _governed(tmp_path, _Operator(), prepare=prepare)
    assert states == []
    assert kinds == [DEGRADED]


class _TierBSkill(_HostSkill):
    triggers = [{"name": "t", "requires_approval": True}]
    actions = {
        "available": [{"name": "coap_command", "tier": "B"}],
        "defaults": {"t": ["coap_command"]},
    }


async def _host(
    store: StateStore,
    operator: _Operator,
    action: str,
    tier: str,
    prepare: Callable[[ActionDispatcher], None] | None = None,
) -> list[str]:
    """Dispatch *action* at *tier* through the host-state approval workflow."""
    dispatcher = ActionDispatcher(
        state_store=store,
        alert_sender=operator,
        config={"operator_contact": "+2348000000000"},
    )
    kinds = _watch(dispatcher)
    if prepare is not None:
        prepare(dispatcher)

    async def act(*_args: object, **_kwargs: object) -> bool:
        return True

    dispatcher.register_executor(action, act)
    dispatcher.register_resource_resolver(
        action, lambda _context: FixedTarget(resource={"target": "pid:4242"})
    )
    await asyncio.wait_for(
        dispatcher.dispatch(
            action=action,
            tier=tier,
            context=SkillContext(
                skill=_TierBSkill() if tier == "B" else _HostSkill(),
                event=_event(),
                state_store=store,
                trigger_name="t",
            ),
            result=ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            approval_timeout=1,
        ),
        15,
    )
    await _settle(dispatcher)
    return kinds


@pytest.mark.parametrize(
    ("reply", "admitted", "expected"),
    [
        ("NO", True, OPTIONAL),
        (None, True, DEGRADED),
        # A yes refused before admission rejected nothing.
        ("YES", False, DEGRADED),
    ],
)
async def test_the_host_workflow_follows_its_own_decision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reply: str | None,
    admitted: bool,
    expected: str,
) -> None:
    install(monkeypatch)
    if not admitted:

        async def refused(*_args: object, **_kwargs: object) -> bool:
            return False

        monkeypatch.setattr(
            "ori.reasoning.action_dispatcher._dispatcher.may_approve", refused
        )
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        kinds = await _host(store, _Operator(reply=reply), "terminate_process", "C")
    finally:
        await store.close()
    assert kinds == [expected]


async def test_a_tier_b_ask_s_safe_default_notice_stays_optional(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """alert-delivery/v3 names only a Tier C proposal's safe default."""
    install(monkeypatch)
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        kinds = await _host(store, _Operator(reply=None), "coap_command", "B")
    finally:
        await store.close()
    assert kinds == [OPTIONAL]


class _Unreadable:
    async def get_tier_c_proposal(self, _proposal_id: str) -> dict[str, Any]:
        raise sqlite3.OperationalError("disk I/O error")


async def test_a_decision_that_cannot_be_read_leaves_the_notice_mandatory() -> None:
    assert await proposal_rejected(_Unreadable(), "P1") is False
    assert await proposal_rejected(None, "P1") is False


async def test_a_recovered_context_keeps_its_delivery_when_marked() -> None:
    from ori.actions.alert_delivery import NoticeDelivery
    from ori.reasoning.tier_c_recovery_context import notice_delivery

    seen: list[Any] = []

    class _Dispatcher:
        async def _execute_immediately(
            self, action: str, tier: str, context: SkillContext
        ) -> ActionResult:
            del action, tier
            seen.append(context)
            return ActionResult(
                action_name="alert_sms",
                tier="A",
                executed=True,
                approved=None,
                action_taken="alert_sms",
                timestamp=1,
                operator_response=None,
            )

    recovered = recovery_context(
        None,
        {"proposal_id": "P1", "trigger_name": "t", "created_at_ms": 5},
        "tier_c.recovery",
        delivery=NoticeDelivery.QUEUE_ONLY,
    )
    await run_safe_default(_Dispatcher(), "alert_sms", recovered)
    (ctx,) = seen
    assert resolve_notice_kind(ctx) == DEGRADED
    assert notice_delivery(ctx) is NoticeDelivery.QUEUE_ONLY
    assert ctx.event is recovered.event and ctx.trigger_name == "t"


@pytest.mark.parametrize("refusal", ["recovery_failed", "policy"])
async def test_a_refusal_inside_the_governed_workflow_is_protection_degraded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusal: str
) -> None:
    """Each layer refuses on its own; called past dispatch, its notice is mandatory."""
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _Operator(), [])
        kinds = _watch(dispatcher)
        if refusal == "recovery_failed":
            dispatcher._tier_c_recovery_failed = "store unreadable"
        else:
            monkeypatch.setattr(
                dispatcher, "permits_tier_b_c_action", lambda *_args: False
            )
        outcome = await dispatcher._governed_approval_workflow(
            "trip_relay",
            SkillContext(
                skill=_HostSkill(), event=_event(), state_store=store, trigger_name="t"
            ),
            ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            "log_to_dashboard",
            30,
            None,
        )
        await _settle(dispatcher)
        rows = await store.get_tier_c_proposals()
    finally:
        await store.close()
    assert outcome.approved is None and rows == []
    assert kinds == [DEGRADED]


async def test_a_tier_c_act_the_policy_suppresses_at_dispatch_is_degraded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def prepare(dispatcher: ActionDispatcher, _store: StateStore) -> None:
        monkeypatch.setattr(dispatcher, "permits_tier_b_c_action", lambda *_a: False)

    kinds, states = await _governed(tmp_path, _Operator(), prepare=prepare)
    assert states == []
    assert kinds == [DEGRADED]


@pytest.mark.parametrize(
    ("readable", "expected"), [(True, OPTIONAL), (False, DEGRADED)]
)
async def test_a_rejection_s_safe_default_resumed_at_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, readable: bool, expected: str
) -> None:
    """The rejection's intent stores no reason: the kind comes from the row."""
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        first = await _dispatcher(store, _Operator(reply="NO"), [])
        _watch(first)

        async def lost(*_args: object) -> None:
            raise sqlite3.OperationalError("disk I/O error")

        with monkeypatch.context() as patch:
            patch.setattr(store, "mark_tier_c_safe_default_intent", lost)
            await asyncio.wait_for(_propose(first, store), 15)
            await _settle(first)
        assert [state for _, state in await _states(store)] == [adm.REJECTED]
        (intent,) = await store.get_tier_c_safe_default_intents()
        assert intent["outcome"] == "pending"

        if not readable:

            async def unreadable(_proposal_id: str) -> None:
                raise sqlite3.OperationalError("disk I/O error")

            monkeypatch.setattr(store, "get_tier_c_proposal", unreadable)
        second = await _dispatcher(store, _Operator(), [])
        kinds = _watch(second)
        await second.recover_tier_c_at_start(store)
        await _settle(second)
    finally:
        await store.close()
    assert kinds == [expected]


def _ask_fails(dispatcher: ActionDispatcher) -> None:
    dispatcher._ask_operator = AsyncMock(side_effect=RuntimeError("injected"))  # type: ignore[method-assign]


def _policy_refuses(dispatcher: ActionDispatcher) -> None:
    dispatcher.permits_tier_b_c_action = lambda *_a: False  # type: ignore[method-assign]


@pytest.mark.parametrize("route", ["approval_error", "policy"])
@pytest.mark.parametrize(
    ("action", "tier", "expected"),
    [("terminate_process", "C", DEGRADED), ("coap_command", "B", OPTIONAL)],
)
async def test_each_host_route_marks_tier_c_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    route: str,
    action: str,
    tier: str,
    expected: str,
) -> None:
    """A workflow error before any decision, and a policy suppression at dispatch."""
    install(monkeypatch)
    prepare = _ask_fails if route == "approval_error" else _policy_refuses
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        kinds = await _host(store, _Operator(), action, tier, prepare)
    finally:
        await store.close()
    assert kinds == [expected]
