# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Orderings the governed Tier C workflow keeps for a safety reason.

Each test pins one row of `docs/DISPATCHER_SEAMS.md` ("Orderings that exist for
a safety reason") through the real dispatcher and a real store, and fails when
that ordering is reversed.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from ori.network.events import ReasoningResult
from ori.reasoning import tier_c_admission as adm
from ori.reasoning.elevator import SkillContext
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.approvers_seed import seed_sms_approver
from tests.test_tier_c_governed_approval import (
    DEVICE,
    ZONE,
    _dispatcher,
    _event,
    _Operator,
    _propose,
    _settle,
    _Skill,
    _states,
)
from tests.waiting import DEADLINE_S, wait_until

pytestmark = pytest.mark.asyncio

SECONDARY = "+2348000000001"


class _TellsTheSecondary(_Operator):
    """An operator that notes in the journal when the secondary contact is told."""

    def __init__(self, journal: list[str]) -> None:
        super().__init__(reply=None)
        self._journal = journal

    async def send(self, *, alert: object, to_number: str) -> bool:
        if to_number == SECONDARY:
            self._journal.append("told:secondary")
        return await super().send(alert=alert, to_number=to_number)


async def test_a_safe_default_the_contract_does_not_admit_never_binds_a_proposal_row(
    tmp_path: Path,
) -> None:
    """G2: the safe default is admitted before the proposal row binds it.

    `custom_notify` passes the dispatcher's registry vetting (an unregistered
    name cannot actuate) but is not an informational action the contract admits
    as a safe default, so the row must carry the informational default instead.
    """
    journal: list[str] = []
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _Operator(reply="NO"), journal)

        outcome = await dispatcher.dispatch(
            action="trip_relay",
            tier="C",
            context=SkillContext(
                skill=_Skill(), event=_event(), state_store=store, trigger_name="t"
            ),
            result=ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            safe_default_action="custom_notify",
            approval_timeout=30,
        )
        await _settle(dispatcher)
        rows = await store.get_tier_c_proposals()
    finally:
        await store.close()
    assert outcome.approved is False and "act:trip_relay" not in journal
    assert [row["safe_default_action"] for row in rows] == ["log_to_dashboard"]
    assert journal == ["act:log_to_dashboard"]


@pytest.mark.parametrize("lands", ["inside_the_executor", "outside_the_executor"])
async def test_a_cancellation_while_the_approved_act_runs_records_the_outcome_unknown(
    tmp_path: Path, lands: str
) -> None:
    """G13: the outcome is recorded unknown, then the cancellation is re-raised.

    `_execute_immediately` absorbs a cancellation that lands inside a real
    executor and reports no act, and `dispatch` re-raises it once recorded. One
    that escapes that call, driven here by replacing it, takes the workflow's
    own branch.
    """
    journal: list[str] = []
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:

        async def hangs(*_a: object, **_k: object) -> None:
            journal.append("act:trip_relay")
            await asyncio.Event().wait()

        dispatcher = await _dispatcher(store, _Operator(), journal, executor=hangs)
        if lands == "outside_the_executor":
            dispatcher._execute_immediately = hangs  # type: ignore[method-assign]
        task = asyncio.ensure_future(_propose(dispatcher, store))
        await wait_until(lambda: "act:trip_relay" in journal, what="the act to start")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, DEADLINE_S)
        await _settle(dispatcher)
        states = await _states(store)
    finally:
        await store.close()
    assert [state for _, state in states] == [adm.DISPATCH_OUTCOME_UNKNOWN]


async def test_the_safe_default_runs_before_the_secondary_contact_is_told(
    tmp_path: Path,
) -> None:
    """G16: on an unanswered end the safe default runs before the secondary is told."""
    journal: list[str] = []
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _TellsTheSecondary(journal), journal)
        dispatcher._config["secondary_contact"] = SECONDARY
        outcome = await asyncio.wait_for(
            _propose(dispatcher, store, timeout=1), DEADLINE_S
        )
        await _settle(dispatcher)
    finally:
        await store.close()
    assert outcome.approved is False
    assert [step for step in journal if step != "act:trip_relay"] == [
        "act:log_to_dashboard",
        "told:secondary",
    ]
    assert "act:trip_relay" not in journal


@pytest.mark.parametrize("left", ["a_pending_intent", "an_open_proposal"])
async def test_a_stored_safe_default_is_readmitted_before_a_restart_runs_it(
    tmp_path: Path, left: str
) -> None:
    """C4: each stored safe default is re-admitted as one before it runs.

    A stored action that is no longer an admissible safe default (here the
    physical `trip_relay`) is never run; the informational default stands in.
    """
    path = str(tmp_path / "s.db")
    store = StateStore(path)
    await store.open()
    try:
        assert (
            await store.create_tier_c_proposal(
                registry=(await seed_sms_approver(store)).registry,
                proposal_id="P1",
                device_id=DEVICE,
                action="trip_relay",
                target="relay-gpio-26",
                zone_id=ZONE,
                outcome="open_protected_circuit",
                safe_default_action="trip_relay",
                binding_digest="sha256:" + "b" * 64,
                authority_json="{}",
                created_at_ms=now_ms(),
                expires_at_ms=now_ms() + 300_000,
            )
            == "committed"
        )
        if left == "a_pending_intent":
            assert await store.advance_tier_c_proposal(
                "P1",
                adm.REJECTED,
                from_states=(adm.PROPOSED,),
                reason="operator_no",
                safe_default_action="trip_relay",
            )
    finally:
        await store.close()
    journal: list[str] = []
    store = StateStore(path)
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _Operator(), journal)
        await dispatcher.recover_tier_c_at_start(store)
        await _settle(dispatcher)
    finally:
        await store.close()
    assert "act:trip_relay" not in journal
    assert journal == ["act:log_to_dashboard"]
