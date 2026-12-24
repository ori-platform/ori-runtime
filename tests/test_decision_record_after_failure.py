# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A decision an approval workflow carried out is recorded, or counted lost.

The act and its action row come first; the decision record is written after,
and awaited before the result returns. A fault between the two used to return
the act with no decision recorded.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from ori.reasoning.action_dispatcher import ActionTier, SkillContext
from tests.targets import TargetedDispatcher as ActionDispatcher
from tests.test_action_dispatcher import FakeSkill, _event, _mock_store, _result
from tests.waiting import drained


def _dispatcher_and_context() -> tuple[ActionDispatcher, Any, SkillContext]:
    store = _mock_store()
    ctx = SkillContext(
        skill=FakeSkill(name="energy-anomaly-detector"),
        event=_event(),
        state_store=store,
        trigger_name="overcurrent",
    )
    d = ActionDispatcher(
        config={"device_timezone": "Africa/Lagos", "relay_enabled": True}
    )
    return d, store, ctx


def _faulting(d: ActionDispatcher, prefix: str, *, once: bool = True) -> Any:
    """`_defer_record` raising for records whose label starts with *prefix*."""
    original = d._defer_record
    raised = {"n": 0}

    def defer(write: Any, **kwargs: Any) -> None:
        label = kwargs.get("label", "")
        # A callable label is read only once its record settles; leave it.
        text = "" if callable(label) else str(label)
        if text.startswith(prefix) and (not once or raised["n"] == 0):
            raised["n"] += 1
            raise RuntimeError("injected")
        original(write, **kwargs)

    return defer


def _faulting_start(d: ActionDispatcher, prefix: str, *, once: bool = True) -> Any:
    """`AwaitedWrites.start` raising for writes whose label starts with *prefix*."""
    original = d._awaited.start
    raised = {"n": 0}

    def start(write: Any, **kwargs: Any) -> Any:
        if str(kwargs.get("label", "")).startswith(prefix) and (
            not once or raised["n"] == 0
        ):
            raised["n"] += 1
            raise RuntimeError("injected")
        return original(write, **kwargs)

    return start


async def _dispatch(d: ActionDispatcher, ctx: SkillContext, reply: str | None) -> Any:
    """Dispatch, the operator answering *reply* under the ask's reply code."""

    def answer(*_args: object, proposal_id: str, **_kwargs: object) -> str | None:
        return None if reply is None else f"{reply}-{d._reply_codes.held(proposal_id)}"

    with patch.object(d, "_listen_for_response", new=AsyncMock(side_effect=answer)):
        return await d.dispatch(
            "terminate_process",
            ActionTier.HARD_PHYSICAL,
            ctx,
            _result(),
            safe_default_action="log_to_dashboard",
            approval_timeout_seconds=10,
        )


@pytest.mark.parametrize(
    ("target", "prefix"),
    [("_awaited.start", "override_log"), ("_defer_record", "rejection_pattern")],
)
async def test_a_fault_after_a_rejection_still_records_it(
    target: str, prefix: str
) -> None:
    d, store, ctx = _dispatcher_and_context()
    if target == "_awaited.start":
        fault = patch.object(d._awaited, "start", new=_faulting_start(d, prefix))
    else:
        fault = patch.object(d, "_defer_record", new=_faulting(d, prefix))
    with fault:
        result = await _dispatch(d, ctx, "NO")
    assert result.approved is False
    await drained(d)
    store.log_tier_c_decision.assert_awaited_once()
    assert (
        store.log_tier_c_decision.await_args.kwargs["operator_decision"] == "rejected"
    )
    if target == "_awaited.start":
        # An override that could not begin is a lost action record.
        assert d.record_backlog()["lost"] == 1
    store.log_action_for_event.assert_awaited()


async def test_a_fault_while_escalating_a_timeout_still_records_it() -> None:
    d, store, ctx = _dispatcher_and_context()
    with patch.object(
        d, "_escalate_to_secondary", new=AsyncMock(side_effect=RuntimeError("injected"))
    ):
        result = await _dispatch(d, ctx, None)
    assert result.approved is False
    await drained(d)
    store.log_tier_c_decision.assert_awaited_once()
    decision = store.log_tier_c_decision.await_args.kwargs["operator_decision"]
    assert decision not in {"approved", "rejected", "approval_error"}


async def test_a_decision_whose_write_cannot_begin_is_counted_lost_once() -> None:
    d, store, ctx = _dispatcher_and_context()
    with patch.object(
        d._awaited, "start", new=_faulting_start(d, "tier_c_decision", once=False)
    ):
        result = await _dispatch(d, ctx, "NO")
    assert result.approved is False
    await drained(d)
    store.log_tier_c_decision.assert_not_awaited()
    assert d._decision_records_lost == 1


async def test_a_decision_queued_once_is_not_queued_again() -> None:
    d, store, ctx = _dispatcher_and_context()
    with patch.object(d, "_listen_for_response", new=AsyncMock(return_value="NO")):
        await d.dispatch(
            "terminate_process",
            ActionTier.HARD_PHYSICAL,
            ctx,
            _result(),
            safe_default_action="log_to_dashboard",
            approval_timeout_seconds=10,
        )
    await drained(d)
    store.log_tier_c_decision.assert_awaited_once()


async def test_a_cancellation_after_the_act_still_records_the_decision_and_the_act() -> (
    None
):
    import asyncio

    d, store, ctx = _dispatcher_and_context()
    escalating = asyncio.Event()

    async def hang(*_args: Any, **_kwargs: Any) -> Any:
        escalating.set()
        await asyncio.Event().wait()

    with (
        patch.object(d, "_listen_for_response", new=AsyncMock(return_value=None)),
        patch.object(d, "_escalate_to_secondary", new=hang),
    ):
        task = asyncio.create_task(
            d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=10,
            )
        )
        await asyncio.wait_for(escalating.wait(), 2)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    await drained(d)
    store.log_tier_c_decision.assert_awaited_once()
    recorded = [c.args[0] for c in store.log_action_for_event.await_args_list]
    acts = [r for r in recorded if r.action_name == "terminate_process"]
    assert acts and acts[-1].executed is True and acts[-1].safe_default_used is True
