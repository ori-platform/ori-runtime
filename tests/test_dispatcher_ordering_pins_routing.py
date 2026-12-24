# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Pins for the dispatcher's routing, execution and recording orderings.

Each test fails when the ordering it names is reversed (`docs/DISPATCHER_SEAMS.md`,
"Orderings that exist for a safety reason": rows R5, X4, W2 and W5).
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_taken import SUPPRESSED
from tests.test_action_dispatcher import _context, _result
from tests.test_contributor_records import _rig, _rows
from tests.test_tier_d_never_waits_on_evidence import (
    _context as _firmware_context,
)
from tests.test_tier_d_never_waits_on_evidence import (
    _reasoning,
    _Skill,
)
from tests.waiting import DEADLINE_S, drained, wait_until


async def test_a_suppressed_tier_c_act_runs_the_vetted_safe_default_not_an_actuating_one() -> (
    None
):
    """R5: the safe default is vetted before the policy substitutes it.

    An actuating safe default is replaced by the informational default before
    the suppression downgrades the action to it, so that default runs at Tier A
    and the actuating executor never does. Without the vet the substitute is
    the actuating action itself, which only the later floor check refuses.
    """
    d = ActionDispatcher()
    d.update_policy(
        DevicePolicy(
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=int(time.time()) - 1,
            policy_version=1,
            issued_at=0,
            signature="ed25519:test",
        )
    )
    actuating = AsyncMock(return_value=True)
    informational = AsyncMock(return_value=True)
    d.register_executor("trip_relay", actuating)
    d.register_executor("log_to_dashboard", informational)

    result = await asyncio.wait_for(
        d.dispatch(
            "trip_relay",
            "C",
            _context(),
            _result(),
            safe_default_action="trip_relay",
        ),
        DEADLINE_S,
    )

    assert (result.action_name, result.tier) == ("log_to_dashboard", "A")
    assert result.executed is True
    informational.assert_awaited_once()
    actuating.assert_not_awaited()


async def test_a_tier_d_action_reporting_itself_suppressed_still_sends_the_emergency_notice() -> (
    None
):
    """X4: a Tier D action that reports itself suppressed is a failure.

    It is treated as one before the escalation decision, so the emergency
    notice goes out and the result is not reported as a deliberate non-action.
    """
    notice = AsyncMock()
    d = ActionDispatcher(tier_d_failure_notice=notice)
    d.register_executor("trip_relay", AsyncMock(return_value=SUPPRESSED))

    result = await asyncio.wait_for(
        d._execute_immediately("trip_relay", "D", _context()), DEADLINE_S
    )

    await wait_until(
        lambda: notice.await_count == 1, what="the Tier D emergency notice"
    )
    notice.assert_awaited_once_with("trip_relay", "dev-01")
    assert result.executed is False
    assert result.action_taken != SUPPRESSED


async def test_a_tier_d_joiner_writes_no_override_entry_and_the_acting_dispatch_writes_one(
    tmp_path: Path,
) -> None:
    """W2: the override entry is written after the act, for the acting dispatch only.

    A Tier D request that joined another dispatch's held act dispatched nothing
    autonomously, so only the dispatch that acted writes the entry.
    """
    store, dispatcher, (_signer, release, calls) = await _rig(tmp_path, True)
    overrides: list[dict[str, object]] = []
    original = store.log_override

    async def spy(**kwargs: object) -> object:
        overrides.append(kwargs)
        return await original(**kwargs)

    store.log_override = spy  # type: ignore[method-assign]
    try:
        holder = asyncio.create_task(
            dispatcher.dispatch(
                action="trip_relay",
                tier="D",
                context=_firmware_context(
                    store, _Skill("protector", "D", ["trip_relay"])
                ),
                result=_reasoning(),
            )
        )
        await wait_until(lambda: bool(calls), what="the holder's executor")
        joined = await asyncio.wait_for(
            dispatcher.dispatch(
                action="trip_relay",
                tier="D",
                context=_firmware_context(
                    store, _Skill("watcher", "D", ["trip_relay"])
                ),
                result=_reasoning(),
            ),
            DEADLINE_S,
        )
        assert joined.action_taken == "coalesced"
        assert overrides == [], "the entry was written while the act still ran"
        release.set()
        await asyncio.wait_for(holder, DEADLINE_S)
        await drained(dispatcher)

        assert calls == ["trip_relay"]
        assert [o["reason"] for o in overrides] == ["autonomous_tier_d_safety_action"]
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("status", "signs"),
    [
        ("confirmed", True),
        ("confirmation_pending", False),
        ("quarantined", False),
        (RuntimeError("the evidence store did not answer"), False),
    ],
    ids=["confirmed", "pending", "quarantined", "read-raises"],
)
async def test_a_firmware_action_is_signed_only_after_its_source_is_confirmed(
    tmp_path: Path, status: str | BaseException, signs: bool
) -> None:
    """W5: the confirmation is read before signing and fails closed.

    Dispatched whole, with only the device's registration and confirmation
    stubbed. Only a stored `confirmed` status signs; an unconfirmed epoch or a
    read that raises leaves the row pending for reconciliation.
    """
    events: list[str] = []
    store, dispatcher, (signer, release, _calls) = await _rig(tmp_path, True)

    async def registration(device_id: str) -> dict[str, str]:
        return {"device_id": device_id, "anchor_epoch_id": "epoch-1"}

    async def confirmation(device_id: str, epoch: str) -> str:
        events.append(f"confirm:{device_id}:{epoch}")
        if isinstance(status, BaseException):
            raise status
        return status

    sign = signer.attest_action

    async def ordered_sign(row: dict[str, Any], *, reconciled: bool = False) -> int:
        events.append("sign")
        return int(await sign(row, reconciled=reconciled))

    store.get_firmware_device = registration  # type: ignore[method-assign,assignment]
    store.get_firmware_confirmation_status = confirmation  # type: ignore[method-assign]
    signer.attest_action = ordered_sign
    release.set()
    try:
        await asyncio.wait_for(
            dispatcher.dispatch(
                action="trip_relay",
                tier="D",
                context=_firmware_context(
                    store, _Skill("protector", "D", ["trip_relay"])
                ),
                result=_reasoning(),
            ),
            DEADLINE_S,
        )
        await drained(dispatcher)
        rows = _rows(store)
    finally:
        await store.close()

    read = "confirm:fw-1:epoch-1"
    assert events == ([read, "sign"] if signs else [read])
    assert [r["attestation_status"] for r in rows] == ["signed" if signs else "pending"]
