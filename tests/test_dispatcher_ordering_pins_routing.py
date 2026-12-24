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
from unittest.mock import AsyncMock

import pytest

from ori.network.events import ActionResult
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_taken import SUPPRESSED
from tests.test_action_dispatcher import _context, _result
from tests.test_contributor_records import _rig
from tests.test_tier_d_never_waits_on_evidence import (
    _context as _firmware_context,
)
from tests.test_tier_d_never_waits_on_evidence import (
    _reasoning,
    _Signer,
    _Skill,
)
from tests.waiting import drained, wait_until

PROMPT = 2.0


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
        PROMPT,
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
        d._execute_immediately("trip_relay", "D", _context()), PROMPT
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
            PROMPT,
        )
        assert joined.action_taken == "coalesced"
        release.set()
        await asyncio.wait_for(holder, PROMPT)
        await drained(dispatcher)

        assert calls == ["trip_relay"]
        assert [o["reason"] for o in overrides] == ["autonomous_tier_d_safety_action"]
    finally:
        await store.close()


class _ConfirmationStore:
    """The surface `_attest_action` reads: a confirmation read and a status write."""

    def __init__(self, events: list[str], status: str | BaseException) -> None:
        self.events = events
        self.status = status
        self.written: list[str] = []

    async def get_firmware_confirmation_status(self, _device: str, _epoch: str) -> str:
        self.events.append("confirm")
        if isinstance(self.status, BaseException):
            raise self.status
        return str(self.status)

    async def set_action_attestation(
        self, _row_id: int, *, status: str, **_: object
    ) -> None:
        self.written.append(status)


class _OrderedSigner(_Signer):
    def __init__(self, events: list[str]) -> None:
        super().__init__()
        self.events = events

    async def attest_action(self, row: dict, *, reconciled: bool = False) -> int:
        self.events.append("sign")
        return await super().attest_action(row, reconciled=reconciled)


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
    status: str | BaseException, signs: bool
) -> None:
    """W5: the confirmation is read before signing and fails closed.

    Only a stored `confirmed` status signs. An unconfirmed epoch or a read
    that raises signs nothing and sets no attestation status, leaving the row
    pending for reconciliation.
    """
    events: list[str] = []
    store = _ConfirmationStore(events, status)
    signer = _OrderedSigner(events)
    d = ActionDispatcher(evidence_attestor=signer)

    await asyncio.wait_for(
        d._attest_action(
            store,
            1,
            ActionResult(
                action_name="trip_relay",
                tier="D",
                executed=True,
                approved=None,
                action_taken="executed",
                timestamp=1,
            ),
            "t",
            "load-current",
            "firmware",
            "attested",
            "fw-1",
            1,
            7,
            {"anchor_epoch_id": "epoch-1"},
            authority_json="{}",
        ),
        PROMPT,
    )

    if signs:
        assert events == ["confirm", "sign"]
        assert store.written == ["signed"]
    else:
        assert events == ["confirm"]
        assert signer.signed == []
        assert store.written == []
