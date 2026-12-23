# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The tier-c-approval/v2 admission corpus, replayed through the real dispatcher.

`tests/vectors/tier_c_approval_v2/admission-v2.json` uses the step grammar of the
v1 corpus (`tests/test_tier_c_approval_sequences.py`) and adds two events, each
mapped onto the runtime's own path:

- `cannot_serve` with cause `graceful_stop` is the shutdown's closing of open
  proposals (`ActionDispatcher.close_open_proposals`) after its dispatch tasks
  are cancelled; with cause `workflow_failure` it is a failure of a proposal's
  governed workflow after its row commits, which ends in `kept_after`.
- `settle` is the live settlement of an approval whose workflow failed before
  its executor was invoked (`settle_undispatched`).

The sequences that vary the phone ingress a reply arrived on are decided at the
store's reader, which the v1 harness replaces with the replies it feeds; they
are named below rather than driven in silence.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from ori.network.events import ActionResult
from ori.reasoning import tier_c_admission as adm
from ori.reasoning import tier_c_settlement
from ori.reasoning.elevator import SkillContext
from tests.test_tier_c_approval_sequences import (
    STEP_HANDLERS,
    VECTORS,
    Replay,
    _bounded_run,
    _check,
    _event,
    _sequences,
    _Skill,
)
from tests.waiting import wait_until

ADMISSION_V2 = json.loads(
    (VECTORS / "tier_c_approval_v2" / "admission-v2.json").read_text()
)

#: Sequences whose replies differ by `receive_path`: the store's reader decides
#: which ingress a text may approve through, and the v1 harness feeds replies
#: past that reader, so they are not driven here.
PHONE_INGRESS_SEQUENCES: frozenset[str] = frozenset(
    seq["name"]
    for seq in ADMISSION_V2["sequences"]
    if any("receive_path" in step for step in seq["steps"])
)


#: Sequences whose expectation the runtime does not meet, with what differs. The
#: runtime closes a late-reply expiry through the same path as every unapproved
#: close, which creates the proposal's safe-default intent; the sequence expects
#: none to exist. Strict, so the entry fails once the runtime or the corpus moves.
DEVIATIONS: dict[str, str] = {
    "a proposal already expired is left as it is when the live process can no "
    "longer serve it": (
        "expects no safe-default intent after a late reply recorded "
        "proposal_expired; the runtime's close creates one"
    ),
}


class _WorkflowFailureError(RuntimeError):
    """The failure the corpus's `workflow_failure` injects."""


class V2Replay(Replay):
    """The v1 world, with a workflow failure the corpus can inject while a
    proposal is open and a settlement failure at the executor's gate."""

    def __init__(
        self, tmp_path: Path, proposal: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        super().__init__(tmp_path, proposal, monkeypatch)
        self.workflow_failure = asyncio.Event()
        self.settlement_failure = False
        real = tier_c_settlement.refuse_before_act

        async def refuse_before_act(*args: object, **kwargs: object) -> object:
            if self.settlement_failure:
                self.settlement_failure = False
                raise _WorkflowFailureError("the workflow failed before its executor")
            return await real(*args, **kwargs)

        monkeypatch.setattr(tier_c_settlement, "refuse_before_act", refuse_before_act)

    async def start(self, *, recover: bool) -> None:
        await super().start(recover=recover)
        assert self.dispatcher is not None
        real_listen = self.dispatcher._governed_listen

        async def listen(*args: object, **kwargs: object) -> object:
            waiting = asyncio.ensure_future(real_listen(*args, **kwargs))
            failing = asyncio.ensure_future(self.workflow_failure.wait())
            try:
                await asyncio.wait(
                    {waiting, failing}, return_when=asyncio.FIRST_COMPLETED
                )
                if not waiting.done():
                    raise _WorkflowFailureError("the governed workflow failed")
                return waiting.result()
            finally:
                for pending in (waiting, failing):
                    pending.cancel()
                await asyncio.gather(waiting, failing, return_exceptions=True)

        self.dispatcher._governed_listen = listen  # type: ignore[method-assign]
        self.workflow_failure.clear()

    async def row(self, proposal_id: str) -> dict[str, Any]:
        assert self.store is not None
        row = await self.store.get_tier_c_proposal(proposal_id)
        assert row is not None, proposal_id
        return dict(row)


def _context(replay: Replay) -> SkillContext:
    assert replay.store is not None
    return SkillContext(
        skill=_Skill(),
        event=_event(str(replay.proposal["device_id"])),
        state_store=replay.store,
        trigger_name="t",
    )


async def _cannot_serve(
    replay: V2Replay, step: dict[str, Any], main: str, caplog: pytest.LogCaptureFixture
) -> list[str]:
    assert replay.dispatcher is not None and replay.store is not None
    if step["cause"] == "graceful_stop":
        # The stop cancels the dispatch tasks, then closes what is still open.
        live = [t for t in replay.tasks.values() if not t.done()]
        for task in live:
            task.cancel()
        await asyncio.gather(*live, return_exceptions=True)
        await replay.dispatcher.close_open_proposals(
            replay.store, reason="graceful_shutdown"
        )
    else:
        task = replay.tasks.get(main)
        listening = (
            task is not None
            and not task.done()
            and await replay.state_of(main) == adm.PROPOSED
        )
        if listening:
            replay.workflow_failure.set()
            await wait_until(
                lambda: asyncio.sleep(0, result=task.done()),
                what="the failed workflow to end",
            )
            replay.workflow_failure.clear()
        else:
            # No workflow is waiting on a reply: the failure reaches the
            # handler a failed workflow ends in, which closes only an open row.
            with pytest.raises(_WorkflowFailureError):
                await tier_c_settlement.kept_after(
                    replay.dispatcher,
                    replay.store,
                    await replay.row(main),
                    _WorkflowFailureError("the governed workflow failed"),
                    None,
                )
    return await _check(replay, step, main, caplog)


async def _settle(
    replay: V2Replay, step: dict[str, Any], main: str, caplog: pytest.LogCaptureFixture
) -> list[str]:
    assert replay.dispatcher is not None and replay.store is not None
    task = replay.tasks.get(main)
    state = await replay.state_of(main)
    if task is not None and not task.done() and state == adm.APPROVED_PENDING_DISPATCH:
        # The approval waits at the entry to dispatch; its workflow fails
        # before the executor is invoked.
        replay.settlement_failure = True
        replay.dispatch_released.set()

        async def settled() -> bool:
            return task.done() or await replay.state_of(main) != state

        await wait_until(settled, what="the live settlement")
        await replay.at_rest("settle")
        replay.dispatch_released.clear()
    else:
        # No live workflow holds the approval: the settlement is asked of the
        # row as it stands, and moves only an approval still pending dispatch.
        def resolved(*args: object, **kwargs: object) -> ActionResult:
            return ActionResult(
                action_name="trip_relay",
                tier="C",
                executed=False,
                approved=False,
                action_taken=str(args[1]) if len(args) > 1 else "",
                timestamp=0,
            )

        await tier_c_settlement.settle_undispatched(
            replay.dispatcher,
            "trip_relay",
            _context(replay),
            replay.store,
            await replay.row(main),
            resolved,
        )
        await replay.at_rest("settle")
    return await _check(replay, step, main, caplog)


STEP_HANDLERS["cannot_serve"] = _cannot_serve
STEP_HANDLERS["settle"] = _settle


def _driven() -> list[Any]:
    return [
        pytest.param(
            param.values[0],
            id=param.id,
            marks=(
                [pytest.mark.xfail(strict=True, reason=DEVIATIONS[param.id])]
                if param.id in DEVIATIONS
                else []
            ),
        )
        for param in _sequences(ADMISSION_V2)
    ]


@pytest.mark.parametrize("sequence", _driven())
async def test_admission_v2_sequence(
    sequence: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    if sequence["name"] in PHONE_INGRESS_SEQUENCES:
        pytest.skip(
            "receive_path is decided at the store's reader, which this harness "
            "replaces with the replies it feeds"
        )
    replay = V2Replay(
        tmp_path,
        {**ADMISSION_V2["proposal"], **sequence.get("proposal", {})},
        monkeypatch,
    )
    try:
        unrepresented = await _bounded_run(replay, sequence, caplog)
    finally:
        if replay.store is not None and replay.store._conn is not None:
            await replay.crash()
    assert not unrepresented, (sequence["name"], sorted(set(unrepresented)))


def test_every_deviation_names_a_sequence_of_the_corpus() -> None:
    assert set(DEVIATIONS) <= {seq["name"] for seq in ADMISSION_V2["sequences"]}


def test_the_driven_set_is_the_ten_sequences_without_a_receive_path() -> None:
    assert len(ADMISSION_V2["sequences"]) - len(PHONE_INGRESS_SEQUENCES) == 10
    events = {
        step["event"] for seq in ADMISSION_V2["sequences"] for step in seq["steps"]
    }
    assert {"cannot_serve", "settle"} <= events
    assert {"cannot_serve", "settle"} <= set(STEP_HANDLERS)
