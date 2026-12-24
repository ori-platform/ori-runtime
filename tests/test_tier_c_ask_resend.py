# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""An approval request no provider accepted is resent while its proposal is open.

The resend carries the same proposal and deadline, goes only to approvers first
asked who are still enrolled, is bounded, and stops when the proposal closes or
expires. It confers nothing: every reply is still admitted under the checks in
force. Driven through the real dispatcher and a real store.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any
from unittest.mock import patch

import pytest

from ori.actions.alert_delivery import AlertSendReceipt
from ori.reasoning import approval_ask
from ori.reasoning import tier_c_admission as adm
from ori.reasoning.action_dispatcher import _dispatcher as dispatcher_module
from ori.reasoning.approval_ask import ApprovalAsk, SentAsk
from ori.state.store import StateStore
from tests.targets import FixedTarget
from tests.test_tier_c_governed_approval import (
    _dispatcher,
    _facts,
    _propose,
    _settle,
    _states,
)
from tests.waiting import DEADLINE_S, wait_until

FAST = (0.05, 0.05, 0.05, 0.05, 0.05, 0.05)


def _minutes_left(window: str) -> int:
    """The minutes an approval template's window states: ``5 min, at 19:05``."""
    stated = window.split(",", 1)[0]
    return 0 if stated == "under 1 min" else int(stated.removesuffix(" min"))


class _FlakyOperator:
    """Refuses the first *refuse* asks, then accepts; replies to the first ask
    it accepted (or, with *reply_unasked*, at once)."""

    def __init__(
        self,
        *,
        refuse: int,
        reply: str | None = "YES",
        refusal: Any = False,
        reply_unasked: bool = False,
        replies: int = 1,
    ) -> None:
        self.refuse = refuse
        self.reply = reply
        self.refusal = refusal
        self.reply_unasked = reply_unasked
        self.replies = replies
        self.asks: list[tuple[str, str, str]] = []  # (to, proposal_id, body)
        self.minutes: list[int] = []  # the whole minutes left each ask states
        self.accepted: list[str] = []
        self.notices: list[str] = []
        self.proposals = self.accepted  # what the shared harness waits on
        #: Each asked proposal's reply code, as its ask carried it.
        self.codes: dict[str, str] = {}
        self.reply_codes: Any = None

    async def send(self, *, alert: Any, to_number: str) -> Any:
        if alert.intent.value != "tier_c_approval":
            self.notices.append(alert.sms_body)
            return True
        code = str(alert.template_variables[3])
        held = getattr(self.reply_codes, "_codes", {})
        proposal_id = next((p for p, c in held.items() if c == code), code)
        self.codes[proposal_id] = code
        self.asks.append((to_number, proposal_id, alert.sms_body))
        self.minutes.append(_minutes_left(str(alert.template_variables[4])))
        if len(self.asks) <= self.refuse:
            return self.refusal
        self.accepted.append(proposal_id)
        return True

    async def listen_for_response(
        self, *, from_number: str, timeout_seconds: int
    ) -> str | None:
        while not (self.accepted or (self.reply_unasked and self.asks)):
            await asyncio.sleep(0.002)
        if self.reply is None or self.replies <= 0:
            await asyncio.sleep(timeout_seconds + 2)
            return None
        self.replies -= 1
        proposal = (self.accepted or [self.asks[0][1]])[-1]
        return f"{self.reply}-{self.codes[proposal]}"


@pytest.fixture(autouse=True)
def _fast_resend() -> Any:
    with patch.object(approval_ask, "RESEND_DELAYS_S", FAST):
        yield


async def _run(tmp_path: Any, operator: Any, timeout: int = 2, **kw: Any) -> Any:
    journal: list[str] = []
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, operator, journal, **kw)
        outcome = await _propose(dispatcher, store, timeout=timeout)
        await _settle(dispatcher)
        sent_by_close = len(operator.asks)
        await asyncio.sleep(0.3)  # longer than every remaining FAST delay
        states = await _states(store)
        decisions = await store._run_read(
            lambda c: [
                r[0]
                for r in c.execute("SELECT operator_decision FROM tier_c_decision_log")
            ]
        )
    finally:
        await store.close()
    assert len(operator.asks) == sent_by_close, "an ask was resent after the close"
    assert dispatcher._open_asks == {}
    return outcome, journal, states, decisions


class TestARefusedAskIsResent:
    async def test_a_later_accepted_resend_is_the_same_proposal_and_is_answered(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=2)
        outcome, journal, states, _ = await _run(tmp_path, operator)
        assert outcome.approved is True and journal == ["act:trip_relay"]
        assert len(operator.asks) == 3
        assert {p for _, p, _ in operator.asks} == {outcome.proposal_id}
        assert states == [(outcome.proposal_id, adm.EXECUTED)]

    async def test_an_ask_never_accepted_is_bounded_and_ends_undelivered(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=99)
        outcome, journal, states, decisions = await _run(tmp_path, operator)
        assert outcome.approved is False and "act:trip_relay" not in journal
        assert len(operator.asks) == 1 + len(FAST)
        assert decisions == ["undelivered"]
        assert states == [(outcome.proposal_id, adm.PROPOSAL_EXPIRED)]

    async def test_an_accepted_resend_with_no_reply_is_a_timeout_not_undelivered(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=1, reply=None)
        outcome, _, _, decisions = await _run(tmp_path, operator, timeout=1)
        assert outcome.approved is False
        assert len(operator.asks) == 2
        assert decisions == ["timeout"]

    async def test_an_accepted_first_ask_is_never_resent(self, tmp_path: Any) -> None:
        operator = _FlakyOperator(refuse=0, reply=None)
        await _run(tmp_path, operator, timeout=1)
        assert len(operator.asks) == 1


class TestTheResendNeverOutlivesTheProposal:
    async def test_no_resend_starts_when_its_delay_reaches_the_deadline(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=99)
        with patch.object(approval_ask, "RESEND_DELAYS_S", (0.05, 5.0, 0.05)):
            outcome, _, _, decisions = await _run(tmp_path, operator, timeout=1)
        assert outcome.approved is False
        assert len(operator.asks) == 2  # the ask and one resend; then the deadline
        assert decisions == ["undelivered"]

    async def test_an_admitted_approval_stops_the_resend_before_the_act(
        self, tmp_path: Any
    ) -> None:
        # The approver answers over another channel while every ask is refused.
        operator = _FlakyOperator(refuse=99, reply_unasked=True)
        at_act: list[int] = []

        async def act(*_args: Any, **_kwargs: Any) -> bool:
            at_act.append(len(operator.asks))
            await asyncio.sleep(0.3)  # longer than every remaining FAST delay
            return True

        outcome, _, _, _ = await _run(tmp_path, operator, executor=act)
        assert outcome.approved is True and len(at_act) == 1
        assert len(operator.asks) == at_act[0], "an ask was resent after admission"

    async def test_nothing_is_resent_while_a_rejected_proposal_closes(
        self, tmp_path: Any
    ) -> None:
        # The approver says NO over another channel while every ask is refused;
        # the safe default then takes longer than every remaining delay.
        operator = _FlakyOperator(refuse=99, reply="NO", reply_unasked=True)
        journal: list[str] = []
        at_safe_default: list[int] = []
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        try:
            dispatcher = await _dispatcher(store, operator, journal)

            async def slow_safe_default(*_args: Any, **_kwargs: Any) -> bool:
                at_safe_default.append(len(operator.asks))
                await asyncio.sleep(0.3)
                return True

            dispatcher.register_executor("log_to_dashboard", slow_safe_default)
            outcome = await _propose(dispatcher, store, timeout=5)
            await _settle(dispatcher)
            states = await _states(store)
        finally:
            await store.close()
        assert outcome.approved is False
        assert states == [(outcome.proposal_id, adm.REJECTED)]
        assert len(at_safe_default) == 1
        assert len(operator.asks) == at_safe_default[0], "resent while closing"

    async def test_nothing_is_resent_while_a_failed_workflow_aborts_the_proposal(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=99, reply_unasked=True)
        at_close: list[int] = []
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        try:
            dispatcher = await _dispatcher(store, operator, [])
            intent = dispatcher._safe_default_intent

            async def slow_intent(*args: Any, **kwargs: Any) -> Any:
                # Runs once the abort has closed the row.
                at_close.append(len(operator.asks))
                await asyncio.sleep(0.3)  # longer than every remaining FAST delay
                return await intent(*args, **kwargs)

            def broken(_reply: Any) -> Any:
                raise RuntimeError("injected while listening")

            dispatcher._safe_default_intent = slow_intent  # type: ignore[method-assign]
            with patch.object(dispatcher_module, "classifiable_reply", broken):
                with contextlib.suppress(RuntimeError):
                    await _propose(dispatcher, store, timeout=5)
            await _settle(dispatcher)
            states = await _states(store)
        finally:
            await store.close()
        assert [s for _, s in states] == [adm.PROPOSAL_ABORTED_RESTART]
        assert at_close, "the failed workflow never closed its proposal"
        assert len(operator.asks) == at_close[0], "resent while aborting"
        assert dispatcher._open_asks == {}

    async def test_a_stopped_dispatch_resends_nothing_and_a_restart_asks_nothing(
        self, tmp_path: Any
    ) -> None:
        path = str(tmp_path / "s.db")
        operator = _FlakyOperator(refuse=99, reply=None)
        store = StateStore(path)
        await store.open()
        try:
            dispatcher = await _dispatcher(store, operator, [])
            with patch.object(approval_ask, "RESEND_DELAYS_S", (0.2,) * 6):
                task = asyncio.create_task(_propose(dispatcher, store, timeout=30))
                await wait_until(lambda: operator.asks, what="the first ask")
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                await asyncio.sleep(0.5)
            assert len(operator.asks) == 1
            assert dispatcher._open_asks == {}
        finally:
            await store.close()

        # The process restarts: the open proposal is aborted and nobody is asked.
        store = StateStore(path)
        await store.open()
        fresh = _FlakyOperator(refuse=0, reply=None)
        try:
            restarted = await _dispatcher(store, fresh, [])
            await restarted.recover_tier_c_at_start(store)
            await _settle(restarted)
            await asyncio.sleep(0.3)
            states = await _states(store)
        finally:
            await store.close()
        assert fresh.asks == []
        assert [s for _, s in states] == [adm.PROPOSAL_ABORTED_RESTART]


class TestAResendStatesTheTimeLeft:
    async def test_a_resend_states_the_time_left_not_the_original_window(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=1)
        journal: list[str] = []
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        try:
            dispatcher = await _dispatcher(store, operator, journal)
            real = dispatcher._clock
            dispatcher._clock = lambda: real() + (150.0 if operator.asks else 0.0)
            outcome = await _propose(dispatcher, store, timeout=200)
            await _settle(dispatcher)
        finally:
            await store.close()
        assert outcome.approved is True
        first, resent = operator.minutes
        assert first == 3  # 200 s, in whole minutes rounded down
        assert resent == 0  # at most 50 s left: "under 1 min"


class TestAResendConfersNothing:
    async def test_an_ambiguous_send_resends_and_duplicate_replies_are_one_approval(
        self, tmp_path: Any
    ) -> None:
        unconfirmed = AlertSendReceipt(
            accepted=False,
            channel="sms",
            provider_status="unconfirmed",
            error="response_unreadable",
        )
        operator = _FlakyOperator(
            refuse=1, refusal=unconfirmed, reply_unasked=True, replies=3
        )
        outcome, journal, states, _ = await _run(tmp_path, operator)
        assert outcome.approved is True
        assert journal == ["act:trip_relay"]
        assert states == [(outcome.proposal_id, adm.EXECUTED)]

    async def test_a_binding_changed_after_the_resend_still_refuses_the_reply(
        self, tmp_path: Any
    ) -> None:
        operator = _FlakyOperator(refuse=1)
        changed = False
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        journal: list[str] = []
        try:
            dispatcher = await _dispatcher(store, operator, journal)
            real = operator.send

            async def send(*, alert: Any, to_number: str) -> Any:
                nonlocal changed
                if len(operator.asks) == 1 and not changed:
                    changed = True
                    dispatcher.facts_holder["facts"] = _facts(  # type: ignore[attr-defined]
                        binding="sha256:" + "c" * 64
                    )
                return await real(alert=alert, to_number=to_number)

            operator.send = send  # type: ignore[method-assign]
            outcome = await _propose(dispatcher, store, timeout=2)
            await _settle(dispatcher)
            states = await _states(store)
        finally:
            await store.close()
        assert len(operator.asks) == 2
        assert outcome.approved is False and "act:trip_relay" not in journal
        assert states == [(outcome.proposal_id, adm.APPROVAL_BINDING_CHANGED)]

    @pytest.mark.parametrize(
        "enrolled_now",
        [(), ("+2348099999999",)],
        ids=["approver_revoked", "only_a_new_approver"],
    )
    async def test_only_an_approver_first_asked_and_still_enrolled_is_asked_again(
        self, tmp_path: Any, enrolled_now: tuple[str, ...]
    ) -> None:
        operator = _FlakyOperator(refuse=99, reply=None)
        real = dispatcher_module.phone_approvers
        calls = 0

        async def approvers(store: Any, provider: Any) -> tuple[str, ...]:
            nonlocal calls
            calls += 1
            return await real(store, provider) if calls == 1 else enrolled_now

        with patch.object(dispatcher_module, "phone_approvers", approvers):
            outcome, _, _, decisions = await _run(tmp_path, operator, timeout=1)
        assert outcome.approved is False
        assert len(operator.asks) == 1
        assert calls > 1, "the resend never re-read who is enrolled"
        assert decisions == ["undelivered"]


class _LegacyOperator(_FlakyOperator):
    """As the legacy listener does: no reply is None once the window ends."""

    async def listen_for_response(
        self, *, from_number: str, timeout_seconds: int
    ) -> str | None:
        if self.reply is None:
            await asyncio.sleep(timeout_seconds)
            return None
        return await super().listen_for_response(
            from_number=from_number, timeout_seconds=timeout_seconds
        )


async def _run_legacy(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    operator: Any,
    act_s: float = 0.0,
) -> tuple[Any, list[str], list[str]]:
    from ori.network.events import ReasoningResult
    from ori.reasoning.action_dispatcher import ActionDispatcher
    from ori.reasoning.elevator import SkillContext
    from tests.host_tier_c_approver import install
    from tests.test_tier_c_governed_approval import _event, _HostSkill

    install(monkeypatch)
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    ran: list[str] = []
    try:
        dispatcher = ActionDispatcher(
            state_store=store,
            alert_sender=operator,
            config={"operator_contact": "+2348000000000"},
        )
        operator.reply_codes = dispatcher._reply_codes

        async def terminate(*_args: Any, **_kwargs: Any) -> bool:
            ran.append(f"terminate_process after {len(operator.asks)} asks")
            await asyncio.sleep(act_s)
            return True

        dispatcher.register_executor("terminate_process", terminate)
        dispatcher.register_resource_resolver(
            "terminate_process",
            lambda _context: FixedTarget(resource={"target": "pid:4242"}),
        )
        outcome = await dispatcher.dispatch(
            action="terminate_process",
            tier="C",
            context=SkillContext(
                skill=_HostSkill(), event=_event(), state_store=store, trigger_name="t"
            ),
            result=ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            approval_timeout=2,
        )
        await _settle(dispatcher)
        sent_by_close = len(operator.asks)
        await asyncio.sleep(0.3)
        decisions = await store._run_read(
            lambda c: [
                r[0]
                for r in c.execute("SELECT operator_decision FROM tier_c_decision_log")
            ]
        )
    finally:
        await store.close()
    assert len(operator.asks) == sent_by_close, "an ask was resent after the close"
    assert dispatcher._open_asks == {}
    assert {p for _, p, _ in operator.asks} == {outcome.proposal_id}
    return outcome, ran, decisions


class TestTheLegacyWorkflowResendsToo:
    async def test_a_host_state_ask_refused_once_is_resent_and_answered(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        operator = _LegacyOperator(refuse=1)
        outcome, ran, _ = await _run_legacy(tmp_path, monkeypatch, operator)
        assert len(operator.asks) == 2
        assert outcome.approved is True
        assert ran == ["terminate_process after 2 asks"]

    async def test_an_answer_stops_the_resend_before_the_act(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The approver answers over another channel while every ask is refused.
        operator = _LegacyOperator(refuse=99, reply_unasked=True)
        outcome, ran, _ = await _run_legacy(tmp_path, monkeypatch, operator, act_s=0.3)
        assert outcome.approved is True
        assert ran == [f"terminate_process after {len(operator.asks)} asks"]

    @pytest.mark.parametrize(
        ("refuse", "decision"), [(99, "undelivered"), (1, "timeout")]
    )
    async def test_an_unanswered_ask_is_undelivered_only_if_no_resend_was_accepted(
        self,
        tmp_path: Any,
        monkeypatch: pytest.MonkeyPatch,
        refuse: int,
        decision: str,
    ) -> None:
        operator = _LegacyOperator(refuse=refuse, reply=None)
        outcome, ran, decisions = await _run_legacy(tmp_path, monkeypatch, operator)
        assert outcome.approved is False and ran == []
        assert decisions == [decision]


class TestTheResendIsBounded:
    async def test_it_backs_off_and_stops_at_the_bound(self) -> None:
        sent: list[tuple[str, ...]] = []

        async def send(to: tuple[str, ...]) -> SentAsk:
            sent.append(to)
            return SentAsk(AlertSendReceipt.refused(channel="sms", error="down"), to)

        async def enrolled() -> tuple[str, ...]:
            return ("+1",)

        ask = ApprovalAsk(
            SentAsk(AlertSendReceipt.refused(channel="sms", error="first"), ("+1",))
        )
        ask.resend(send, enrolled, deadline=10.0, clock=lambda: 0.0)
        assert ask._task is not None
        await asyncio.wait_for(ask._task, 2)
        assert sent == [("+1",)] * len(FAST)
        assert ask.receipt.error == "first"

    async def test_a_resend_that_raises_is_not_fatal(self) -> None:
        calls = 0

        async def send(to: tuple[str, ...]) -> SentAsk:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("provider")
            return SentAsk(
                AlertSendReceipt.accepted_without_provider_receipt(channel="sms"), ()
            )

        async def enrolled() -> tuple[str, ...]:
            return ("+1",)

        ask = ApprovalAsk(SentAsk(AlertSendReceipt.refused(channel="sms"), ("+1",)))
        ask.resend(send, enrolled, deadline=10.0, clock=lambda: 0.0)
        assert ask._task is not None
        await asyncio.wait_for(ask._task, 2)
        assert calls == 2 and ask.receipt.accepted

    async def test_it_never_sends_past_its_deadline_without_being_stopped(
        self,
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 0.12
        sent_at: list[float] = []

        async def send(to: tuple[str, ...]) -> SentAsk:
            sent_at.append(loop.time())
            return SentAsk(AlertSendReceipt.refused(channel="sms", error="down"), to)

        async def enrolled() -> tuple[str, ...]:
            return ("+1",)

        ask = ApprovalAsk(SentAsk(AlertSendReceipt.refused(channel="sms"), ("+1",)))
        ask.resend(send, enrolled, deadline=deadline, clock=loop.time)
        assert ask._task is not None
        await asyncio.wait_for(
            ask._task, DEADLINE_S
        )  # ends by itself; nothing stops it
        assert len(sent_at) < len(FAST)
        assert all(at < deadline for at in sent_at)

    async def test_a_resend_accepted_only_after_the_deadline_is_not_kept(
        self,
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 0.08

        async def send(to: tuple[str, ...]) -> SentAsk:
            await asyncio.sleep(0.1)  # in flight across the deadline
            return SentAsk(
                AlertSendReceipt.accepted_without_provider_receipt(channel="sms"), ()
            )

        async def enrolled() -> tuple[str, ...]:
            return ("+1",)

        first = AlertSendReceipt.refused(channel="sms", error="first")
        ask = ApprovalAsk(SentAsk(first, ("+1",)))
        ask.resend(send, enrolled, deadline=deadline, clock=loop.time)
        assert ask._task is not None
        await asyncio.wait_for(ask._task, DEADLINE_S)
        assert ask.receipt is first

    async def test_each_refused_recipient_is_asked_until_theirs_is_accepted(
        self,
    ) -> None:
        sent: list[tuple[str, ...]] = []
        accepted = AlertSendReceipt.accepted_without_provider_receipt(channel="sms")

        async def send(to: tuple[str, ...]) -> SentAsk:
            sent.append(to)
            return SentAsk(accepted, to[1:])  # one more is accepted each time

        async def enrolled() -> tuple[str, ...]:
            # +4 cannot be read as enrolled at first, and is not given up.
            return ("+1", "+2", "+3", *(("+4",) if len(sent) >= 2 else ()))

        first = AlertSendReceipt.accepted_without_provider_receipt(channel="whatsapp")
        ask = ApprovalAsk(SentAsk(first, ("+2", "+3", "+4")))
        ask.resend(send, enrolled, deadline=10.0, clock=lambda: 0.0)
        assert ask._task is not None
        await asyncio.wait_for(ask._task, 2)
        assert sent == [("+2", "+3"), ("+3",), ("+4",)]
        assert ask.receipt is first
