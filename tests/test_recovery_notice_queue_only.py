# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Tier C recovery at start queues its safe-default notice and sends nothing.

Through the real `OriRuntime.start()` and its StateStore: a proposal an
earlier process left open is closed, and its `alert_sms` safe default is
committed to the alert outbox, before the sensors stage. Its first provider
attempt is the outbox loop's, so a provider that never answers cannot hold the
start. The obligation is the committed row; it is held once across a restart
that interrupts its settlement, and nothing physical replays. Provider
acceptance may still repeat, as for any queued notice (an acceptance whose
record never committed is sent again), and handset delivery is not claimed.
"""

from __future__ import annotations

import ast
import asyncio
import sqlite3
import textwrap
import threading
from pathlib import Path
from typing import Any

import africastalking
import pytest

from ori.actions.alert_delivery import NoticeDelivery
from ori.network.events import ActionResult, ActionTier, OriEvent
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_admission import PROPOSAL_EXPIRED
from ori.reasoning.tier_c_recovery_context import notice_delivery, recovery_context
from ori.runtime import OriRuntime
from ori.startup_stages import StartupContext
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.config_record import record_a_previous_start
from tests.conftest import _mark_startup_complete
from tests.waiting import wait_until

ROOT = Path(__file__).resolve().parents[1]
OPERATOR = "+2348000000001"
CREATED_AT = 1_787_000_000_000


def _config(tmp_path: Path) -> Path:
    cfg = tmp_path / "ori.yaml"
    cfg.write_text(
        textwrap.dedent(f"""\
            device:
              id: dev-recovery-01
              name: Recovery
              location: Test Lab
              deployment_profile: development
            sensors:
              - id: cpu
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 100
            skills: []
            reasoning:
              default_tier: rule
            actions:
              primary_alert_channel: sms
              operator_contact: "{OPERATOR}"
              alert_outbox:
                retry_interval_minutes: 0.002
              whatsapp:
                enabled: false
              sms:
                enabled: true
                transport: ip
                AT_API_KEY: "test-key"
                AT_USERNAME: "sandbox"
                AT_SENDER_ID: ""
            logging:
              file: {tmp_path / "ori.log"}
            """),
        encoding="utf-8",
    )
    return cfg


class _HeldSend:
    """Africa's Talking's synchronous `SMS.send`, blocked until released.

    The hold has no timeout: every test that holds it releases it in its
    `finally`, so an inline send fails the test's own wait, never the hold's.
    """

    def __init__(self, *, held: bool = True) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        if not held:
            self.release.set()
        self.messages: list[str] = []

    def safe_defaults(self) -> list[str]:
        """The safe-default notices sent, apart from the proposal's closing notice."""
        return [m for m in self.messages if "safe default" in m]

    def __call__(self, message: str, *_: object, **__: object) -> dict[str, object]:
        self.messages.append(message)
        self.entered.set()
        self.release.wait()
        return {
            "SMSMessageData": {
                "Recipients": [{"status": "Success", "messageId": "ATXid_1"}]
            }
        }


async def _open_proposal(tmp_path: Path, *, closed: bool = False) -> None:
    """Proposal P1330 left open; with *closed*, closed with its intent pending.

    The closed form is what a process leaves when it dies between the close
    and the safe default's first attempt: an intent and no outbox row.
    """
    store = StateStore(str(tmp_path / "ori_state.db"))
    await store.open()
    try:
        assert (
            await store.create_tier_c_proposal(
                proposal_id="P1330",
                device_id="dev-recovery-01",
                action="trip_relay",
                target="relay-gpio-26",
                zone_id="zone-a",
                outcome="open_protected_circuit",
                trigger_name="overcurrent",
                safe_default_action="alert_sms",
                binding_digest="sha256:" + "b" * 64,
                authority_json="{}",
                created_at_ms=CREATED_AT,
                expires_at_ms=now_ms() + 300_000,
            )
            == "committed"
        )
        if closed:
            assert await store.advance_tier_c_proposal(
                "P1330",
                "proposal_aborted_restart",
                from_states=("proposed",),
                reason="runtime_restart",
                safe_default_action="alert_sms",
            )
    finally:
        await store.close()
    record_a_previous_start("dev-recovery-01")


def _rows(tmp_path: Path, query: str) -> list[sqlite3.Row]:
    conn = sqlite3.connect(str(tmp_path / "ori_state.db"))
    conn.row_factory = sqlite3.Row
    try:
        return list(conn.execute(query).fetchall())
    finally:
        conn.close()


def _outbox(tmp_path: Path) -> list[sqlite3.Row]:
    return _rows(tmp_path, "SELECT * FROM alert_outbox")


def _intent(tmp_path: Path) -> str:
    (row,) = _rows(tmp_path, "SELECT outcome FROM tier_c_safe_default_intents")
    return str(row["outcome"])


def _executed_actions(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every action any dispatcher hands an executor, in order."""
    actions: list[str] = []
    real = ActionDispatcher._execute_immediately

    async def spy(
        self: ActionDispatcher, action: str, tier: str, context: SkillContext
    ) -> ActionResult:
        actions.append(action)
        return await real(self, action, tier, context)

    monkeypatch.setattr(ActionDispatcher, "_execute_immediately", spy)
    return actions


async def _run_start(
    tmp_path: Path, held: _HeldSend | None = None
) -> tuple[Any, asyncio.Event, asyncio.Task[None]]:
    """A started runtime, the event its sensors stage sets, and its start task.

    With *held*, the sensors stage must come before any safe-default notice
    enters the held send: a recovery that sends inline fails here, at once.
    """
    runtime: Any = OriRuntime(config_path=str(_config(tmp_path)))
    sensors = asyncio.Event()
    stage = runtime._stage_sensors
    sent_before_sensors: list[list[str]] = []

    async def sensors_stage(context: StartupContext) -> None:
        if held is not None:
            sent_before_sensors.append(held.safe_defaults())
        sensors.set()
        await stage(context)

    runtime._stage_sensors = sensors_stage
    complete = _mark_startup_complete(runtime)
    task = asyncio.ensure_future(runtime.start())
    if held is not None:
        try:
            await wait_until(
                lambda: sensors.is_set() or held.safe_defaults(),
                what="the sensors stage while the provider is held",
            )
            seen = (
                sent_before_sensors[0] if sent_before_sensors else held.safe_defaults()
            )
            assert seen == [], (
                "recovery entered the held provider send before the sensors stage"
            )
        except BaseException:
            held.release.set()
            await asyncio.wait_for(complete.wait(), timeout=60)
            await _stop(runtime, task)
            raise
    await asyncio.wait_for(complete.wait(), timeout=60)
    assert not task.done()
    return runtime, sensors, task


async def _stop(runtime: OriRuntime, task: asyncio.Task[None]) -> None:
    await runtime.stop()
    await asyncio.wait_for(task, timeout=60)


async def test_a_held_provider_does_not_hold_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    await _open_proposal(tmp_path)
    send = _HeldSend()
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    actions = _executed_actions(monkeypatch)
    runtime = task = None
    try:
        runtime, sensors, task = await _run_start(tmp_path, send)
        assert sensors.is_set()
        assert not send.release.is_set()
        (row,) = _outbox(tmp_path)
        assert row["channel"] == "sms" and row["recipient"] == OPERATOR
        assert row["intent"] == "tier_a_alert" and row["action_tier"] == "A"
        assert row["notice_kind"] == "protection_degraded"
        assert row["trigger_name"] == "overcurrent"
        assert row["original_ts"] == CREATED_AT
        assert row["report_alert_id"]
        assert row["accepted_at_ms"] is None
        assert "proposal P1330" in row["message"]
        assert _intent(tmp_path) == "executed"
        (proposal,) = _rows(tmp_path, "SELECT decision_state FROM tier_c_proposals")
        assert proposal["decision_state"] == "proposal_aborted_restart"

        # The outbox loop makes the first attempt, and records it once released.
        await wait_until(send.safe_defaults, what="the outbox loop's send")
        assert _outbox(tmp_path)[0]["accepted_at_ms"] is None
        send.release.set()
        await wait_until(
            lambda: _outbox(tmp_path)[0]["accepted_at_ms"] is not None,
            what="the queued notice's acceptance",
        )
        (row,) = _outbox(tmp_path)
        assert row["provider_message_id"] == "ATXid_1"
        (notice,) = send.safe_defaults()
        assert "proposal P1330" in notice
        assert actions == ["alert_sms"]
    finally:
        send.release.set()
        if runtime is not None and task is not None:
            await _stop(runtime, task)


async def test_a_restart_inside_the_settlement_holds_the_notice_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    await _open_proposal(tmp_path)
    send = _HeldSend()
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    actions = _executed_actions(monkeypatch)
    real_mark = StateStore.mark_tier_c_safe_default_intent

    async def lost(self: StateStore, *_: object) -> None:
        raise sqlite3.OperationalError("the process ended here")

    # The outbox row commits and the intent is never settled: what a crash
    # between the two leaves.
    monkeypatch.setattr(StateStore, "mark_tier_c_safe_default_intent", lost)
    runtime, _, task = await _run_start(tmp_path, send)
    try:
        assert len(_outbox(tmp_path)) == 1
        assert _intent(tmp_path) == "pending"
    finally:
        send.release.set()
        await _stop(runtime, task)

    monkeypatch.setattr(StateStore, "mark_tier_c_safe_default_intent", real_mark)
    send.release.clear()
    runtime, _, task = await _run_start(tmp_path, send)
    try:
        assert len(_outbox(tmp_path)) == 1
        assert _intent(tmp_path) == "executed"
        (proposal,) = _rows(tmp_path, "SELECT decision_state FROM tier_c_proposals")
        assert proposal["decision_state"] == "proposal_aborted_restart"
        # The safe default is attempted again while its intent stays pending,
        # as the intent permits, and finds its row; nothing physical runs.
        assert set(actions) == {"alert_sms"} and len(actions) >= 2
    finally:
        send.release.set()
        await _stop(runtime, task)


async def test_a_resumed_intent_is_queued_before_the_sensors_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    await _open_proposal(tmp_path, closed=True)
    send = _HeldSend()
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    actions = _executed_actions(monkeypatch)
    runtime = task = None
    try:
        # Only the resumed intent settles here: the proposal is already closed.
        runtime, _, task = await _run_start(tmp_path, send)
        (row,) = _outbox(tmp_path)
        assert row["original_ts"] == CREATED_AT
        assert row["accepted_at_ms"] is None
        assert _intent(tmp_path) == "executed"
        assert actions == ["alert_sms"]
        send.release.set()
        await wait_until(
            lambda: _outbox(tmp_path)[0]["accepted_at_ms"] is not None,
            what="the queued notice's acceptance",
        )
        assert len(send.safe_defaults()) == 1
    finally:
        send.release.set()
        if runtime is not None and task is not None:
            await _stop(runtime, task)


async def test_a_stop_interrupted_inside_the_settlement_holds_the_notice_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    send = _HeldSend(held=False)
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    actions = _executed_actions(monkeypatch)
    real_mark = StateStore.mark_tier_c_safe_default_intent

    async def lost(self: StateStore, *_: object) -> None:
        raise sqlite3.OperationalError("the process ended here")

    runtime, _, task = await _run_start(tmp_path)
    try:
        assert (
            await runtime._state_store.create_tier_c_proposal(
                proposal_id="P1332",
                device_id="dev-recovery-01",
                action="trip_relay",
                zone_id="zone-a",
                outcome="open_protected_circuit",
                trigger_name="overcurrent",
                safe_default_action="alert_sms",
                created_at_ms=CREATED_AT,
                expires_at_ms=now_ms() + 300_000,
            )
            == "committed"
        )
        # The stop closes the proposal and sends its notice inline; the intent
        # is never settled, as a process that dies after the row would leave it.
        monkeypatch.setattr(StateStore, "mark_tier_c_safe_default_intent", lost)
    finally:
        await _stop(runtime, task)
    (row,) = _outbox(tmp_path)
    assert row["original_ts"] == CREATED_AT
    assert _intent(tmp_path) == "pending"

    monkeypatch.setattr(StateStore, "mark_tier_c_safe_default_intent", real_mark)
    runtime, _, task = await _run_start(tmp_path)
    try:
        # The resumed intent finds the stop's row: one obligation, one row.
        assert len(_outbox(tmp_path)) == 1
        assert _intent(tmp_path) == "executed"
        (proposal,) = _rows(tmp_path, "SELECT decision_state FROM tier_c_proposals")
        assert proposal["decision_state"] == "proposal_aborted_restart"
        assert actions == ["alert_sms", "alert_sms"]
        assert len(send.safe_defaults()) == 1
    finally:
        await _stop(runtime, task)


async def test_a_live_attempt_interrupted_before_settling_holds_the_notice_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The live event's time and text are not the resumed intent's; the proposal is."""
    monkeypatch.chdir(tmp_path)
    send = _HeldSend(held=False)
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    actions = _executed_actions(monkeypatch)
    real_mark = StateStore.mark_tier_c_safe_default_intent

    async def lost(self: StateStore, *_: object) -> None:
        raise sqlite3.OperationalError("the process ended here")

    runtime, _, task = await _run_start(tmp_path)
    try:
        store, dispatcher = runtime._state_store, runtime._dispatcher
        assert (
            await store.create_tier_c_proposal(
                proposal_id="P1454",
                device_id="dev-recovery-01",
                action="trip_relay",
                zone_id="zone-a",
                outcome="open_protected_circuit",
                trigger_name="overcurrent",
                safe_default_action="alert_sms",
                created_at_ms=CREATED_AT,
                expires_at_ms=CREATED_AT + 300_000,
            )
            == "committed"
        )
        live = SkillContext(
            skill=None,
            event=OriEvent(
                event_id="live-1",
                event_type="sensor.reading",
                device_id="dev-recovery-01",
                sensor_id="load-current",
                timestamp=CREATED_AT - 1_000,
                reading=None,
                received_at_ms=CREATED_AT - 500,
            ),
            state_store=store,
            trigger_name="overcurrent",
        )
        await dispatcher._close_unapproved(
            store, "P1454", PROPOSAL_EXPIRED, "", "alert_sms"
        )
        monkeypatch.setattr(StateStore, "mark_tier_c_safe_default_intent", lost)
        await dispatcher._safe_default_intent(
            store, "P1454", "alert_sms", live, reason=PROPOSAL_EXPIRED
        )
    finally:
        await _stop(runtime, task)
    (row,) = _outbox(tmp_path)
    assert row["notice_kind"] == "protection_degraded"
    assert row["original_ts"] == CREATED_AT - 1_000
    assert _intent(tmp_path) == "pending"

    monkeypatch.setattr(StateStore, "mark_tier_c_safe_default_intent", real_mark)
    runtime, _, task = await _run_start(tmp_path)
    try:
        assert len(_outbox(tmp_path)) == 1
        assert _intent(tmp_path) == "executed"
        assert actions == ["alert_sms", "alert_sms"]
        assert len(send.safe_defaults()) == 1
    finally:
        await _stop(runtime, task)


async def test_a_failed_enqueue_is_recorded_as_a_failed_safe_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    await _open_proposal(tmp_path)
    send = _HeldSend(held=False)
    monkeypatch.setattr(africastalking.SMSService, "send", send)

    async def refuse(self: StateStore, **_: object) -> bool:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(StateStore, "enqueue_alert", refuse)
    runtime, sensors, task = await _run_start(tmp_path)
    try:
        assert sensors.is_set()
        assert _outbox(tmp_path) == []
        assert _intent(tmp_path) == "failed"
        assert send.safe_defaults() == []
    finally:
        await _stop(runtime, task)


async def test_an_alert_outside_recovery_still_sends_inline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    send = _HeldSend()
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    runtime, _, task = await _run_start(tmp_path)
    alert = None
    try:
        event = OriEvent(
            event_id="e1",
            event_type="sensor.reading",
            device_id="dev-recovery-01",
            sensor_id="cpu",
            timestamp=now_ms(),
            reading=None,
            context={"operator_message": "ORI: a Tier A notice"},
        )
        alert = asyncio.ensure_future(
            runtime._dispatcher._execute_immediately(
                "alert_sms",
                ActionTier.INFORMATIONAL,
                SkillContext(skill=None, event=event, state_store=None),
            )
        )
        await wait_until(send.entered.is_set, what="the inline first attempt")
        assert not alert.done()
        assert runtime._alert_first_attempts  # held by the inline attempt
        send.release.set()
        result = await asyncio.wait_for(alert, timeout=30)
        assert result.executed
        (row,) = _outbox(tmp_path)
        assert row["accepted_at_ms"] is not None
    finally:
        send.release.set()
        if alert is not None:
            await asyncio.wait_for(alert, timeout=30)
        await _stop(runtime, task)


async def test_a_proposal_closed_at_a_graceful_stop_still_sends_inline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    send = _HeldSend(held=False)
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    runtime, _, task = await _run_start(tmp_path)
    try:
        await runtime._state_store.create_tier_c_proposal(
            proposal_id="P1331",
            device_id="dev-recovery-01",
            action="trip_relay",
            zone_id="zone-a",
            outcome="open_protected_circuit",
            safe_default_action="alert_sms",
            created_at_ms=CREATED_AT,
            expires_at_ms=now_ms() + 300_000,
        )
    finally:
        await _stop(runtime, task)
    (notice,) = send.safe_defaults()
    assert "proposal P1331" in notice
    (row,) = _outbox(tmp_path)
    assert row["accepted_at_ms"] is not None


async def test_queue_only_with_no_store_reports_nothing_queued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    send = _HeldSend(held=False)
    monkeypatch.setattr(africastalking.SMSService, "send", send)
    runtime, _, task = await _run_start(tmp_path)
    store = runtime._state_store
    try:
        runtime._state_store = None
        queued = await runtime._send_or_queue_alert(
            channel="sms",
            message="ORI: proposal P0 runtime restart; safe default alert_sms.",
            recipient=OPERATOR,
            action_tier="A",
            trigger_name="overcurrent",
            original_ts=CREATED_AT,
            received_at_ms=CREATED_AT,
            alert_sender=runtime._alert_sender,
            delivery=NoticeDelivery.QUEUE_ONLY,
        )
        assert queued is False
        assert send.messages == []
    finally:
        runtime._state_store = store
        await _stop(runtime, task)


def test_only_recovery_at_start_asks_for_queue_only() -> None:
    assert notice_delivery(None) is NoticeDelivery.SEND_NOW
    plain = SkillContext(skill=None, event=None, state_store=None)  # type: ignore[arg-type]
    assert notice_delivery(plain) is NoticeDelivery.SEND_NOW
    assert notice_delivery(recovery_context(None, {}, "t")) is NoticeDelivery.SEND_NOW
    queued = recovery_context(
        None, {"created_at_ms": 5}, "t", delivery=NoticeDelivery.QUEUE_ONLY
    )
    assert notice_delivery(queued) is NoticeDelivery.QUEUE_ONLY
    assert queued.event.timestamp == queued.event.received_at_ms == 5
    # Every recovered context takes the proposal's time, whatever its delivery.
    sent = recovery_context(None, {"created_at_ms": 5}, "t")
    assert sent.event.timestamp == sent.event.received_at_ms == 5

    # Every use of the queue-only member in ori/: its definition, its consumer,
    # and the dispatcher's alias, which only start recovery reads.
    users = sorted(
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "ori").rglob("*.py")
        if "QUEUE_ONLY" in path.read_text(encoding="utf-8")
    )
    assert users == [
        "ori/actions/alert_delivery.py",
        "ori/reasoning/action_dispatcher/_dispatcher.py",
        "ori/runtime/_alerts.py",
    ]
    tree = ast.parse(
        (ROOT / "ori/reasoning/action_dispatcher/_dispatcher.py").read_text()
    )
    readers = {
        func.name
        for func in ast.walk(tree)
        if isinstance(func, ast.AsyncFunctionDef | ast.FunctionDef)
        for node in ast.walk(func)
        if isinstance(node, ast.Name) and node.id == "_QUEUE"
    }
    assert readers == {"recover_tier_c_at_start"}
