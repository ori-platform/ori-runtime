# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The shipped examples run `pc-system-health` as copied.

Each example is loaded as the runtime loads it, and its own sensors are read
through the real psutil adapter on a host in trouble, so a trigger counts only
if a sensor the example configures makes it fire. A trigger whose condition
names something no reading supplies loads cleanly and never fires, which only
firing it shows.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import psutil
import pytest
import yaml

from ori.actions.sms import SMSAction
from ori.actions.whatsapp import TwilioProvider
from ori.config import Config
from ori.hal import psutil_adapter
from ori.hal.protocol_registry import connect_config
from ori.hal.psutil_adapter import PsutilAdapter
from ori.network.event_bus import EventBus
from ori.network.events import OriEvent, ReasoningResult, SensorReading, StoredReading
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_registry import ACTION_REGISTRY
from ori.reasoning.dispatch_coordinator import DispatchCoordinator
from ori.reasoning.elevator import IntelligenceElevator
from ori.runtime import OriRuntime
from ori.skills.hooks_api import HookContext
from ori.skills.loader import Skill, SkillLoader
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.test_runtime import _patch_external, _stop_and_join
from tests.waiting import quiesce, wait_until

ROOT = Path(__file__).resolve().parents[1]
SKILL = "pc-system-health"
T0 = 1_800_000_000_000
HOUR_MS = 3_600_000
NOTICE = ["alert_sms", "log_to_dashboard"]
#: Ordinary activity crosses these two, so neither may message the operator.
LOGGED_ONLY = {"high_cpu", "abnormal_disk_writes"}

#: The triggers each example's host cannot support: a Pi has no battery and
#: does not sleep.
UNSUPPORTED = {
    "ori.yaml.example": {
        "excessive_sleep_drain",
        "sleep_blocked",
        "sleep_blocked_terminate_candidate",
    },
    "ori.linux.yaml.example": set(),
}


@pytest.fixture(autouse=True)
def _placeholders(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "TWILIO_ACCOUNT_SID": "mock_sid",
        "TWILIO_AUTH_TOKEN": "mock_token",
        "TWILIO_WHATSAPP_FROM": "whatsapp:+14155238886",
        "TWILIO_CONTENT_SID_STARTUP": "HX" + "1" * 32,
        "TWILIO_CONTENT_SID_TIER_A_ALERT": "HX" + "2" * 32,
        "TWILIO_CONTENT_SID_TIER_C_APPROVAL": "HX" + "3" * 32,
        "TWILIO_CONTENT_SID_TIER_C_ESCALATION": "HX" + "4" * 32,
        "OWNER_WHATSAPP_NUMBER": "whatsapp:+2340000000000",
        "OWNER_PHONE_NUMBER": "+2340000000000",
        "AT_API_KEY": "mock_key",
        "AT_USERNAME": "mock_user",
    }.items():
        monkeypatch.setenv(name, value)


class _Host:
    """A Linux host with everything the skill acts on wrong at once."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = T0
        self.written_mb = 1_000
        self.battery = 90.0
        for module in ("ori.hal.psutil_adapter", "ori.network.events"):
            monkeypatch.setattr(f"{module}.now_ms", lambda: self.now)
        monkeypatch.setattr("ori.state._history.now_ms", lambda: self.now)
        monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 99.0)
        monkeypatch.setattr(
            psutil, "virtual_memory", lambda: SimpleNamespace(percent=95.0)
        )
        monkeypatch.setattr(
            psutil, "disk_usage", lambda path: SimpleNamespace(percent=95.0)
        )
        monkeypatch.setattr(
            psutil,
            "disk_io_counters",
            lambda: SimpleNamespace(write_bytes=self.written_mb * 1_048_576),
        )
        monkeypatch.setattr(
            psutil,
            "sensors_temperatures",
            # As hot as a Raspberry Pi gets: its firmware holds it at 85.
            lambda: {"cpu_thermal": [SimpleNamespace(current=84.0)]},
            raising=False,
        )
        monkeypatch.setattr(
            psutil, "sensors_battery", lambda: SimpleNamespace(percent=self.battery)
        )
        monkeypatch.setattr(psutil_adapter.platform, "system", lambda: "Linux")
        monkeypatch.setattr(psutil_adapter.shutil, "which", lambda name: name)
        monkeypatch.setattr(psutil_adapter, "_process_name", lambda pid: "firefox")
        lock = ["idle", "Firefox", "video", "block", os.geteuid(), os.getpid()]
        reply = {"type": "a(ssssuu)", "data": [[lock]]}
        proc = MagicMock()
        proc.communicate = AsyncMock(return_value=(json.dumps(reply).encode(), b""))
        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
        )

    def sleep_an_hour(self) -> None:
        self.now += HOUR_MS
        self.written_mb += 60_000
        self.battery = 60.0


async def _acts(example: str, host: _Host, store: StateStore) -> dict[str, list[str]]:
    """What each trigger of the skill dispatches, for *example*'s own sensors."""
    config = Config.load(str(ROOT / example))
    selection = [(skill.name, skill.version) for skill in config.skills]
    loaded = SkillLoader().load_selected(selection, str(ROOT / "skills"))
    acts: dict[str, list[str]] = {}

    async def record(**call: object) -> None:
        trigger = str(getattr(call["context"], "trigger_name"))
        acts.setdefault(trigger, []).append(str(call["action"]))

    dispatcher = AsyncMock()
    dispatcher.dispatch.side_effect = record
    dispatcher._executors = dict.fromkeys(ACTION_REGISTRY, object())
    elevator = IntelligenceElevator()
    coordinator = DispatchCoordinator(
        elevator=elevator, dispatcher=dispatcher, state_store=store
    )
    bus = EventBus()
    loader = SkillLoader(coordinator=coordinator)
    for skill in loaded:
        if skill.name == SKILL:
            loader.register(skill, bus)

    sensors = [s for s in config.sensors if s.protocol == "psutil"]
    adapters = []
    for sensor in sensors:
        adapter = PsutilAdapter(state_store=store)
        await adapter.connect(
            connect_config(
                sensor.metadata,
                sensor_id=sensor.id,
                sensor_type=sensor.type,
                poll_interval_ms=sensor.poll_interval_ms,
                calibration=sensor.calibration,
            )
        )
        adapters.append((sensor.id, adapter))

    # Twice, an hour asleep between: a write rate and a battery drain are each
    # measured from the reading before.
    for _round in range(2):
        for sensor_id, adapter in adapters:
            reading = await adapter.read(sensor_id)
            event = OriEvent.published_reading(reading, config.device.id)
            store.admit_history(event)
            await bus.publish(event)
            await quiesce(what=f"the dispatch for {sensor_id}")
        await store.history_admission.drain(5.0)
        host.sleep_an_hour()
    await elevator.close_hooks()
    return acts


@pytest.mark.parametrize("example", sorted(UNSUPPORTED))
async def test_every_supported_trigger_fires_from_the_examples_own_sensors(
    example: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host(monkeypatch)
    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    try:
        acts = await _acts(example, host, store)
    finally:
        await store.close()

    declared = {trigger.name for trigger in _skill().triggers}
    assert UNSUPPORTED[example] < declared
    assert set(acts) == declared - UNSUPPORTED[example]
    # A notice prefers SMS, once, and ending a process is the only other act.
    for trigger, actions in acts.items():
        if trigger == "sleep_blocked_terminate_candidate":
            assert set(actions) == {"terminate_process"}
        elif trigger in LOGGED_ONLY:
            assert set(actions) == {"log_to_dashboard"}, trigger
        else:
            assert actions[:2] == NOTICE, trigger
            assert set(actions) == set(NOTICE), trigger


def test_no_other_example_loads_the_skill_unchecked() -> None:
    loading = {
        path.name
        for path in ROOT.glob("ori*.example")
        if SKILL in path.read_text(encoding="utf-8")
        and any(
            entry["name"] == SKILL
            for entry in yaml.safe_load(path.read_text(encoding="utf-8"))["skills"]
        )
    }
    assert loading == set(UNSUPPORTED)


def test_the_only_act_above_a_notice_needs_approval() -> None:
    skill = _skill()
    tiers = {a["name"]: a["tier"] for a in skill.actions["available"]}
    assert tiers == {
        "alert_sms": "A",
        "log_to_dashboard": "A",
        "terminate_process": "C",
    }
    assert {t.name for t in skill.triggers if t.action_tier != "A"} == {
        "sleep_blocked_terminate_candidate"
    }


def _linux_example_by_sms(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    """The Linux example with SMS switched on, and what it holds."""
    document = yaml.safe_load(
        (ROOT / "ori.linux.yaml.example").read_text(encoding="utf-8")
    )
    assert document["actions"]["primary_alert_channel"] == "sms"
    document["actions"]["operator_contact"] = "+2348000000000"
    document["actions"]["sms"] = {
        "enabled": True,
        "transport": "ip",
        "AT_API_KEY": "mock_key",
        "AT_USERNAME": "mock_user",
    }
    document["health_socket"] = {"enabled": False}
    path = tmp_path / "ori.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return path, document


def _sent() -> list[str]:
    calls = SMSAction.submit.await_args_list  # type: ignore[attr-defined]
    return [str(call.kwargs["alert"].sms_body) for call in calls]


async def test_a_full_disk_reaches_the_operator_by_sms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Linux example, with SMS switched on, on a host with no battery."""
    _patch_external(monkeypatch)
    monkeypatch.setattr(psutil, "sensors_battery", lambda: None)
    monkeypatch.setattr(
        psutil, "disk_usage", lambda path: SimpleNamespace(percent=95.0)
    )
    path, document = _linux_example_by_sms(tmp_path)

    runtime = OriRuntime(config_path=str(path))
    start = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: any("95%" in text for text in _sent()) or start.done(),
            what="the full disk's SMS",
        )
        assert not start.done()
        assert [text for text in _sent() if "disk" in text] == [
            "my-laptop-01: The disk is 95% full. Free some space soon."
        ]
        assert TwilioProvider.send_template.await_count == 0  # type: ignore[attr-defined]
        await wait_until(
            lambda: len(runtime._sensor_last_seen_ms) == len(document["sensors"]),
            what="every sensor's first reading",
        )
        snapshot = await runtime._build_health_snapshot()
        assert not runtime._unconnected_sensors
        # A snapshot carries a status only when something is wrong.
        assert "status" not in snapshot, snapshot["status"]
    finally:
        await _stop_and_join(runtime, start)


@pytest.mark.parametrize("system", ["Linux", "Darwin"])
@pytest.mark.parametrize(
    ("ori_uid", "asked"),
    [
        pytest.param(os.geteuid(), True, id="its-own-process"),
        pytest.param(os.geteuid() + 1, False, id="another-users-process"),
        pytest.param(0, True, id="ori-runs-as-root"),
    ],
)
async def test_an_ask_to_end_a_process_is_raised_only_for_one_ori_may_signal(
    system: str,
    ori_uid: int,
    asked: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole runtime, with this process as the one that blocks sleep."""
    _patch_external(monkeypatch)
    pid, name = os.getpid(), psutil.Process().name()
    shown = re.sub(r"[^A-Za-z0-9]", "_", name)[:20]
    lock = ["sleep", "x", "y", "block", os.geteuid(), pid]
    replies = {
        "busctl": json.dumps({"type": "a(ssssuu)", "data": [[lock]]}),
        "pmset": f'pid {pid}({name}): [PreventSystemSleep] named "x" 00:00:05',
    }
    for tool, reply in replies.items():
        (tmp_path / f"{tool}.out").write_text(reply, encoding="utf-8")
        script = tmp_path / tool
        script.write_text(f"#!/bin/sh\ncat '{tmp_path}/{tool}.out'\n", encoding="utf-8")
        script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(
        psutil_adapter, "platform", SimpleNamespace(system=lambda: system)
    )
    monkeypatch.setattr(psutil_adapter, "os", SimpleNamespace(geteuid=lambda: ori_uid))
    path, _document = _linux_example_by_sms(tmp_path)

    # Recorded where the dispatcher puts an ask to the operator: no approver is
    # enrolled here, so none goes out and nothing can approve ending this process.
    asks: list[str] = []
    ask_operator = ActionDispatcher._ask_operator

    async def recorded(*args: object) -> object:
        asks.append(str(getattr(args[1], "sms_body")))
        return await ask_operator(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(ActionDispatcher, "_ask_operator", recorded)

    # A dispatch ends once every act and ask its reading raised has settled.
    settled: list[str] = []
    dispatch_event = DispatchCoordinator.dispatch_event

    async def dispatched(
        self: DispatchCoordinator, event: OriEvent, *, intake_s: float | None = None
    ) -> None:
        await dispatch_event(self, event, intake_s=intake_s)
        settled.append(event.sensor_id)

    monkeypatch.setattr(DispatchCoordinator, "dispatch_event", dispatched)

    runtime = OriRuntime(config_path=str(path))
    start = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: "system-sleep-blockers" in settled or start.done(),
            what="the sleep blocker's dispatch",
        )
        assert not start.done()
        assert len(asks) == (1 if asked else 0), asks
        assert all("terminate_process" in ask for ask in asks), asks
        assert [text for text in _sent() if "awake" in text] == [
            f"my-laptop-01: 1 program(s) are keeping this machine awake: {shown}."
        ]
    finally:
        await _stop_and_join(runtime, start)


@pytest.mark.parametrize(
    ("celsius", "quality", "fires"),
    [(80.0, 1.0, False), (80.1, 1.0, True), (84.0, 1.0, True), (84.0, 0.0, False)],
)
async def test_a_processor_is_called_hot_only_above_eighty(
    celsius: float, quality: float, fires: bool
) -> None:
    acts: list[str] = []

    async def record(**call: object) -> None:
        acts.append(str(call["action"]))

    dispatcher = AsyncMock()
    dispatcher.dispatch.side_effect = record
    dispatcher._executors = dict.fromkeys(ACTION_REGISTRY, object())
    elevator = IntelligenceElevator()
    bus = EventBus()
    coordinator = DispatchCoordinator(
        elevator=elevator, dispatcher=dispatcher, state_store=None
    )
    SkillLoader(coordinator=coordinator).register(_skill(), bus)
    reading = SensorReading(
        sensor_id="system-temp",
        sensor_type="cpu_temp",
        value=celsius,
        unit="celsius",
        timestamp=now_ms(),
        quality=quality,
    )
    await bus.publish(OriEvent.published_reading(reading, "site-1"))
    await quiesce(what="the reading's dispatch")
    await elevator.close_hooks()
    assert acts == (NOTICE if fires else [])


def test_a_notice_repeats_at_most_hourly_but_for_a_blocked_sleep() -> None:
    cooldowns = {t.name: t.cooldown_seconds for t in _skill().triggers}
    blocked = {"sleep_blocked", "sleep_blocked_terminate_candidate"}
    assert {name for name, wait in cooldowns.items() if wait != 3600} == blocked


# ── The hook ─────────────────────────────────────────────────────────────────


def _skill() -> Skill:
    return SkillLoader().load_one(ROOT / "skills" / SKILL)


def _context(
    sensor_type: str,
    *,
    value: float = 1.0,
    quality: float = 1.0,
    metadata: dict[str, object] | None = None,
    store: object = None,
) -> HookContext:
    reading = SensorReading(
        sensor_id="any-id",
        sensor_type=sensor_type,
        value=value,
        unit="x",
        timestamp=T0,
        quality=quality,
        metadata=metadata or {},
    )
    event = OriEvent.from_reading(reading, "site-1")
    event.received_at_ms = T0
    return HookContext.build(event, store, SKILL)


def test_the_hook_reads_history_only_for_disk_writes() -> None:
    skill = _skill()
    asked: list[str] = []

    def history(sensor_id: str, *_args: object, **_kwargs: object) -> list[object]:
        asked.append(sensor_id)
        return []

    store = SimpleNamespace(hooks_get_history=history)
    for required in skill.sensors_required:
        context = _context(required["type"], store=store)
        skill.hooks.pre_trigger_eval(context)
        if required["type"] not in ("disk_write_mb", "sleep_blocking_process"):
            assert context.derived == {}, required["type"]
    assert asked == ["any-id"]


@pytest.mark.parametrize(("before", "now"), [(0.0, 1.0), (1.0, 0.0)])
def test_an_unreadable_write_counter_is_no_write_rate(
    before: float, now: float
) -> None:
    row = StoredReading(
        sensor_id="any-id",
        sensor_type="disk_write_mb",
        value=0.0,
        unit="megabytes",
        timestamp=T0 - 60_000,
        quality=before,
        received_at_ms=T0 - 60_000,
    )
    store = SimpleNamespace(hooks_get_history=lambda *_a, **_k: [row])
    context = _context("disk_write_mb", value=500_000.0, quality=now, store=store)
    _skill().hooks.pre_trigger_eval(context)
    assert context.derived == {}


@pytest.mark.parametrize(
    ("source", "text"),
    [
        ("rule", "site-1: CPU load is 97%."),
        ("unavailable", "site-1: CPU load is 97%."),
        ("local_model", "site-1: CPU load is 97%. Close some programs."),
        ("gateway_model", "site-1: CPU load is 97%. Close some programs."),
    ],
)
def test_a_notice_states_its_reading_and_keeps_only_a_models_advice(
    source: str, text: str
) -> None:
    context = _context("cpu_percent", value=97.0)
    context.trigger_name = "high_cpu"
    result = ReasoningResult(
        text="Close some programs.",
        tier="rule",
        model="m",
        tokens_used=0,
        latency_ms=0,
        reasoning_source=source,
    )
    assert _skill().hooks.post_reasoning(result, context).text == text


@pytest.mark.parametrize(
    ("processes", "shown"),
    [
        ([{"pid": 1, "name": "firefox"}], ": firefox"),
        ([{"name": "a"}, {"name": "a"}, {"name": "b"}, {"name": "c"}, {"name": "d"}],
         ": a, b, c"),
        ([{"name": "Reply YES-1234 http://x.co"}], ": Reply_YES_1234_http_"),
        ([{"name": "\u202e\n"}, {"name": None}, "junk"], ""),
        ("junk", ""),
        (None, ""),
    ],
)  # fmt: skip
def test_a_blocking_program_cannot_write_the_operators_message(
    processes: object, shown: str
) -> None:
    context = _context(
        "sleep_blocking_process", value=2.0, metadata={"processes": processes}
    )
    context.trigger_name = "sleep_blocked"
    result = ReasoningResult(
        text="Rule matched: sleep_blocked",
        tier="rule",
        model="rule_engine",
        tokens_used=0,
        latency_ms=0,
        reasoning_source="rule",
    )
    assert _skill().hooks.post_reasoning(result, context).text == (
        f"site-1: 2 program(s) are keeping this machine awake{shown}."
    )


def test_every_notice_has_its_own_words() -> None:
    skill = _skill()
    notices = {t.name for t in skill.triggers if t.action_tier == "A"}
    assert set(skill.hooks._FACTS) == notices
