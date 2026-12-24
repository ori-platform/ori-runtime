# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Event intake is bounded below Tier D, and Tier D is attempted on every reading.

Readings enter through the EventBus into ``DispatchCoordinator.handle_event``,
as a sensor source publishes them. Lower-authority discovery is made slow with
a skill hook that blocks its thread and a history read that is slow to answer.
"""

from __future__ import annotations

import asyncio
import contextvars
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from ori.actions.alert_delivery import OutboundAlert
from ori.network.event_bus import EventBus
from ori.network.events import ActionResult, OriEvent, SensorReading
from ori.reasoning.dispatch_coordinator import DispatchCoordinator, SensorIntake
from ori.reasoning.dispatch_plan import (
    CLOSE_PROTECTED_CIRCUIT,
    OPEN_PROTECTED_CIRCUIT,
    BindingView,
    TriggerPlan,
    resource_identity,
)
from ori.reasoning.elevator import IntelligenceElevator, SkillContext
from ori.reasoning.resource_gate import (
    FORECLOSED_BY_COMPLETED_ACT,
    Admission,
    Contributor,
    GateDecision,
    ResourceGate,
    ResourceIdentity,
)
from ori.skills.hooks_api import HookContext
from ori.utils.time_utils import now_ms
from tests.firmware.unevaluated import unevaluated
from tests.waiting import HOLD_S, latency_bounds_apply, quiesce, wait_until

ZONE = ("local_gpio", "pin:26")
BOUND = BindingView(
    zone_identity_key=ZONE,
    binding_revision="7",
    consequence_by_outcome={
        OPEN_PROTECTED_CIRCUIT: "hard",
        CLOSE_PROTECTED_CIRCUIT: "hard",
    },
)
TRIP = 30.0
NORMAL = 5.0
#: The declared workload: sensors, readings per second each, and seconds.
SENSORS = 4
RATE_HZ = 50
BURST_S = 2.0
#: Publication to the Tier D attempt, under that workload.
_TIER_D_BOUND_S = 0.25
#: Live dispatch tasks per sensor under the workload: the event running its
#: lane, the one waiting, the lower act it scheduled, and readings still in
#: their Tier D phase. Unbounded intake holds one per reading published.
_TASKS_PER_SENSOR = 8


class _Skill:
    def __init__(
        self,
        name: str,
        triggers: list[dict[str, Any]],
        defaults: dict[str, list[str]],
        available: list[dict[str, str]],
        hook: Callable[[HookContext], None] | None = None,
    ) -> None:
        self.name = name
        self.version = "1.0.0"
        self.triggers = triggers
        self.actions = {"available": available, "defaults": defaults}
        self.config: dict[str, Any] = {}
        self.hooks: Any = (
            None if hook is None else SimpleNamespace(pre_trigger_eval=hook)
        )
        self.first_party = True
        self.sensors_required = [{"type": "current_clamp"}]


def _protector(cooldown: int = 0) -> _Skill:
    """A Tier D trip and its own notice, decided from the reading alone."""
    return _Skill(
        "protector",
        [
            {
                "name": "trip",
                "condition": f"value > {TRIP - 1}",
                "action_tier": "D",
                "bypass_llm": True,
                "cooldown_seconds": cooldown,
            }
        ],
        {"trip": ["close_gas_valve", "alert_sms"]},
        [
            {"name": "close_gas_valve", "tier": "D"},
            {"name": "alert_sms", "tier": "A"},
        ],
    )


def _observer(
    hook: Callable[[HookContext], None],
    cooldown: int = 0,
    action: str = "alert_whatsapp",
) -> _Skill:
    """A lower-authority trigger that needs its hook and history."""
    tier = "C" if action == "terminate_process" else "A"
    return _Skill(
        "observer",
        [
            {
                "name": "watch",
                "condition": "history.avg_24h('ct') >= 0 and value > 3.0",
                "action_tier": tier,
                "bypass_llm": True,
                "cooldown_seconds": cooldown,
            }
        ],
        {"watch": [action]},
        [{"name": action, "tier": tier}],
        hook=hook,
    )


class _SlowHistory:
    """A store whose history read answers after *delay_s*."""

    def __init__(self, delay_s: float = 0.02) -> None:
        self.delay_s = delay_s
        self.reads = 0

    async def avg_last_hours(self, *_args: object, **_kwargs: object) -> float:
        self.reads += 1
        await asyncio.sleep(self.delay_s)
        return 0.0

    async def get_history(self, *_args: object, **_kwargs: object) -> list[Any]:
        await asyncio.sleep(self.delay_s)
        return []


class _Hook:
    """A pre_trigger_eval hook that blocks its thread, recording each reading."""

    def __init__(self, hold_s: float = 0.02) -> None:
        self.hold_s = hold_s
        self.release = threading.Event()
        self.by_sensor: dict[str, list[str]] = {}
        self.inside: dict[str, int] = {}
        self.most_inside = 0
        self._lock = threading.Lock()

    def __call__(self, context: HookContext) -> None:
        event = context.event
        assert event is not None
        sensor = str(event.sensor_id)
        with self._lock:
            self.by_sensor.setdefault(sensor, []).append(str(event.event_id))
            self.inside[sensor] = self.inside.get(sensor, 0) + 1
            self.most_inside = max(self.most_inside, self.inside[sensor])
        self.release.wait(self.hold_s)
        with self._lock:
            self.inside[sensor] -= 1


class _Dispatcher:
    """Records each dispatch with its time; *slow* actions take *delay_s*."""

    def __init__(self, slow: tuple[str, ...] = (), delay_s: float = 0.05) -> None:
        self.calls: list[tuple[float, str, str, str]] = []
        self.release = asyncio.Event()
        self.held: set[str] = set()
        self._slow = slow
        self._delay_s = delay_s
        self._executors = dict.fromkeys(
            ("close_gas_valve", "alert_sms", "alert_whatsapp", "terminate_process"),
            object(),
        )
        self.refuse: set[str] = set()
        # Sensors whose acts wait on release, whatever the action.
        self.held_sensors: set[str] = set()
        self._inside: dict[tuple[str, str], int] = {}
        self.most_inside: dict[str, int] = {}

    async def dispatch(
        self, *, action: str, tier: str, context: SkillContext, result: object
    ) -> ActionResult:
        event = context.event
        self.calls.append(
            (time.monotonic(), action, str(event.sensor_id), str(event.event_id))
        )
        key = (action, str(event.sensor_id))
        self._inside[key] = self._inside.get(key, 0) + 1
        self.most_inside[action] = max(
            self.most_inside.get(action, 0), self._inside[key]
        )
        try:
            if action in self.held or str(event.sensor_id) in self.held_sensors:
                await self.release.wait()
            elif action in self._slow:
                await asyncio.sleep(self._delay_s)
        finally:
            self._inside[key] -= 1
        taken = (
            f"refused_{FORECLOSED_BY_COMPLETED_ACT}"
            if action in self.refuse
            else action
        )
        return ActionResult(
            action_name=action,
            tier=tier,
            executed=action not in self.refuse,
            approved=None,
            action_taken=taken,
            timestamp=now_ms(),
        )

    def events_for(self, action: str) -> list[str]:
        return [event_id for _, a, _, event_id in self.calls if a == action]


class _RecordingGate(ResourceGate):
    """Records which task opened and closed each scope, and when it closed."""

    def __init__(self) -> None:
        super().__init__()
        self.opened: dict[str, list[Any]] = {}
        self.closed: dict[str, list[Any]] = {}
        self.closed_at: dict[str, float] = {}

    def open_scope(self, scope: str) -> contextvars.Token[str]:
        self.opened.setdefault(scope, []).append(asyncio.current_task())
        return super().open_scope(scope)

    async def close_scope(
        self, scope: str, token: contextvars.Token[str] | None = None
    ) -> None:
        self.closed.setdefault(scope, []).append(asyncio.current_task())
        self.closed_at[scope] = time.monotonic()
        await super().close_scope(scope, token)


def _site(
    skills: list[_Skill],
    *,
    dispatcher: _Dispatcher | None = None,
    store: _SlowHistory | None = None,
    sensor_ids: list[str] | None = None,
) -> tuple[DispatchCoordinator, EventBus, _Dispatcher, _RecordingGate]:
    dispatcher = dispatcher or _Dispatcher()
    gate = _RecordingGate()
    coordinator = DispatchCoordinator(
        elevator=IntelligenceElevator(),
        dispatcher=dispatcher,
        state_store=store or _SlowHistory(),
        gate=gate,
    )
    coordinator.set_binding(BOUND)
    if sensor_ids is not None:
        coordinator.set_sensor_ids(sensor_ids)
    bus = EventBus()
    for skill in skills:
        coordinator.add_skill(skill)
        # One handler per skill, as the loader registers per trigger.
        bus.subscribe("current_clamp", coordinator.handle_event)
    return coordinator, bus, dispatcher, gate


def _reading(sensor_id: str, value: float) -> OriEvent:
    return OriEvent.from_reading(
        SensorReading(
            sensor_id=sensor_id,
            sensor_type="current_clamp",
            value=value,
            unit="ampere",
            timestamp=now_ms(),
            quality=1.0,
        ),
        "test-device",
    )


def _intake(coordinator: DispatchCoordinator, key: str | None) -> SensorIntake:
    return coordinator.intake().get(key, SensorIntake(0, None))


async def _settled(coordinator: DispatchCoordinator) -> None:
    await coordinator.drain(timeout=HOLD_S)
    await quiesce(what="the dispatch work the readings scheduled")


class TestABurstNeverDelaysTierD:
    async def test_every_trip_is_attempted_promptly_and_lower_work_stays_bounded(
        self,
    ) -> None:
        hook = _Hook(hold_s=0.03)
        store = _SlowHistory(delay_s=0.03)
        coordinator, bus, dispatcher, _gate = _site(
            [_protector(), _observer(hook)],
            dispatcher=_Dispatcher(slow=("alert_whatsapp",), delay_s=0.25),
            store=store,
            sensor_ids=[f"ct-{n}" for n in range(SENSORS)],
        )
        published: dict[str, float] = {}
        trips: list[str] = []
        by_sensor: dict[str, int] = {}
        most_tasks = 0

        async def source(sensor: str) -> None:
            nonlocal most_tasks
            for n in range(int(RATE_HZ * BURST_S)):
                value = TRIP if n % 5 == 4 else NORMAL
                event = _reading(sensor, value)
                published[str(event.event_id)] = time.monotonic()
                if value == TRIP:
                    trips.append(str(event.event_id))
                by_sensor[sensor] = by_sensor.get(sensor, 0) + 1
                await bus.publish(event)
                most_tasks = max(most_tasks, len(coordinator._tasks))
                await asyncio.sleep(1 / RATE_HZ)

        await asyncio.gather(*(source(f"ct-{n}") for n in range(SENSORS)))
        await _settled(coordinator)

        # Every reading whose Tier D condition held was attempted, once, and
        # its own notice went out: none was replaced.
        attempted = dispatcher.events_for("close_gas_valve")
        assert sorted(attempted) == sorted(trips)
        assert sorted(dispatcher.events_for("alert_sms")) == sorted(trips)
        times = {e: t for t, a, _, e in dispatcher.calls if a == "close_gas_valve"}
        worst = max(times[e] - published[e] for e in trips)
        if latency_bounds_apply():
            assert worst < _TIER_D_BOUND_S, worst

        # Lower work: one event at a time per sensor, every reading either
        # evaluated or counted as replaced, and the task count bounded.
        # The next event's discovery waits for the last one's lower act.
        assert hook.most_inside == 1
        assert dispatcher.most_inside["alert_whatsapp"] == 1
        report = coordinator.intake()
        superseded = 0
        for sensor, count in by_sensor.items():
            ran = len(hook.by_sensor.get(sensor, []))
            assert ran + report[sensor].superseded == count, (sensor, ran, report)
            superseded += report[sensor].superseded
        assert superseded > 0, "the workload never overran discovery"
        assert most_tasks <= SENSORS * _TASKS_PER_SENSOR, most_tasks
        assert coordinator._lanes == {}
        assert coordinator.discarded == 0
        assert all(r.waiting_age_s is None for r in report.values())


class TestReplacement:
    async def _three(
        self, cooldown: int = 0, first: float = NORMAL, middle: float = NORMAL
    ) -> tuple[DispatchCoordinator, _Dispatcher, _Hook, list[OriEvent], Any]:
        hook = _Hook(hold_s=HOLD_S)
        coordinator, bus, dispatcher, gate = _site(
            [_protector(), _observer(hook, cooldown=cooldown)]
        )
        events = [_reading("ct", first), _reading("ct", middle), _reading("ct", NORMAL)]
        await bus.publish(events[0])
        await wait_until(lambda: "ct" in hook.by_sensor, what="the first hook")
        await bus.publish(events[1])
        await wait_until(
            lambda: (
                coordinator.intake().get("ct", SensorIntake(0, None)).waiting_age_s
                is not None
            ),
            what="the second reading waiting",
        )
        self.last_published_at = time.monotonic()
        await bus.publish(events[2])
        await wait_until(
            lambda: coordinator.intake()["ct"].superseded == 1,
            what="the replacement",
        )
        return coordinator, dispatcher, hook, events, gate

    async def test_the_waiting_event_is_replaced_and_counted(self) -> None:
        coordinator, dispatcher, hook, events, _ = await self._three()
        # The age is the replacing reading's, from its own intake.
        age = coordinator.intake()["ct"].waiting_age_s
        assert age is not None
        assert 0 <= age <= time.monotonic() - self.last_published_at
        hook.release.set()
        await _settled(coordinator)
        ids = [str(e.event_id) for e in events]
        assert dispatcher.events_for("alert_whatsapp") == [ids[0], ids[2]]
        # The replaced reading's hook never ran.
        assert hook.by_sensor["ct"] == [ids[0], ids[2]]
        assert coordinator.intake()["ct"] == SensorIntake(1, None)
        assert coordinator._in_flight == set()
        assert coordinator._lanes == {}

    async def test_a_replaced_event_took_no_hold_and_charged_no_cooldown(
        self,
    ) -> None:
        coordinator, dispatcher, hook, events, _ = await self._three(cooldown=60)
        engine = coordinator._elevator._rule_engine
        fired: list[str] = []
        real = engine.record_fire

        def record_fire(trigger: str, skill: str) -> None:
            fired.append(trigger)
            real(trigger, skill)

        engine.record_fire = record_fire
        # Neither the waiting event nor the one still in its hook holds it.
        assert coordinator._in_flight == set()
        hook.release.set()
        await _settled(coordinator)
        ids = [str(e.event_id) for e in events]
        # The first charged its window; the third, which ran, met it.
        assert dispatcher.events_for("alert_whatsapp") == [ids[0]]
        assert fired == ["watch"]
        assert coordinator._in_flight == set()

    async def test_a_refused_turn_leaves_the_next_running_event_free(self) -> None:
        """A replaced event charged nothing, so a refusal leaves the window open."""
        coordinator, dispatcher, hook, events, _ = await self._three(cooldown=60)
        dispatcher.refuse.add("alert_whatsapp")
        hook.release.set()
        await _settled(coordinator)
        ids = [str(e.event_id) for e in events]
        assert dispatcher.events_for("alert_whatsapp") == [ids[0], ids[2]]

    async def test_a_waiting_trip_is_attempted_and_notified_before_replacement(
        self,
    ) -> None:
        coordinator, dispatcher, hook, events, gate = await self._three(middle=TRIP)
        trip = str(events[1].event_id)
        # Attempted and notified while the first reading's hook is still held.
        assert dispatcher.events_for("close_gas_valve") == [trip]
        await wait_until(
            lambda: dispatcher.events_for("alert_sms") == [trip],
            what="the trip's notice",
        )
        assert hook.by_sensor["ct"] == [str(events[0].event_id)]
        hook.release.set()
        await _settled(coordinator)
        # Its scope was opened and closed once, by its own task.
        assert len(gate.opened[trip]) == 1 and gate.opened[trip] == gate.closed[trip]
        assert gate._scopes == {}


class TestTheScopeOutlivesTheLowerWork:
    async def test_foreclosure_holds_until_the_events_lower_work_settles(
        self,
    ) -> None:
        hook = _Hook(hold_s=0.0)
        dispatcher = _Dispatcher()
        dispatcher.held.add("alert_whatsapp")
        coordinator, bus, dispatcher, gate = _site(
            [_protector(), _observer(hook)], dispatcher=dispatcher
        )
        event = _reading("ct", TRIP)
        scope = str(event.event_id)
        await bus.publish(event)
        await wait_until(
            lambda: dispatcher.events_for("alert_whatsapp") == [scope],
            what="the lower act",
        )
        # The trip and its notice are done; the lower act is still running.
        assert dispatcher.events_for("close_gas_valve") == [scope]
        assert scope in gate._scopes
        released = time.monotonic()
        dispatcher.release.set()
        await _settled(coordinator)
        assert gate.closed_at[scope] >= released
        assert gate.opened[scope] == gate.closed[scope]
        assert len(gate.opened[scope]) == 1
        assert gate._scopes == {}


class TestShutdown:
    async def test_waiting_events_are_discarded_counted_and_settled(self) -> None:
        hook = _Hook(hold_s=HOLD_S)
        coordinator, bus, dispatcher, gate = _site(
            [_protector(cooldown=60), _observer(hook, cooldown=60)]
        )
        first, waiting = _reading("ct", NORMAL), _reading("ct", TRIP)
        await bus.publish(first)
        await wait_until(lambda: "ct" in hook.by_sensor, what="the first hook")
        await bus.publish(waiting)
        await wait_until(
            lambda: coordinator.intake()["ct"].waiting_age_s is not None,
            what="the trip reading waiting",
        )
        assert dispatcher.events_for("close_gas_valve") == [str(waiting.event_id)]
        try:
            await asyncio.wait_for(coordinator.cancel_scheduled(), HOLD_S)
        finally:
            hook.release.set()
        assert coordinator.discarded == 1
        assert coordinator._tasks == set()
        assert coordinator._lanes == {}
        assert coordinator._in_flight == set()
        assert gate._scopes == {}
        # Closed: a later reading is not dispatched at all.
        await bus.publish(_reading("ct", TRIP))
        await quiesce(what="nothing")
        assert dispatcher.events_for("close_gas_valve") == [str(waiting.event_id)]

    async def test_drain_has_one_deadline_across_its_rounds(self) -> None:
        """Lower work that keeps finishing does not extend the drain."""
        hook = _Hook(hold_s=0.0)
        dispatcher = _Dispatcher(slow=("alert_whatsapp",), delay_s=0.0)
        coordinator, bus, dispatcher, _ = _site(
            [_observer(hook)], dispatcher=dispatcher
        )
        stagger = 0.08

        async def staggered(
            *, action: str, tier: str, context: SkillContext, result: object
        ) -> ActionResult:
            sensor = str(context.event.sensor_id)
            await asyncio.sleep(stagger * (1 + int(sensor.split("-")[1])))
            return await _Dispatcher.dispatch(
                dispatcher, action=action, tier=tier, context=context, result=result
            )

        dispatcher.dispatch = staggered  # type: ignore[method-assign]
        for n in range(12):
            await bus.publish(_reading(f"ct-{n}", NORMAL))
        loop = asyncio.get_running_loop()
        started = loop.time()
        await coordinator.drain(timeout=stagger * 3)
        took = loop.time() - started
        # Work was still finishing when the deadline passed.
        assert coordinator._tasks
        if latency_bounds_apply():
            assert took < stagger * 12, took
        await _settled(coordinator)


class TestTheSensorIdentitySet:
    async def test_only_configured_sensors_get_a_lane_of_their_own(self) -> None:
        hook = _Hook(hold_s=HOLD_S)
        coordinator, bus, _dispatcher, _ = _site([_observer(hook)], sensor_ids=["ct"])
        try:
            for sensor in ("ct", "rogue-1", "rogue-2", "rogue-3"):
                await bus.publish(_reading(sensor, NORMAL))
            await wait_until(
                lambda: set(coordinator._lanes) == {"ct", None},
                what="two lanes",
            )
            # The unconfigured ids share one lane: one running, one waiting.
            await wait_until(
                lambda: (
                    coordinator.intake().get(None, SensorIntake(0, None)).superseded
                    == 1
                ),
                what="one unconfigured reading replaced",
            )
            assert set(coordinator.intake()) == {"ct", None}
        finally:
            hook.release.set()
        await _settled(coordinator)
        assert coordinator._lanes == {}


class TestEnrolledFirmwareChannels:
    async def test_one_channels_burst_never_supersedes_another_channel(
        self,
    ) -> None:
        dispatcher = _Dispatcher()
        dispatcher.held_sensors.add("fw-1:ch0")
        coordinator, bus, dispatcher, _ = _site(
            [_observer(_Hook(hold_s=0.0))], dispatcher=dispatcher, sensor_ids=[]
        )
        coordinator.add_enrolled_channel("fw-1:ch0")
        coordinator.add_enrolled_channel("fw-1:ch1")
        try:
            burst = [_reading("fw-1:ch0", NORMAL) for _ in range(5)]
            for event in burst:
                await bus.publish(event)
            await wait_until(
                lambda: _intake(coordinator, "fw-1:ch0").superseded == 3,
                what="the burst overrunning its own channel",
            )
            other = _reading("fw-1:ch1", NORMAL)
            await bus.publish(other)
            # Evaluated while the first channel's lane is held.
            await wait_until(
                lambda: str(other.event_id) in dispatcher.events_for("alert_whatsapp"),
                what="the other channel's reading evaluated",
            )
            assert _intake(coordinator, "fw-1:ch0").superseded == 3
            assert _intake(coordinator, "fw-1:ch1") == SensorIntake(0, None)
            # An id neither configured nor enrolled shares the unconfigured lane.
            dispatcher.held_sensors.add("fw-9:ch0")
            await bus.publish(_reading("fw-9:ch0", NORMAL))
            await wait_until(
                lambda: None in coordinator._lanes, what="the unconfigured lane"
            )
            assert "fw-9:ch0" not in coordinator._lanes
        finally:
            dispatcher.release.set()
        await _settled(coordinator)
        ids = [str(e.event_id) for e in burst]
        assert dispatcher.events_for("alert_whatsapp").count(ids[0]) == 1
        assert ids[-1] in dispatcher.events_for("alert_whatsapp")

    async def test_the_firmware_ingest_enrols_only_what_it_verified(
        self, tmp_path: Path
    ) -> None:
        from ori.runtime._firmware_wiring import _build_firmware_telemetry_subscriber
        from ori.security.firmware.liveness import FirmwareLivenessSupervisor
        from ori.state.store import StateStore
        from tests.firmware.test_liveness_composition import (
            _cfg,
            _provision,
            _telemetry_message,
        )

        store = StateStore(str(tmp_path / "state.db"))
        await store.open()
        try:
            coordinator, bus, _dispatcher, _ = _site([], sensor_ids=["ct"])
            subscriber = _build_firmware_telemetry_subscriber(
                _cfg(),
                bus,
                store,
                None,
                FirmwareLivenessSupervisor(),
                on_enrolled_channel=coordinator.add_enrolled_channel,
                evaluate_safety=unevaluated,
            )
            assert subscriber is not None
            message = _telemetry_message("telemetry_single_reading")
            # Not yet registered: refused, and nothing is enrolled.
            await subscriber._ingest_telemetry(message)
            assert coordinator._sensor_ids == {"ct"}
            await _provision(store)
            await subscriber._ingest_telemetry(message)
            assert coordinator._sensor_ids == {"ct", "ori-fw-7c9f2b3a:ch0"}
        finally:
            await store.close()


class TestTheHandOverRace:
    async def test_a_waiting_event_cancelled_as_it_is_handed_the_lane_hands_it_on(
        self,
    ) -> None:
        dispatcher = _Dispatcher()
        dispatcher.held_sensors.add("ct")
        coordinator, bus, dispatcher, _ = _site(
            [_observer(_Hook(hold_s=0.0))], dispatcher=dispatcher
        )
        first, waiting = _reading("ct", NORMAL), _reading("ct", NORMAL)
        await bus.publish(first)
        await wait_until(
            lambda: dispatcher.events_for("alert_whatsapp") == [str(first.event_id)],
            what="the first event's lower act",
        )
        await bus.publish(waiting)
        await wait_until(
            lambda: coordinator.intake()["ct"].waiting_age_s is not None,
            what="the second event waiting",
        )
        (task,) = [
            t
            for t in coordinator._tasks
            if t.get_name() == f"dispatch:{waiting.event_id}"
        ]
        handed = coordinator._leave_lane

        def leave_and_cancel(key: str | None) -> None:
            handed(key)
            # The waiting future is resolved and its task has not resumed.
            task.cancel()

        coordinator._leave_lane = leave_and_cancel  # type: ignore[method-assign]
        dispatcher.held_sensors.clear()
        dispatcher.release.set()
        await asyncio.gather(task, return_exceptions=True)
        coordinator._leave_lane = handed  # type: ignore[method-assign]
        assert task.cancelled()
        await wait_until(lambda: not coordinator._lanes, what="the lane passed on")
        later = _reading("ct", NORMAL)
        await bus.publish(later)
        await wait_until(
            lambda: str(later.event_id) in dispatcher.events_for("alert_whatsapp"),
            what="a later reading running the lane",
            deadline_s=5.0,
        )
        await _settled(coordinator)
        assert str(waiting.event_id) not in dispatcher.events_for("alert_whatsapp")
        assert _intake(coordinator, "ct") == SensorIntake(0, None)


def _contributor(trigger: str, *, skill: str = "s") -> Contributor:
    return Contributor(
        skill_name=skill,
        trigger_name=trigger,
        action="close_gas_valve",
        dispatch_tier="D",
        tier_d_granted=True,
    )


def _identity(action: str) -> ResourceIdentity:
    identity = resource_identity(action, zone_identity_key=ZONE, binding_revision="7")
    assert identity is not None
    return identity


class TestJoinBookkeepingIsBounded:
    """Readings that join an unresolved holder add one claim per trigger."""

    _OPEN = _identity("close_gas_valve")
    _CLOSE = _identity("release_relay")

    async def _join(self, gate: ResourceGate, scope: str, trigger: str) -> GateDecision:
        token = gate.open_scope(scope)
        try:
            return await gate.request(self._OPEN, "D", _contributor(trigger))
        finally:
            if scope.startswith("closed"):
                await gate.close_scope(scope, token)
            else:
                from ori.reasoning.resource_gate import _ARBITRATION_SCOPE

                _ARBITRATION_SCOPE.reset(token)

    async def test_a_burst_of_joins_keeps_one_claim_per_trigger(self) -> None:
        gate = ResourceGate()
        holder = await self._join(gate, "closed-0", "trip")
        await gate.mark_running(holder.token)
        decisions = [
            await self._join(gate, f"closed-{n}", "trip") for n in range(1, 200)
        ]
        assert all(d.admission == Admission.JOINED for d in decisions)
        assert not any(d.recorded for d in decisions)
        # The trigger's first claim, and the latest, kept until its event's
        # close is seen at the next join: never one per reading.
        assert [c.scope for c in holder.token.contributors] == [
            "closed-0",
            "closed-199",
        ]
        other = await self._join(gate, "closed-other", "second")
        assert other.recorded
        assert [c.scope for c in holder.token.contributors] == [
            "closed-0",
            "closed-other",
        ]

    async def test_an_open_joiners_claim_still_forecloses(self) -> None:
        """A joiner writes no record, and its open event still forecloses."""
        gate = ResourceGate()
        admitting = gate.open_scope("a")
        holder = await gate.request(self._OPEN, "D", _contributor("trip"))
        await gate.mark_running(holder.token)
        from ori.reasoning.resource_gate import _ARBITRATION_SCOPE

        _ARBITRATION_SCOPE.reset(admitting)
        joined = await self._join(gate, "b", "trip")
        assert joined.admission == Admission.JOINED and not joined.recorded
        await gate.retire(holder.token, True)
        await gate.close_scope("a")
        token = gate.open_scope("c")
        refused = await gate.request(
            self._CLOSE,
            "C",
            Contributor(
                skill_name="o",
                trigger_name="close",
                action="release_relay",
                dispatch_tier="C",
            ),
        )
        assert refused.reason == FORECLOSED_BY_COMPLETED_ACT
        await gate.close_scope("b")
        admitted = await gate.request(
            self._CLOSE,
            "C",
            Contributor(
                skill_name="o",
                trigger_name="close",
                action="release_relay",
                dispatch_tier="C",
            ),
        )
        assert admitted.may_execute
        await gate.close_scope("c", token)


class TestAHungTripHoldsNoGrowingRecords:
    async def test_repeat_joins_write_one_row_per_trigger(self) -> None:
        from tests.test_tier_d_never_waits_on_evidence import (
            _PROMPT,
            _build,
            _context,
            _reasoning,
            _RecordStore,
            _Signer,
        )
        from tests.test_tier_d_never_waits_on_evidence import (
            _Skill as _DSkill,
        )
        from tests.waiting import drained

        store = _RecordStore()
        _, dispatcher, _ran = _build(store, signer=_Signer())
        release = asyncio.Event()

        async def hung(*_args: object, **_kwargs: object) -> bool:
            await release.wait()
            return True

        dispatcher.register_executor("trip_relay", hung)
        protector = _DSkill("protector", "D", ["trip_relay"])
        other = _DSkill("second-protector", "D", ["trip_relay"])

        async def trip(skill: _DSkill) -> ActionResult:
            return await dispatcher.dispatch(
                action="trip_relay",
                tier="D",
                context=_context(None, skill),
                result=_reasoning(),
            )

        holder = asyncio.create_task(trip(protector))
        await wait_until(
            lambda: (
                dispatcher._resource_gate is not None
                and dispatcher._resource_gate.state_of(
                    next(iter(dispatcher._resource_gate._records), ())
                )
                == "running"
            ),
            what="the holder running",
        )
        for _ in range(100):
            await trip(protector)
        await trip(other)
        (record,) = dispatcher._resource_gate._records.values()
        assert len(record.contributors) == 2
        assert len(dispatcher._held_by_executor) == 1
        release.set()
        await asyncio.wait_for(holder, _PROMPT)
        await drained(dispatcher)
        assert dispatcher.record_backlog()["lost"] == 0
        assert sorted(store.rows) == [
            ("trip_relay", "D", False, "False"),
            ("trip_relay", "D", True, "True"),
        ]


class _Operator:
    """An approver channel: *accept* decides delivery; the reply, coded with
    the ask's reply code, waits on release."""

    def __init__(self, *, accept: bool = True, reply: str | None = "YES") -> None:
        self.accept = accept
        self.reply = reply
        self.proposals: list[str] = []
        self.release = asyncio.Event()

    async def send(self, *, alert: OutboundAlert, to_number: str) -> bool:
        if alert.intent.value == "tier_c_approval":
            self.proposals.append(str(alert.template_variables[3]))
        return self.accept

    async def listen_for_response(
        self,
        from_number: str,
        timeout_seconds: int,
        proposal_id: str | None = None,
        since_ms: int | None = None,
    ) -> str | None:
        await self.release.wait()
        if self.reply is None or not self.proposals:
            return None
        return f"{self.reply}-{self.proposals[-1]}"


def _asking_skill(tier: str) -> _Skill:
    """A trigger at *tier* that asks, held while in flight, and a Tier A notice."""
    return _Skill(
        "asker",
        [
            {
                "name": "candidate",
                "condition": "value > 3.0",
                "action_tier": tier,
                "requires_approval": True,
                "bypass_llm": True,
                "cooldown_seconds": 600,
            },
            {
                "name": "notice",
                "condition": "value > 3.0",
                "action_tier": "A",
                "bypass_llm": True,
                "cooldown_seconds": 0,
            },
        ],
        {"candidate": ["terminate_process"], "notice": ["alert_whatsapp"]},
        [
            {"name": "terminate_process", "tier": tier},
            {"name": "alert_whatsapp", "tier": "A"},
        ],
    )


class TestAnAskHandsOnTheLane:
    """The lane passes once the operator is asked; the event settles on the reply."""

    @pytest.fixture(autouse=True)
    def _modem_ingress(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The approver's reply arrives through the modem, an authenticated
        ingress, as tier-c-approvers/v2 requires for a phone reply."""
        from ori.reasoning import tier_c_approvers
        from ori.reasoning.action_dispatcher import _dispatcher as dispatcher_module
        from ori.security.approvers.forms import PhoneIngress

        modem = frozenset({PhoneIngress.MODEM})
        for module in (tier_c_approvers, dispatcher_module):
            monkeypatch.setattr(module, "authenticated_ingresses", lambda _p: modem)

    async def _asking_site(
        self, tmp_path: Path, operator: _Operator, tier: str = "C"
    ) -> tuple[Any, ...]:
        from ori.state.store import StateStore
        from tests.test_tier_d_never_waits_on_evidence import _build, _Signer

        store = StateStore(str(tmp_path / "state.db"))
        await store.open()

        async def enrolled(*_args: object) -> list[str]:
            return ["+2348000000001"]

        replied: list[str] = []

        async def incoming(
            *_args: object, ingresses: frozenset[Any], **_kwargs: object
        ) -> tuple[str, str, int, Any] | None:
            """The enrolled approver's coded reply, once released, through an
            authenticated ingress."""
            if (
                replied
                or operator.reply is None
                or not operator.release.is_set()
                or not operator.proposals
            ):
                return None
            replied.append(operator.proposals[-1])
            body = f"{operator.reply}-{operator.proposals[-1]}"
            return "+2348000000001", body, now_ms(), next(iter(ingresses))

        # One enrolled Tier C approver, whose reply arrives through the store;
        # a Tier B ask goes to operator_contact and is answered by its sender.
        store.active_approver_values = enrolled  # type: ignore[method-assign]
        store.consume_incoming_reply = incoming  # type: ignore[method-assign]
        coordinator, dispatcher, ran = _build(
            store, signer=_Signer(), approver=operator
        )
        notices: list[str] = []

        async def notice(_action: str, context: SkillContext) -> bool:
            notices.append(str(context.event.event_id))
            return True

        dispatcher.register_executor("alert_whatsapp", notice)
        coordinator.add_skill(_asking_skill(tier))
        bus = EventBus()
        bus.subscribe("current_clamp", coordinator.handle_event)
        return store, coordinator, dispatcher, ran, notices, bus

    @pytest.mark.parametrize(("tier", "reply"), [("C", "NO"), ("B", "YES")])
    async def test_newer_readings_are_evaluated_while_an_approval_is_pending(
        self, tmp_path: Path, tier: str, reply: str
    ) -> None:
        operator = _Operator(reply=reply)
        store, coordinator, dispatcher, ran, notices, bus = await self._asking_site(
            tmp_path, operator, tier
        )
        try:
            first = _reading("ct", NORMAL)
            scope = str(first.event_id)
            await bus.publish(first)
            await wait_until(lambda: operator.proposals, what="the ask")
            await wait_until(lambda: not coordinator._lanes, what="the lane handed on")
            later = [_reading("ct", NORMAL) for _ in range(3)]
            for event in later:
                await bus.publish(event)
                await wait_until(
                    lambda e=event: str(e.event_id) in notices,
                    what="the newer reading evaluated",
                )
                # One event at a time per sensor still.
                assert len(coordinator._lanes) <= 1
            assert _intake(coordinator, "ct") == SensorIntake(0, None)
            # The trigger's in-flight hold, not the lane, bounds the ask.
            assert coordinator._in_flight == {("asker", "candidate")}
            assert len(operator.proposals) == 1
            # The asking event's scope still forecloses until the reply settles.
            assert scope in coordinator.gate._scopes
            assert not ran["terminate_process"].is_set()
            operator.release.set()
            await _settled(coordinator)
            assert scope not in coordinator.gate._scopes
            assert coordinator._in_flight == set()
            # The reply decides as it always did.
            assert ran["terminate_process"].is_set() is (reply == "YES")
            if tier == "C":
                decisions = await store.get_tier_c_decision_log()
                assert [d["operator_decision"] for d in decisions] == ["rejected"]
        finally:
            operator.release.set()
            await coordinator.drain(timeout=HOLD_S)
            await store.close()

    async def test_a_refused_ask_keeps_the_lane_until_settlement(
        self, tmp_path: Path
    ) -> None:
        # The ask's delivery is refused; a coded NO then settles it.
        operator = _Operator(accept=False, reply="NO")
        store, coordinator, dispatcher, ran, notices, bus = await self._asking_site(
            tmp_path, operator
        )
        try:
            await bus.publish(_reading("ct", NORMAL))
            await wait_until(lambda: operator.proposals, what="the refused ask")
            assert "ct" in coordinator._lanes
            waiting, newest = _reading("ct", NORMAL), _reading("ct", NORMAL)
            await bus.publish(waiting)
            await bus.publish(newest)
            await wait_until(
                lambda: _intake(coordinator, "ct").superseded == 1,
                what="the waiting reading replaced behind the held lane",
            )
            assert str(waiting.event_id) not in notices
            operator.release.set()
            await wait_until(
                lambda: str(newest.event_id) in notices, what="the newest evaluated"
            )
            await _settled(coordinator)
            assert not ran["terminate_process"].is_set()
        finally:
            operator.release.set()
            await coordinator.drain(timeout=HOLD_S)
            await store.close()

    async def test_the_signal_is_set_only_by_an_accepted_ask(self) -> None:
        from ori.reasoning.dispatch_plan import TriggerPlan, note_ask_sent

        plan = TriggerPlan(
            skill_name="s",
            trigger_name="t",
            incident_tier="C",
            bypass_llm=True,
            first_party=True,
            skill=None,
        )
        event = _reading("ct", NORMAL)
        event.context = {"__trigger_plan": plan}
        assert not plan.asked.is_set()
        note_ask_sent(SimpleNamespace(event=_reading("ct", NORMAL)))
        assert not plan.asked.is_set()
        note_ask_sent(SimpleNamespace(event=event))
        note_ask_sent(SimpleNamespace(event=event))
        assert plan.asked.is_set()


class TestAnOlderReadingIsNeverEvaluatedAfterANewerOne:
    """Lanes order readings by intake, not by when their Tier D phase ended."""

    async def _site(self) -> tuple[DispatchCoordinator, _Dispatcher, _Hook]:
        hook = _Hook(hold_s=HOLD_S)
        coordinator, _bus, dispatcher, _gate = _site(
            [_protector(), _observer(hook)], sensor_ids=["ct"]
        )
        return coordinator, dispatcher, hook

    @pytest.mark.parametrize("newer", ["running", "waiting", "settled"])
    async def test_a_late_older_reading_is_superseded(self, newer: str) -> None:
        coordinator, dispatcher, hook = await self._site()
        start = time.monotonic()
        older, first, second = (_reading("ct", NORMAL) for _ in range(3))
        tasks = [
            asyncio.create_task(coordinator.dispatch_event(first, intake_s=start + 1))
        ]
        await wait_until(lambda: "ct" in hook.by_sensor, what="the newer hook")
        if newer == "waiting":
            tasks.append(
                asyncio.create_task(
                    coordinator.dispatch_event(second, intake_s=start + 2)
                )
            )
            await wait_until(
                lambda: _intake(coordinator, "ct").waiting_age_s is not None,
                what="the newest waiting",
            )
        if newer == "settled":
            hook.release.set()
            await asyncio.gather(*tasks)
        await coordinator.dispatch_event(older, intake_s=start)
        assert _intake(coordinator, "ct").superseded == 1
        if newer == "waiting":
            # The newest reading still waits; the older one did not replace it.
            assert _intake(coordinator, "ct").waiting_age_s is not None
        hook.release.set()
        await asyncio.gather(*tasks)
        await _settled(coordinator)
        assert str(older.event_id) not in hook.by_sensor["ct"]
        assert str(older.event_id) not in dispatcher.events_for("alert_whatsapp")

    async def test_an_older_trip_is_still_attempted(self) -> None:
        coordinator, dispatcher, hook = await self._site()
        start = time.monotonic()
        newer, older = _reading("ct", NORMAL), _reading("ct", TRIP)
        task = asyncio.create_task(
            coordinator.dispatch_event(newer, intake_s=start + 1)
        )
        await wait_until(lambda: "ct" in hook.by_sensor, what="the newer hook")
        await coordinator.dispatch_event(older, intake_s=start)
        assert dispatcher.events_for("close_gas_valve") == [str(older.event_id)]
        hook.release.set()
        await task
        await _settled(coordinator)


class TestAWaitingEventEvaluatesOnlyLoadedSkills:
    async def test_a_skill_removed_while_its_event_waited_is_not_evaluated(
        self,
    ) -> None:
        hook = _Hook(hold_s=HOLD_S)
        observer = _observer(hook)
        coordinator, bus, dispatcher, _gate = _site([_protector(), observer])
        first, waiting = _reading("ct", NORMAL), _reading("ct", NORMAL)
        await bus.publish(first)
        await wait_until(lambda: "ct" in hook.by_sensor, what="the first hook")
        await bus.publish(waiting)
        await wait_until(
            lambda: _intake(coordinator, "ct").waiting_age_s is not None,
            what="the second reading waiting",
        )
        coordinator.remove_skill(observer)
        hook.release.set()
        await _settled(coordinator)
        assert hook.by_sensor["ct"] == [str(first.event_id)]
        assert dispatcher.events_for("alert_whatsapp") == [str(first.event_id)]
        assert coordinator._lanes == {}


class TestACopiedPlanCarriesNoLiveSignal:
    def _plan(self) -> TriggerPlan:
        return TriggerPlan(
            skill_name="s",
            trigger_name="t",
            incident_tier="C",
            bypass_llm=True,
            first_party=True,
            skill=None,
        )

    async def test_a_plan_with_a_waiter_copies(self) -> None:
        import copy

        plan = self._plan()
        waiter = asyncio.ensure_future(plan.asked.wait())
        await asyncio.sleep(0)
        try:
            copied = copy.deepcopy(plan)
            assert copied.asked is not plan.asked
            assert not copied.asked.is_set()
            copied.asked.set()
            await asyncio.sleep(0)
            assert not plan.asked.is_set() and not waiter.done()
        finally:
            waiter.cancel()
