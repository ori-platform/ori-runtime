# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""One event, one evaluation of every skill, before anything is dispatched.

A lock on a resource is not enough to make Tier D preemptive. Plans are built
per skill, and one skill can have its reasoning scheduled before another skill
has even been evaluated — so a Tier A notice from skill X races a Tier D trip in
skill Y that nothing has discovered yet. A resource lock cannot fix that,
because at that moment the Tier D action does not exist to take it.

So admission has two phases. The first is event-wide: evaluate every registered
skill exhaustively and assemble the full set of matched triggers across all of
them, before any reasoning task is scheduled. Tier D triggers are decided
first, without hooks or history, and attempted before the rest are evaluated.
The second is resource admission, which
:mod:`ori.reasoning.resource_gate` decides.

Tier D is decided and attempted for every reading. The rest of an event's
work runs one event at a time per sensor, with at most one event waiting: a
newer reading replaces the waiting one, which has started nothing below Tier
D, and the replacement is counted.

``docs/DISPATCH_PLAN.md`` is the contract this module implements.
"""

from __future__ import annotations

import asyncio
import contextvars
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from typing import Any, Awaitable, Callable, Iterable

from ori.network.events import OriEvent, ReasoningResult
from ori.reasoning.dispatch_plan import (
    SKILL_RELOADED,
    UNBOUND_ACTUATOR,
    UNGOVERNED_ACTION,
    BindingView,
    DispatchOutcome,
    PlannedAction,
    TriggerPlan,
    assign_action_tier,
    consumes_cooldown,
)
from ori.reasoning.resource_gate import ResourceGate
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

# How many event ids the barrier remembers. One handler per (trigger,
# sensor_type) is subscribed, so every handler for one event calls in; the first
# performs the event-wide evaluation and the rest return. The window only has to
# outlive the fan-out of a single event.
_CLAIM_WINDOW = 512
#: How long the rest of an event's discovery waits for its Tier D incidents'
#: own work to run before it runs skill hooks.
_TIER_D_HEAD_START_S = 0.25
#: A skill whose Tier D triggers were evaluated, and the evaluation of the rest.
_PendingSkill = tuple[Any, OriEvent, Callable[[], Awaitable[list[Any]]]]


async def _settled_or_asked(task: asyncio.Task[Any], plan: TriggerPlan) -> None:
    """Return once *task* is done or *plan* has asked its operator."""
    if task.done() or plan.asked.is_set():
        return
    asked = asyncio.ensure_future(plan.asked.wait())
    try:
        await asyncio.wait({task, asked}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        asked.cancel()


@dataclass
class _Lane:
    """One sensor's work below Tier D: whether an event runs it, and the one waiting.

    The waiting event is a future its own dispatch awaits: True hands it the
    lane, False means a newer reading replaced it.
    """

    running: bool = False
    waiting: asyncio.Future[bool] | None = None
    # When the waiting event was taken in, on the monotonic clock.
    waiting_since: float = 0.0


@dataclass(frozen=True)
class SensorIntake:
    """One sensor's intake below Tier D, for the health surface to read."""

    superseded: int
    # Seconds since the waiting event was taken in, or None with none waiting.
    waiting_age_s: float | None


class DispatchCoordinator:
    """The event-wide discovery barrier, and what it admits afterwards."""

    def __init__(
        self,
        *,
        elevator: Any = None,
        dispatcher: Any = None,
        state_store: Any = None,
        gate: ResourceGate | None = None,
    ) -> None:
        self._elevator = elevator
        self._dispatcher = dispatcher
        self._state_store = state_store
        self._gate = gate or ResourceGate()
        self._skills: list[Any] = []
        self._claimed: OrderedDict[str, int] = OrderedDict()
        self._binding: BindingView | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._closed = False
        # (skill, trigger) pairs whose plan is still in flight. A trigger's
        # cooldown is charged when its plan settles, so without this every
        # reading that arrives during its reasoning or approval matches it again.
        self._in_flight: set[tuple[str, str]] = set()
        # Lanes exist only while an event runs or waits in them. A sensor id
        # outside the configured set shares the one lane keyed None, so an
        # arbitrary id creates no lane and no counter of its own.
        self._lanes: dict[str | None, _Lane] = {}
        self._sensor_ids: set[str] | None = None
        self._superseded: dict[str | None, int] = {}
        # The newest intake time each lane has taken in, so an older reading
        # that reaches its lane late is superseded rather than evaluated after it.
        self._newest_intake: dict[str | None, float] = {}
        # Waiting events cancelled, or refused a lane, as the coordinator closed.
        self._discarded = 0

    # ── registration ─────────────────────────────────────────────────────────

    @property
    def gate(self) -> ResourceGate:
        return self._gate

    @property
    def skills(self) -> list[Any]:
        return list(self._skills)

    def add_skill(self, skill: Any) -> None:
        """Include *skill* in every future discovery set."""
        name = getattr(skill, "name", None)
        self._skills = [s for s in self._skills if getattr(s, "name", None) != name]
        self._skills.append(skill)

    def remove_skill(self, skill: Any) -> None:
        name = getattr(skill, "name", None)
        self._skills = [s for s in self._skills if getattr(s, "name", None) != name]

    def clear_skills(self) -> None:
        self._skills = []

    def set_binding(self, binding: BindingView | None) -> None:
        """Record what the commissioned binding establishes on this device."""
        self._binding = binding

    def set_sensor_ids(self, sensor_ids: Iterable[str]) -> None:
        """The configured sensor ids, each of which gets its own lane.

        Until this is called every sensor id gets its own lane.
        """
        self._sensor_ids = {str(s) for s in sensor_ids}

    def add_enrolled_channel(self, sensor_id: str) -> None:
        """Give an enrolled firmware channel its own lane.

        Called by the firmware ingest for a reading it verified against the
        device registry, before the reading is published. The set is bounded
        by the channels enrolled while the process runs; a revoked channel's
        id stays and simply receives no readings.
        """
        if self._sensor_ids is not None:
            self._sensor_ids.add(str(sensor_id))

    def intake(self) -> dict[str | None, SensorIntake]:
        """Per lane key, replacements counted and the waiting event's age.

        The key None stands for every sensor id outside the configured set.
        """
        now = time.monotonic()
        keys = set(self._superseded) | set(self._lanes)
        report: dict[str | None, SensorIntake] = {}
        for key in keys:
            lane = self._lanes.get(key)
            age = None
            if lane is not None and lane.waiting is not None:
                age = now - lane.waiting_since
            report[key] = SensorIntake(
                superseded=self._superseded.get(key, 0), waiting_age_s=age
            )
        return report

    @property
    def discarded(self) -> int:
        """Waiting events discarded as the coordinator closed."""
        return self._discarded

    def bind_runtime(
        self,
        *,
        elevator: Any = None,
        dispatcher: Any = None,
        state_store: Any = None,
    ) -> None:
        if elevator is not None:
            self._elevator = elevator
        if dispatcher is not None:
            self._dispatcher = dispatcher
        if state_store is not None:
            self._state_store = state_store

    # ── the barrier ──────────────────────────────────────────────────────────

    def _claim(self, event: OriEvent) -> bool:
        """Whether this call is the one that evaluates *event*.

        Synchronous on purpose: no await separates the check from the insert, so
        two handlers for one event cannot both claim it.
        """
        key = str(getattr(event, "event_id", "") or "")
        if not key:
            return True
        if key in self._claimed:
            return False
        self._claimed[key] = now_ms()
        while len(self._claimed) > _CLAIM_WINDOW:
            self._claimed.popitem(last=False)
        return True

    async def handle_event(self, event: OriEvent) -> None:
        """EventBus entry point. Every trigger handler funnels through here.

        The claim is synchronous and the work is not. `EventBus.publish` awaits
        its handlers one after another, so awaiting the whole event here would
        hold the publishing coroutine — and with it the sensor poll loop — for
        the length of every skill's evaluation and every executor the plan
        reaches, a Tier D relay command included. Scheduling the work instead
        costs the barrier nothing: the ordering it guarantees is established
        inside `dispatch_event`, which discovers before it dispatches and
        attempts Tier D before it schedules any reasoning.
        """
        if self._closed:
            logger.warning(
                "DispatchCoordinator: shutting down; event_id=%s sensor=%s not dispatched",
                getattr(event, "event_id", "?"),
                getattr(event, "sensor_id", "?"),
            )
            return
        if not self._claim(event):
            return
        task = asyncio.create_task(
            self._dispatch_guarded(event, time.monotonic()),
            name=f"dispatch:{getattr(event, 'event_id', '?')}",
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _dispatch_guarded(self, event: OriEvent, intake_s: float) -> None:
        try:
            await self.dispatch_event(event, intake_s=intake_s)
        except Exception:
            logger.exception(
                "DispatchCoordinator: dispatch failed for event_id=%s sensor=%s",
                getattr(event, "event_id", "?"),
                getattr(event, "sensor_id", "?"),
            )

    async def drain(self, timeout: float = 5.0) -> None:
        """Wait for scheduled dispatch work to finish, for shutdown and tests.

        Waiting events are dispatch tasks too. One deadline covers every round,
        so work that keeps scheduling more cannot extend it.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while self._tasks:
            left = deadline - loop.time()
            if left <= 0:
                return
            await asyncio.wait(list(self._tasks), timeout=left)

    async def cancel_scheduled(self) -> None:
        """Stop scheduling, cancel the scheduled work, and wait for each task to end.

        For shutdown: a cancelled act writes its interrupted record, and keeps
        an admission the store is still committing, before the caller closes
        the records and the store. From this call on an event is logged and not
        dispatched, whatever delivers it, since no act may start after its
        records close. Tier D work already running is shielded and not stopped.
        """
        self._closed = True
        while self._tasks:
            pending = list(self._tasks)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def dispatch_event(
        self, event: OriEvent, *, intake_s: float | None = None
    ) -> None:
        """Phase 1 discovery, then Tier D, then everything else.

        Tier D conditions read the reading and the skill's configuration only,
        so they are decided and attempted on every reading before any hook runs
        or any history is read. The rest of the discovery set is evaluated
        after, in the event's sensor lane: one event at a time, until its lower
        work has settled or asked its operator, with one waiting that a newer
        reading replaces; a reading older than one the lane has taken in is
        superseded. *intake_s* is when the event was taken in, on the monotonic
        clock.
        """
        intake = time.monotonic() if intake_s is None else intake_s
        immediate, pending = await self._discover_tier_d(event)
        if not immediate and not pending:
            return

        # One arbitration scope for the event, opened and closed in this task,
        # which owns both its Tier D phase and its lane's work. A Tier D act
        # that completes inside it keeps foreclosing lower authority on its
        # resource until the event's lower work is settled, and two plans
        # naming one outcome coalesce into a single executor call even though
        # they are attempted in sequence.
        scope = str(getattr(event, "event_id", "") or id(event))
        scope_token = self._gate.open_scope(scope) if immediate else None
        notices: list[asyncio.Task[Any]] = []
        lower: list[tuple[asyncio.Task[Any], TriggerPlan]] = []
        plans: list[TriggerPlan] = []
        key: str | None = None
        taken = False
        try:
            if immediate:
                plans = self._hold_in_flight(immediate)
                # Phase 2 — a Tier D match anywhere in the discovery set is
                # attempted before any reasoning task is scheduled anywhere in
                # it. The attempts start together, in plan order, so an
                # executor that does not return cannot hold a protective act on
                # another resource. Two naming one outcome on one resource
                # still meet at the gate, which joins them into one act.
                await asyncio.gather(
                    *(
                        self._attempt_tier_d(plan, event)
                        for plan in plans
                        if plan.grants_tier_d
                    )
                )
                # A Tier D incident's own notices belong to this phase: they
                # are scheduled before the event waits for its lane, so no
                # replacement and no lower work can hold them.
                for plan in plans:
                    task = await self._schedule_remainder(plan, event)
                    if task is not None:
                        notices.append(task)
                self._charge_cooldowns(plans)
            if not pending:
                return
            key = self._lane_key(event)
            taken = await self._take_lane(key, intake)
            if not taken:
                return
            if notices:
                # A head start, bounded: the rest of discovery runs skill
                # hooks on this loop, and a hook that blocks it would
                # otherwise run ahead of the notices just scheduled.
                await asyncio.wait(notices, timeout=_TIER_D_HEAD_START_S)
            rest = await self._discover_rest(pending)
            if not rest:
                return
            if scope_token is None:
                scope_token = self._gate.open_scope(scope)
            # Phase 3 — the rest of each plan, through the reasoning path.
            later = self._hold_in_flight(rest)
            plans += later
            for plan in later:
                task = await self._schedule_remainder(plan, event)
                if task is not None:
                    lower.append((task, plan))
            # Phase 4 — one owner for cooldown, charged against what was
            # reached by the plans that scheduled nothing.
            self._charge_cooldowns(later)
        finally:
            lane = (key,) if taken else ()
            await self._settle(scope, scope_token, lane, lower, notices, plans)

    async def _settle(
        self,
        scope: str,
        scope_token: contextvars.Token[str] | None,
        lane: tuple[str | None, ...],
        lower: list[tuple[asyncio.Task[Any], TriggerPlan]],
        notices: list[asyncio.Task[Any]],
        plans: list[TriggerPlan],
    ) -> None:
        """Wait for the event's work, hand on the lane it took, then close its scope.

        The lane passes once each lower task has settled or asked its operator,
        so neither a slow notice nor a pending approval holds the next reading's
        evaluation; the scope closes, and the holds release, once all of it has
        settled.
        """
        try:
            try:
                try:
                    for task, plan in lower:
                        await _settled_or_asked(task, plan)
                finally:
                    for key in lane:
                        self._leave_lane(key)
                if lower:
                    await asyncio.gather(*(t for t, _ in lower), return_exceptions=True)
                if notices:
                    await asyncio.gather(*notices, return_exceptions=True)
            finally:
                # A cancellation landing in a gather must not leave the
                # event's foreclosure open for good.
                if scope_token is not None:
                    await self._gate.close_scope(scope, scope_token)
        finally:
            # Each plan releases itself when it is charged. This only catches
            # one that never reached its charge, so no path leaves a trigger
            # held for good.
            for plan in plans:
                self._release(plan)

    # ── sensor lanes ─────────────────────────────────────────────────────────

    def _lane_key(self, event: OriEvent) -> str | None:
        sensor_id = str(getattr(event, "sensor_id", "") or "")
        if self._sensor_ids is None or sensor_id in self._sensor_ids:
            return sensor_id
        return None

    async def _take_lane(self, key: str | None, intake_s: float) -> bool:
        """Whether this event runs its sensor's lane; False when it was replaced.

        Synchronous up to the await, so two events cannot both take an idle
        lane or both become its waiting event.
        """
        if self._closed:
            self._discard(key)
            return False
        if intake_s < self._newest_intake.get(key, intake_s):
            # A newer reading of this sensor has already been taken in.
            self._count_superseded(key)
            return False
        self._newest_intake[key] = intake_s
        lane = self._lanes.setdefault(key, _Lane())
        if not lane.running:
            lane.running = True
            return True
        replaced = lane.waiting
        if replaced is not None and not replaced.done():
            # The waiting event has started nothing below Tier D: it took no
            # hold, charged no cooldown and ran no hook.
            replaced.set_result(False)
            self._count_superseded(key)
        turn: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        lane.waiting = turn
        lane.waiting_since = intake_s
        try:
            return await turn
        except asyncio.CancelledError:
            if lane.waiting is turn:
                lane.waiting = None
            if not turn.done() or turn.cancelled():
                self._discard(key)
            elif turn.result():
                # Handed the lane as it was cancelled: hand it on.
                self._leave_lane(key)
            raise

    def _count_superseded(self, key: str | None) -> None:
        self._superseded[key] = self._superseded.get(key, 0) + 1
        logger.debug(
            "DispatchCoordinator: sensor=%r lower-authority evaluation "
            "superseded by a newer reading",
            key,
        )

    def _discard(self, key: str | None) -> None:
        self._discarded += 1
        logger.warning(
            "DispatchCoordinator: sensor=%r waiting event discarded: the "
            "coordinator is closing",
            key,
        )

    def _leave_lane(self, key: str | None) -> None:
        """Hand the lane to its waiting event, or remove it when none waits."""
        lane = self._lanes.get(key)
        if lane is None:
            return
        waiting, lane.waiting = lane.waiting, None
        if waiting is not None and not waiting.done():
            waiting.set_result(True)
            return
        del self._lanes[key]

    def _release(self, plan: TriggerPlan) -> None:
        if plan.holds_in_flight:
            plan.holds_in_flight = False
            self._in_flight.discard((plan.skill_name, plan.trigger_name))

    def _hold_in_flight(self, plans: list[TriggerPlan]) -> list[TriggerPlan]:
        """Drop a match whose own plan is still in flight, and hold the rest.

        Only a trigger with a cooldown is held, since only it promises one
        dispatch per window. A plan granting Tier D is never dropped: its trip
        is attempted on every reading, and only its other actions wait, so a
        trip refused at the gate re-raises against the state that then obtains
        and its notices still come once per window.

        The cooldown is read again here, with no await since the hold was
        checked: discovery awaits other skills' hooks after reading it, and
        another event can take and charge this trigger's turn meanwhile.
        """
        engine = getattr(self._elevator, "_rule_engine", None)
        kept: list[TriggerPlan] = []
        for plan in plans:
            if plan.cooldown_seconds > 0 and plan.trigger_name:
                key = (plan.skill_name, plan.trigger_name)
                waiting = ""
                if key in self._in_flight:
                    waiting = "held while its plan is in flight"
                elif engine is not None and engine.in_cooldown(
                    plan.trigger_name, plan.cooldown_seconds, plan.skill_name
                ):
                    waiting = "in its cooldown"
                if waiting:
                    logger.debug(
                        "DispatchCoordinator: trigger=%r of skill=%r %s%s",
                        plan.trigger_name,
                        plan.skill_name,
                        waiting,
                        "; its Tier D act is attempted" if plan.grants_tier_d else "",
                    )
                    if plan.grants_tier_d:
                        plan.remainder_held = True
                        kept.append(plan)
                    continue
                self._in_flight.add(key)
                plan.holds_in_flight = True
            kept.append(plan)
        return kept

    @staticmethod
    def _eligible(skill: Any, event: OriEvent) -> bool:
        """Whether *event* is one *skill* subscribes to.

        The EventBus was the eligibility boundary: it routed a reading only to
        handlers whose skill declared that sensor type. Evaluating every loaded
        skill for every event removes that boundary, and the result is worse
        than the shadowing this change exists to fix — a condition belonging to
        a gas or current channel can match a reading from an unrelated one.
        Only a condition that happens to test `sensor_type` would notice, and
        that guard is written in `skill.yaml`, which is the thing being
        constrained.

        Decided by :func:`unique_sensor_types`, the same function the loader
        subscribes from, so the discovery set is by construction the set the bus
        would have delivered to.
        """
        from ori.skills._manifest import unique_sensor_types

        declared = unique_sensor_types(getattr(skill, "sensors_required", []) or [])
        if "*" in declared:
            return True
        reading = getattr(event, "reading", None)
        sensor_type = str(getattr(reading, "sensor_type", "") or "")
        return sensor_type in declared

    async def _discover_tier_d(
        self, event: OriEvent
    ) -> tuple[list[TriggerPlan], list[_PendingSkill]]:
        """Every Tier D match across the eligible skills, and what remains to evaluate."""
        plans: list[TriggerPlan] = []
        pending: list[_PendingSkill] = []
        if self._elevator is None:
            return plans, pending
        for skill in self._skills:
            if not self._eligible(skill, event):
                continue
            try:
                matches, rest = await self._elevator.evaluate_tier_d_first(
                    event, skill, self._state_store
                )
            except Exception:
                logger.exception(
                    "DispatchCoordinator: evaluation failed for skill=%r",
                    getattr(skill, "name", "?"),
                )
                continue
            plans.extend(self._plan_for(skill, match, event) for match in matches)
            pending.append((skill, event, rest))
        return plans, pending

    async def _discover_rest(self, pending: list[_PendingSkill]) -> list[TriggerPlan]:
        """Every other match, across the skills Tier D discovery evaluated.

        A skill no longer loaded when its turn comes is skipped, so one removed
        or reloaded while the event waited, or while earlier hooks ran, is not
        evaluated for it.
        """
        plans: list[TriggerPlan] = []
        for skill, event, rest in pending:
            if not any(loaded is skill for loaded in self._skills):
                continue
            try:
                matches = await rest()
            except Exception:
                logger.exception(
                    "DispatchCoordinator: evaluation failed for skill=%r",
                    getattr(skill, "name", "?"),
                )
                continue
            plans.extend(self._plan_for(skill, match, event) for match in matches)
        return plans

    def _plan_for(self, skill: Any, rule_result: Any, event: OriEvent) -> TriggerPlan:

        trigger_name = str(getattr(rule_result, "rule_name", "") or "")
        incident_tier = str(getattr(rule_result, "action_tier", "A") or "A").upper()
        declared = tuple(self._declared_actions(skill, trigger_name))
        first_party = bool(getattr(skill, "first_party", False))
        bypass_llm = bool(getattr(rule_result, "bypass_llm", False))

        plan = TriggerPlan(
            skill_name=str(getattr(skill, "name", "") or ""),
            trigger_name=trigger_name,
            incident_tier=incident_tier,
            bypass_llm=bypass_llm,
            first_party=first_party,
            cooldown_seconds=self._cooldown_for(skill, trigger_name),
            skill=skill,
        )
        plan.rule_result = rule_result

        for action in declared:
            planned = assign_action_tier(
                action=action,
                incident_tier=incident_tier,
                declared_tier=self._declared_tier(skill, action),
                bypass_llm=bypass_llm,
                first_party=first_party,
                declared_actions=declared,
                binding=self._binding,
                has_executor=self._has_executor(action),
                zone_identity_key=(
                    self._binding.zone_identity_key if self._binding else None
                ),
                binding_revision=(
                    self._binding.binding_revision if self._binding else ""
                ),
                target=str(getattr(event, "sensor_id", "") or ""),
            )
            if planned.refusal:
                logger.warning(
                    "DispatchCoordinator: refusing action=%r for skill=%r "
                    "trigger=%r at admission — %s",
                    action,
                    plan.skill_name,
                    trigger_name,
                    planned.refusal,
                )
            plan.actions.append(planned)
        return plan

    # ── Tier D ───────────────────────────────────────────────────────────────

    async def _attempt_tier_d(self, plan: TriggerPlan, event: OriEvent) -> None:
        """Attempt the licensed protective outcome, before any reasoning.

        Awaited rather than scheduled: the ordering this phase exists to
        establish is that a Tier D match anywhere in the discovery set is
        attempted before a reasoning task is scheduled anywhere in it, and a
        task scheduled here would only promise that its turn came first.

        Resource admission is not decided here. It is decided once, at the
        final execution boundary in the dispatcher, so a physical act is
        admitted whether it arrived through this phase or through reasoning.
        A second gate here would have to hand its token down or deadlock
        against itself.
        """
        if self._dispatcher is None:
            return
        await asyncio.gather(
            *(
                self._attempt_one(plan, planned, event)
                for planned in plan.actions
                if planned.tier_d_granted and planned.admitted
            )
        )

    async def _attempt_one(
        self, plan: TriggerPlan, planned: PlannedAction, event: OriEvent
    ) -> None:
        outcome = await self._dispatch(plan, planned, event)
        # A refusal at the gate is not a turn taken. Charging it would let a
        # trip that never acted sit out its cooldown, and the next event is
        # what re-raises it against the state that actually obtains.
        refused = str(getattr(outcome, "action_taken", "") or "").startswith("refused_")
        if refused:
            planned.outcome = DispatchOutcome.FULLY_REFUSED
            planned.refusal = str(outcome.action_taken)[len("refused_") :]
        elif str(getattr(outcome, "action_taken", "")) == "coalesced":
            planned.outcome = DispatchOutcome.JOINED_ATTEMPT
        else:
            planned.outcome = DispatchOutcome.ATTEMPTED

    async def _dispatch(
        self,
        plan: TriggerPlan,
        planned: PlannedAction,
        event: OriEvent,
    ) -> Any:
        """Hand one planned action to the dispatcher at the authority it earned."""
        from ori.reasoning.elevator import SkillContext

        if self._dispatcher is None:
            return None
        result = ReasoningResult(
            text=f"Rule matched: {plan.trigger_name}",
            tier="rule",
            model="rule_engine",
            tokens_used=0,
            latency_ms=0,
            reasoning_source="rule",
        )
        context = SkillContext(
            skill=plan.skill,
            event=event,
            state_store=self._state_store,
            trigger_name=plan.trigger_name,
        )
        try:
            return await self._dispatcher.dispatch(
                action=planned.action,
                tier=planned.dispatch_tier,
                context=context,
                result=result,
            )
        except Exception:
            # An executor ran, so the attempt stands whatever it raised.
            logger.exception(
                "DispatchCoordinator: action=%r failed for trigger=%r",
                planned.action,
                plan.trigger_name,
            )
            return None

    # ── everything below Tier D ──────────────────────────────────────────────

    async def _schedule_remainder(
        self, plan: TriggerPlan, event: OriEvent
    ) -> asyncio.Task[Any] | None:
        """Hand the trigger's remaining actions to the ordinary reasoning path.

        The task is returned so the caller can keep the event's arbitration
        scope open until it settles; it is still scheduled rather than awaited
        here, so the Tier D ordering this phase follows is unaffected.
        """
        if self._elevator is None or plan.remainder_held:
            return None
        self._narrow_overtaken(plan)
        remaining = [
            a
            for a in plan.actions
            if a.admitted and a.outcome == DispatchOutcome.PENDING
        ]
        if not remaining:
            return None
        plan.scheduled = True
        dispatch_event = replace(
            event,
            context={
                **(event.context or {}),
                "__handler_trigger_name": plan.trigger_name,
                "__trigger_plan": plan,
                # The match itself, so the reasoning path does not evaluate the
                # rules a second time. Re-evaluating also read the cooldown this
                # plan had just charged, and the trigger suppressed itself.
                "__rule_result": plan.rule_result,
            },
        )
        task = asyncio.create_task(
            self._elevator.reason_and_dispatch(
                event=dispatch_event,
                skill=plan.skill,
                state_store=self._state_store,
                dispatcher=self._dispatcher,
            ),
            name=f"reason:{plan.skill_name}:{plan.trigger_name}",
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        task.add_done_callback(lambda _finished: self._charge_plan(plan))
        return task

    def _narrow_overtaken(self, plan: TriggerPlan) -> None:
        """Refuse what a reload has taken the authority for, and say so.

        Once the skill a plan was built from is no longer loaded, nothing it
        declares licenses a state change: only the plan's informational actions
        still run, so a Tier D incident's notices go out. Its other remaining
        actions are refused here. The trigger is still charged when one of its
        notices was attempted, so a refused action re-raises once that window
        lapses, or on the next reading if nothing of its trigger was attempted.
        """
        if any(loaded is plan.skill for loaded in self._skills):
            return
        for planned in plan.actions:
            if (
                planned.admitted
                and planned.outcome == DispatchOutcome.PENDING
                and not planned.informational
            ):
                planned.refusal = SKILL_RELOADED
                planned.outcome = DispatchOutcome.FULLY_REFUSED
                logger.warning(
                    "DispatchCoordinator: refusing action=%r for skill=%r "
                    "trigger=%r — the skill was reloaded after this event was "
                    "planned",
                    planned.action,
                    plan.skill_name,
                    plan.trigger_name,
                )

    def _charge_plan(self, plan: TriggerPlan) -> None:
        """Charge one trigger's cooldown once its scheduled work has settled.

        Charging at scheduling time was wrong, and the reasoning behind it —
        that all three consuming outcomes agree, so the distinction could not
        change the answer — left out the outcomes that consume nothing. An
        action admitted into the reasoning path can still be refused at the
        resource gate, and a trigger refused there has not had its turn: it must
        be able to re-raise on the next event rather than sit out its window.
        """
        try:
            self._charge_settled_plan(plan)
        finally:
            # Released as soon as its own turn is charged, not when its event
            # settles: another plan of the same event may wait on an operator.
            self._release(plan)

    def _charge_settled_plan(self, plan: TriggerPlan) -> None:
        for planned in plan.actions:
            if planned.admitted and planned.outcome == DispatchOutcome.PENDING:
                # The reasoning path records every action it dispatches, so
                # one still pending was never attempted and adds no outcome.
                logger.warning(
                    "DispatchCoordinator: action=%r for skill=%r trigger=%r "
                    "was not dispatched",
                    planned.action,
                    plan.skill_name,
                    plan.trigger_name,
                )
        engine = getattr(self._elevator, "_rule_engine", None)
        if engine is None or not hasattr(engine, "record_fire"):
            return
        if not plan.trigger_name:
            return
        outcome = plan.cooldown_outcome
        if consumes_cooldown(outcome):
            engine.record_fire(plan.trigger_name, plan.skill_name)
        else:
            logger.debug(
                "DispatchCoordinator: trigger=%r consumed no cooldown (%s)",
                plan.trigger_name,
                outcome,
            )

    def _charge_cooldowns(self, plans: list[TriggerPlan]) -> None:
        engine = getattr(self._elevator, "_rule_engine", None)
        for plan in plans:
            if plan.scheduled:
                # Charged when its task settles, so a refusal at the gate is
                # seen rather than assumed away.
                continue
            try:
                if (
                    engine is None
                    or not hasattr(engine, "record_fire")
                    or not plan.trigger_name
                ):
                    continue
                outcome = plan.cooldown_outcome
                if consumes_cooldown(outcome):
                    engine.record_fire(plan.trigger_name, plan.skill_name)
                else:
                    logger.debug(
                        "DispatchCoordinator: trigger=%r consumed no cooldown (%s)",
                        plan.trigger_name,
                        outcome,
                    )
            finally:
                self._release(plan)

    # ── skill declarations ───────────────────────────────────────────────────

    @staticmethod
    def _declared_actions(skill: Any, trigger_name: str) -> list[str]:
        actions = getattr(skill, "actions", None)
        if not isinstance(actions, dict):
            return []
        defaults = actions.get("defaults")
        if not isinstance(defaults, dict):
            return []
        named = defaults.get(trigger_name)
        if isinstance(named, str):
            return [named]
        if isinstance(named, list):
            return [str(a) for a in named if isinstance(a, str)]
        return []

    @staticmethod
    def _declared_tier(skill: Any, action: str) -> str:
        actions = getattr(skill, "actions", None)
        if not isinstance(actions, dict):
            return "A"
        for entry in actions.get("available") or []:
            if isinstance(entry, dict) and entry.get("name") == action:
                return str(entry.get("tier", "A")).upper()
        return "A"

    @staticmethod
    def _cooldown_for(skill: Any, trigger_name: str) -> int:
        for trigger in getattr(skill, "triggers", []) or []:
            name = (
                trigger.get("name")
                if isinstance(trigger, dict)
                else getattr(trigger, "name", None)
            )
            if name == trigger_name:
                raw = (
                    trigger.get("cooldown_seconds", 0)
                    if isinstance(trigger, dict)
                    else getattr(trigger, "cooldown_seconds", 0)
                )
                try:
                    return int(raw)
                except (TypeError, ValueError):
                    return 0
        return 0

    def _has_executor(self, action: str) -> bool:
        executors = getattr(self._dispatcher, "_executors", None)
        if not isinstance(executors, dict):
            return False
        return action in executors


__all__ = [
    "UNBOUND_ACTUATOR",
    "UNGOVERNED_ACTION",
    "DispatchCoordinator",
]
