# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A skill reload while an event is in flight neither drops its plan nor widens it.

A plan runs against the skill it was built from. Once a reload has replaced or
removed that skill, the plan's informational actions and its Tier D attempts
still run; every other action it had not yet handed on is refused and logged,
and a trigger is charged only on what the dispatcher returned. Reloads are
injected at the awaits the coordinator really makes: another skill's
evaluation, and the Tier D act.
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.network.events import ActionResult
from ori.reasoning.dispatch_coordinator import DispatchCoordinator
from ori.reasoning.dispatch_plan import (
    SKILL_RELOADED,
    DispatchOutcome,
    TriggerPlan,
)
from ori.reasoning.elevator import IntelligenceElevator
from ori.utils.time_utils import now_ms
from tests.test_dispatch_plan import (
    FakeSkill,
    _coordinator,
    _dispatched,
    _dispatcher_double,
    _event,
    _trigger,
)

EXECUTORS = ("trip_relay", "alert_whatsapp", "coap_command", "log_to_dashboard")


def _notice_skill(
    defaults: list[str], *, name: str = "watcher", cooldown: int = 0
) -> FakeSkill:
    tiers = {"coap_command": "B"}
    skill = FakeSkill(
        triggers=[_trigger("notice", "A")],
        actions={
            "available": [{"name": a, "tier": tiers.get(a, "A")} for a in defaults],
            "defaults": {"notice": list(defaults)},
        },
        name=name,
    )
    skill.triggers[0]["cooldown_seconds"] = cooldown
    return skill


def _tier_d_skill(*, name: str = "guard") -> FakeSkill:
    return FakeSkill(
        triggers=[_trigger("overcurrent", "D", bypass=True)],
        actions={
            "available": [
                {"name": "trip_relay", "tier": "C"},
                {"name": "alert_whatsapp", "tier": "A"},
                {"name": "coap_command", "tier": "B"},
            ],
            "defaults": {
                "overcurrent": ["trip_relay", "alert_whatsapp", "coap_command"]
            },
        },
        name=name,
    )


def _reload(coordinator: DispatchCoordinator, *skills: FakeSkill) -> None:
    """What `SkillLoader.unregister` and `register` do to the discovery set."""
    coordinator.clear_skills()
    for skill in skills:
        coordinator.add_skill(skill)


class _ReloadDuringEvaluation(IntelligenceElevator):
    """Reloads the coordinator while one named skill is being evaluated."""

    def __init__(self, during: str, *, at_rest: bool) -> None:
        super().__init__()
        self.coordinator: DispatchCoordinator | None = None
        self.reload_to: tuple[FakeSkill, ...] = ()
        self._during = during
        self._at_rest = at_rest
        self._done = False

    def _fire(self) -> None:
        if not self._done and self.coordinator is not None:
            self._done = True
            _reload(self.coordinator, *self.reload_to)

    async def evaluate_tier_d_first(self, event, skill, state_store):
        tier_d, rest = await super().evaluate_tier_d_first(event, skill, state_store)
        if skill.name != self._during:
            return tier_d, rest
        if not self._at_rest:
            self._fire()
            return tier_d, rest

        async def reloading_rest():
            self._fire()
            return await rest()

        return tier_d, reloading_rest


def _setup(
    skills: list[FakeSkill], *, during: str, at_rest: bool = True
) -> tuple[DispatchCoordinator, Any, _ReloadDuringEvaluation]:
    elevator = _ReloadDuringEvaluation(during, at_rest=at_rest)
    dispatcher = _dispatcher_double(EXECUTORS)
    coordinator = _coordinator(skills[0], dispatcher, elevator=elevator)
    for skill in skills[1:]:
        coordinator.add_skill(skill)
    elevator.coordinator = coordinator
    return coordinator, dispatcher, elevator


def _plans(dispatcher: AsyncMock) -> list[TriggerPlan]:
    return [
        call.kwargs["context"].event.context["__trigger_plan"]
        for call in dispatcher.dispatch.call_args_list
        if "__trigger_plan" in call.kwargs["context"].event.context
    ]


class TestARemovedSkillsPlanIsNotDroppedSilently:
    async def test_a_notice_planned_before_its_skill_was_removed_still_goes_out(
        self,
    ):
        """The issue's reproduction: the reload lands while another skill's
        discovery hook awaits, after this skill's match was planned."""
        watcher = _notice_skill(["alert_whatsapp"])
        coordinator, dispatcher, elevator = _setup(
            [watcher, _notice_skill(["log_to_dashboard"], name="slow")],
            during="slow",
        )
        elevator.reload_to = ()

        await coordinator.dispatch_event(_event())
        await coordinator.drain()

        assert ("alert_whatsapp", "A") in await _dispatched(dispatcher)
        contexts = [c.kwargs["context"] for c in dispatcher.dispatch.call_args_list]
        assert all(
            ctx.skill is watcher
            for ctx in contexts
            if ctx.trigger_name == "notice" and ctx.skill.name == "watcher"
        )

    async def test_a_physical_action_of_a_removed_skill_is_refused_and_logged(
        self, caplog
    ):
        coordinator, dispatcher, elevator = _setup(
            [
                _notice_skill(["alert_whatsapp", "coap_command"]),
                _notice_skill(["log_to_dashboard"], name="slow"),
            ],
            during="slow",
        )
        elevator.reload_to = ()

        with caplog.at_level(logging.WARNING):
            await coordinator.dispatch_event(_event())
            await coordinator.drain()

        dispatched = await _dispatched(dispatcher)
        assert ("alert_whatsapp", "A") in dispatched
        assert all(action != "coap_command" for action, _ in dispatched)
        [plan] = [p for p in _plans(dispatcher) if p.skill_name == "watcher"]
        [coap] = [a for a in plan.actions if a.action == "coap_command"]
        assert (coap.refusal, coap.outcome) == (
            SKILL_RELOADED,
            DispatchOutcome.FULLY_REFUSED,
        )
        assert any(
            "coap_command" in r.getMessage() and "reloaded" in r.getMessage()
            for r in caplog.records
        )


class TestARemovedActionIsRefusedNotAssumed:
    async def test_an_action_the_reload_removed_is_refused_and_charges_nothing(
        self, caplog
    ):
        """The reload keeps the skill and drops its physical action. The plan
        neither acts on it nor records it as attempted, so the trigger is not
        charged and the next reading runs against the reloaded skill."""
        before = _notice_skill(["coap_command"], cooldown=600)
        after = _notice_skill(["alert_whatsapp"], cooldown=600)
        slow = _notice_skill(["log_to_dashboard"], name="slow")
        coordinator, dispatcher, elevator = _setup([before, slow], during="slow")
        elevator.reload_to = (after, slow)

        with caplog.at_level(logging.WARNING):
            await coordinator.dispatch_event(_event())
            await coordinator.drain()

        assert all(a != "coap_command" for a, _ in await _dispatched(dispatcher))
        assert any(
            "coap_command" in r.getMessage() and "reloaded" in r.getMessage()
            for r in caplog.records
        )
        assert not elevator._rule_engine.in_cooldown("notice", 600, "watcher")

        await coordinator.dispatch_event(_event())
        await coordinator.drain()

        watcher_calls = [
            c.kwargs
            for c in dispatcher.dispatch.call_args_list
            if c.kwargs["context"].skill.name == "watcher"
        ]
        assert [(c["action"], c["tier"]) for c in watcher_calls] == [
            ("alert_whatsapp", "A")
        ]
        assert watcher_calls[0]["context"].skill is after
        assert elevator._rule_engine.in_cooldown("notice", 600, "watcher")

    async def test_a_sent_notice_charges_the_trigger_its_refused_action_waits(
        self, caplog
    ):
        """Cooldown is charged per trigger on its strongest outcome. A same-name
        reload overtakes a plan whose notice is still sent: the trigger is
        charged, so its refused action re-raises only after the window, and the
        reasoning call runs against the skill the plan was built from."""
        before = _notice_skill(["alert_whatsapp", "coap_command"], cooldown=600)
        after = _notice_skill(["alert_whatsapp", "coap_command"], cooldown=600)
        slow = _notice_skill(["log_to_dashboard"], name="slow")
        coordinator, dispatcher, elevator = _setup([before, slow], during="slow")
        elevator.reload_to = (after, slow)

        with caplog.at_level(logging.WARNING):
            await coordinator.dispatch_event(_event())
            await coordinator.drain()

        watcher_calls = [
            c.kwargs
            for c in dispatcher.dispatch.call_args_list
            if c.kwargs["context"].skill.name == "watcher"
        ]
        assert [(c["action"], c["tier"]) for c in watcher_calls] == [
            ("alert_whatsapp", "A")
        ]
        assert watcher_calls[0]["context"].skill is before
        assert any(
            "coap_command" in r.getMessage() and "reloaded" in r.getMessage()
            for r in caplog.records
        )
        assert elevator._rule_engine.in_cooldown("notice", 600, "watcher")

        await coordinator.dispatch_event(_event())
        await coordinator.drain()

        assert [
            c.kwargs["action"]
            for c in dispatcher.dispatch.call_args_list
            if c.kwargs["context"].skill.name == "watcher"
        ] == ["alert_whatsapp"]

    async def test_a_planned_action_that_never_reached_dispatch_is_not_charged(
        self, caplog
    ):
        """The reasoning path records every action it dispatches; one that
        stayed pending was not attempted, and its loss is logged."""
        skill = _notice_skill(["alert_whatsapp"], cooldown=600)
        elevator = IntelligenceElevator()

        async def failing_hook(**_kwargs):
            raise RuntimeError("post-reasoning hook failed")

        elevator._run_post_reasoning_hook = failing_hook  # type: ignore[method-assign]
        dispatcher = _dispatcher_double(EXECUTORS)
        coordinator = _coordinator(skill, dispatcher, elevator=elevator)

        with caplog.at_level(logging.WARNING):
            await coordinator.dispatch_event(_event())
            await coordinator.drain()

        assert await _dispatched(dispatcher) == []
        assert not elevator._rule_engine.in_cooldown("notice", 600, "watcher")
        assert any(
            "alert_whatsapp" in r.getMessage() and "not dispatched" in r.getMessage()
            for r in caplog.records
        )

    async def test_the_rejection_cap_s_substitute_is_the_trigger_s_turn(self):
        """A capped trigger with no Tier A action dispatches the substitute in
        its place, and that act is what its cooldown is charged on."""
        skill = _notice_skill(["coap_command"], cooldown=600)
        elevator = IntelligenceElevator()

        async def rejected(**_kwargs):
            return {"operator_response": "not now"}

        elevator._lookup_rejection_record = rejected  # type: ignore[method-assign]
        dispatcher = _dispatcher_double(EXECUTORS)

        async def act(**kwargs):
            return ActionResult(
                action_name=kwargs["action"],
                tier=kwargs["tier"],
                executed=True,
                approved=None,
                action_taken=kwargs["action"],
                timestamp=now_ms(),
            )

        dispatcher.dispatch.side_effect = act
        coordinator = _coordinator(skill, dispatcher, elevator=elevator)

        await coordinator.dispatch_event(_event())
        await coordinator.drain()

        assert await _dispatched(dispatcher) == [("log_to_dashboard", "A")]
        assert elevator._rule_engine.in_cooldown("notice", 600, "watcher")


class TestATierDIncidentSurvivesAReload:
    @pytest.mark.parametrize("replaced", [False, True], ids=["removed", "same_name"])
    async def test_a_reload_before_the_attempt_does_not_drop_the_trip(
        self, replaced: bool
    ):
        """The reload lands while a second skill's Tier D conditions are
        evaluated, before any attempt: the trip is still attempted, against the
        planned skill object even when a same-name skill replaces it, and the
        incident's notice still goes out."""
        guard = _tier_d_skill()
        slow = _notice_skill(["log_to_dashboard"], name="slow")
        coordinator, dispatcher, elevator = _setup(
            [guard, slow], during="slow", at_rest=False
        )
        elevator.reload_to = (_tier_d_skill(), slow) if replaced else ()

        await coordinator.dispatch_event(_event())
        await coordinator.drain()

        dispatched = await _dispatched(dispatcher)
        assert ("trip_relay", "D") in dispatched
        assert ("alert_whatsapp", "A") in dispatched
        [trip] = [
            c.kwargs
            for c in dispatcher.dispatch.call_args_list
            if c.kwargs["action"] == "trip_relay"
        ]
        assert trip["context"].skill is guard

    async def test_a_reload_during_the_trip_keeps_its_notices_and_refuses_the_rest(
        self, caplog
    ):
        """The reload lands while the trip executes. The incident's notice still
        goes out; its ancillary state change is refused and says why."""
        guard = _tier_d_skill()
        dispatcher = _dispatcher_double(EXECUTORS)
        coordinator = _coordinator(guard, dispatcher)

        async def act(**kwargs):
            if kwargs["action"] == "trip_relay":
                _reload(coordinator, _tier_d_skill())
            return ActionResult(
                action_name=kwargs["action"],
                tier=kwargs["tier"],
                executed=True,
                approved=None,
                action_taken=kwargs["action"],
                timestamp=now_ms(),
            )

        dispatcher.dispatch.side_effect = act

        with caplog.at_level(logging.WARNING):
            await coordinator.dispatch_event(_event())
            await coordinator.drain()

        dispatched = await _dispatched(dispatcher)
        assert dispatched.count(("trip_relay", "D")) == 1
        assert ("alert_whatsapp", "A") in dispatched
        assert all(action != "coap_command" for action, _ in dispatched)
        assert all(
            c.kwargs["context"].skill is guard
            for c in dispatcher.dispatch.call_args_list
        )
        assert any(
            "coap_command" in r.getMessage() and "reloaded" in r.getMessage()
            for r in caplog.records
        )


class TestAPlanCopiesWithoutItsSkill:
    def test_a_hook_s_copy_of_the_plan_holds_no_skill(self):
        import copy

        class _Uncopyable:
            def __deepcopy__(self, memo):
                raise TypeError("a skill does not copy")

        plan = TriggerPlan(
            skill_name="s",
            trigger_name="t",
            incident_tier="A",
            bypass_llm=False,
            first_party=True,
            skill=_Uncopyable(),
        )

        copied = copy.deepcopy(plan)

        assert copied.skill is None
        assert (copied.skill_name, copied.trigger_name) == ("s", "t")
