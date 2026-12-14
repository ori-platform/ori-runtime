# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Handler registration and hook loading."""

import importlib.metadata
import importlib.util
import inspect
import logging
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from ori.network.events import OriEvent
from ori.skills._core import (
    LoaderCore,
)
from ori.skills._manifest import (
    MAX_SUBSCRIPTIONS_PER_SKILL,
    MAX_TOTAL_SUBSCRIPTIONS,
    Skill,
    SkillValidationError,
    Trigger,
    unique_sensor_types,
)
from ori.skills.sandbox import SkillSecurityError
from ori.utils.path_utils import shown

# Every part of the loader logs as it did before the split, under one name an
# operator's logging configuration may already select.
logger = logging.getLogger("ori.skills.loader")


def refuse_asynchronous_hooks(skill_name: str, hooks: Any) -> None:
    """Hooks are synchronous: they run on the hook thread, never the event loop.

    A coroutine function would hand its body back to the loop to run, where
    synchronous work before its first await holds every reading behind it.
    """
    if hooks is None:
        return
    for name in ("pre_trigger_eval", "post_reasoning"):
        fn = getattr(hooks, name, None)
        if fn is not None and inspect.iscoroutinefunction(fn):
            raise SkillValidationError(
                f"Skill '{skill_name}' hook {name} is asynchronous; skill hooks "
                "must be synchronous functions, run on the hook thread."
            )


class SkillRegistration(LoaderCore):
    """Handler registration and hook loading."""

    def register(self, skill: Skill, event_bus: Any) -> list[tuple[str, Any]]:
        """Wire EventBus handlers for every trigger in *skill*.

        One handler is registered per (trigger, sensor_type) pair, and the skill
        is added to the coordinator's discovery set. Every handler funnels the
        event into the coordinator's barrier, which decides once for the whole
        event. A loader without a coordinator registers nothing: a trigger
        dispatched alone would bypass the discovery barrier and Tier D first.

        Args:
            skill: A loaded and validated :class:`Skill`.
            event_bus: The :class:`~ori.network.event_bus.EventBus` instance
                to subscribe handlers on.
        Returns:
            List of ``(sensor_type, handler)`` tuples that were subscribed.
            Callers can reuse this list to unsubscribe the exact handlers later.

        Raises:
            RuntimeError: the loader was built without a coordinator.
            SkillValidationError: the skill exceeds a subscription budget.
        """
        coordinator = self._coordinator
        if coordinator is None:
            raise RuntimeError(
                f"Skill {skill.name!r}: a loader without a dispatch coordinator "
                "cannot register handlers."
            )
        # Enforced here as well as at load, because this is the method that
        # actually creates handlers. `register()` is public and reachable
        # without `load_all()`, so relying on load-time validation would leave
        # the budget holding only for one call path.
        cost = self._subscription_cost(skill)
        if cost > MAX_SUBSCRIPTIONS_PER_SKILL:
            raise SkillValidationError(
                f"Skill {skill.name!r}: registering {cost} handlers exceeds the "
                f"limit of {MAX_SUBSCRIPTIONS_PER_SKILL}."
            )
        if self._registered_subscriptions + cost > MAX_TOTAL_SUBSCRIPTIONS:
            raise SkillValidationError(
                f"Skill {skill.name!r}: registering {cost} handlers would take "
                f"this loader past the cumulative limit of "
                f"{MAX_TOTAL_SUBSCRIPTIONS} subscriptions "
                f"({self._registered_subscriptions} already registered)."
            )

        coordinator.add_skill(skill)

        subscriptions: list[tuple[str, Callable[[OriEvent], Awaitable[None]]]] = []

        # Deduplicated so registration matches _subscription_cost() exactly.
        # The cost counted unique types while this loop registered one handler
        # per list entry, so a skill declaring the same sensor twenty times was
        # charged once and registered twenty handlers — the budget measuring
        # something other than what it was bounding. Duplicate declarations are
        # also pointless: two handlers on one sensor type fire on the same
        # events.
        sensor_types = unique_sensor_types(skill.sensors_required)

        for trigger in skill.triggers:
            for sensor_type in sensor_types:
                handler = self._make_handler(coordinator, skill, trigger)
                event_bus.subscribe(sensor_type, handler)
                subscriptions.append((sensor_type, handler))
                logger.debug(
                    "SkillLoader: registered handler skill=%r trigger=%r sensor_type=%r",
                    skill.name,
                    trigger.name,
                    sensor_type,
                )
        self._registered_subscriptions += len(subscriptions)
        return subscriptions

    def unregister(
        self,
        subscriptions: list[tuple[str, Callable[[OriEvent], Awaitable[None]]]],
        event_bus: Any,
    ) -> None:
        """Remove handlers and return their capacity to the budget.

        The budget counts **active** subscriptions, not subscriptions ever
        created. Without this the counter only ever rose, so a runtime that
        reloads its skills — replacing the same handlers over and over —
        exhausted it after enough cycles and then failed to register anything,
        having already removed the previous graph. A reload is not new load.

        Callers must route unsubscription through here rather than calling
        ``event_bus.unsubscribe`` directly, or the accounting drifts the same
        way again.
        """
        if self._coordinator is not None and subscriptions:
            # The runtime replaces its handler graph wholesale, so removing
            # handlers removes the skills they represent. A skill left in the
            # discovery set after its handlers are gone would keep being
            # evaluated by whatever handler remains.
            self._coordinator.clear_skills()

        removed = 0
        for sensor_type, handler in subscriptions:
            if event_bus is not None:
                event_bus.unsubscribe(sensor_type, handler)
            removed += 1
        self._registered_subscriptions = max(
            0, self._registered_subscriptions - removed
        )

    @property
    def active_subscriptions(self) -> int:
        """Handlers currently registered through this loader."""
        return self._registered_subscriptions

    def planned_subscription_cost(self, skills: list[Skill]) -> int:
        """Total handlers *skills* would register, for pre-flight checks."""
        return sum(self._subscription_cost(skill) for skill in skills)

    @staticmethod
    def _subscription_cost(skill: Skill) -> int:
        """Handlers this skill will create: triggers × distinct sensor types.

        Shares :func:`unique_sensor_types` with :meth:`register` so the number
        charged is by construction the number registered.
        """
        return len(skill.triggers) * len(unique_sensor_types(skill.sensors_required))

    @staticmethod
    def _make_handler(
        coordinator: Any,
        skill: Skill,
        trigger: Trigger,
    ) -> Callable[[OriEvent], Awaitable[None]]:
        """Return an EventBus handler that hands each event to *coordinator*.

        The barrier owns evaluation, ordering and cooldown, deciding once for
        the whole event across every registered skill, so the handler decides
        nothing about its own trigger.
        """

        async def handler(event: OriEvent) -> None:
            await coordinator.handle_event(event)

        handler.__name__ = f"{skill.name}:{trigger.name}"
        return handler

    def _assert_hooks_activatable(self, skill_dir: Path) -> Path | None:
        """Apply the hook activation policy. Executes nothing.

        Provenance decides execution. First-party skills are packaged with the
        runtime and reviewed with it, so their hooks may be imported.
        Everything else is community content, and there is currently no
        supported way to execute community hook code — see
        :mod:`ori.skills.sandbox`.

        A community skill that carries ``hooks.py`` is refused outright rather
        than loaded with its hooks quietly missing. Its triggers were written
        expecting derived values the runtime will not produce, so loading it
        would activate a skill whose conditions no longer mean what the author
        wrote — including, potentially, its safety conditions.

        Separated from loading so that validation can reach the same verdict
        the runtime will, without running anything to get there.

        Returns:
            The path to ``hooks.py``, or ``None`` when the skill has none.
        """
        hooks_path = skill_dir / "hooks.py"
        if not hooks_path.exists():
            return None
        if self._is_core_bundled_skill(skill_dir):
            return hooks_path
        raise SkillSecurityError(
            f"skill at {skill_dir} is not first-party and carries hooks.py. "
            "Community hook execution is disabled: the in-process loader was "
            "not a security boundary and has been removed. The skill is not "
            "loaded, because running it without its hooks would change what "
            "its triggers evaluate."
        )

    def _load_hooks(self, skill_dir: Path) -> Any:
        """Apply the activation policy, then import the hooks it permits."""
        hooks_path = self._assert_hooks_activatable(skill_dir)
        if hooks_path is None:
            return None
        return self._load_hooks_direct(hooks_path)

    def _load_hooks_direct(self, hooks_path: Path) -> Any:
        # Used for core team reviewed bundled skills only.
        try:
            spec = importlib.util.spec_from_file_location(
                f"ori_skill_{hooks_path.parent.name}_hooks", hooks_path
            )
            if spec is None or spec.loader is None:
                return None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        except Exception:
            logger.exception(
                "SkillLoader: failed to load hooks.py for %s",
                shown(hooks_path.parent.name),
            )
            return None
