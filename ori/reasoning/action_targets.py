# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The one target a dispatch acts on, resolved before any ask.

An action that drives neither a commissioned zone nor nothing at all acts on a
target the event chose: a process, a kernel subsystem, a CoAP command. It is
resolved once, named in the ask, resolved again immediately before the act,
and refused when the two differ. It lives on the dispatch's context, in memory.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol, runtime_checkable

from ori.reasoning.action_registry import capability
from ori.reasoning.action_taken import (
    REFUSED_TARGET_CHANGED,
    REFUSED_TARGET_NOT_SHOWN,
    REFUSED_UNRESOLVED,
)
from ori.reasoning.dispatch_plan import (
    is_informational,
    requires_commissioned_binding,
)
from ori.reasoning.elevator import SkillContext

logger = logging.getLogger("ori.reasoning.action_dispatcher")


Executor = Callable[[str, SkillContext], Awaitable[object]]


@runtime_checkable
class ActionTarget(Protocol):
    """A resolved target. Two are equal only when they are one target."""

    @property
    def shown(self) -> str:
        """The target as an ask names it: no credential, and nothing another
        party chose that ends the ask's bracket or line. Empty when it cannot
        be shown so, whole; the action then runs only where nothing is asked."""
        ...

    @property
    def resource(self) -> Mapping[str, Any]:
        """The parts of the resource identity it is admitted against."""
        ...


@dataclasses.dataclass
class TargetedContext(SkillContext):
    """A dispatch's context with the target it was resolved to."""

    target: ActionTarget | None = None


def needs_target(action: str) -> bool:
    """Whether *action* runs only on a target resolved at dispatch: every
    governed action that is neither informational nor bound to a zone."""
    return (
        capability(action) is not None
        and not is_informational(action)
        and not requires_commissioned_binding(action)
    )


def resolve_target(
    resolvers: Mapping[str, Any], action: str, context: object
) -> ActionTarget | None:
    """What *action* acts on here; None when it needs no target or has none."""
    resolver = resolvers.get(action)
    if resolver is None or not needs_target(action):
        return None
    try:
        target = resolver(context)
        if isinstance(target, ActionTarget) and isinstance(target.shown, str):
            return target
    except Exception:
        logger.exception(
            "ActionDispatcher: target resolver failed for action=%r", action
        )
    return None


def target_refusal(action: str, target: ActionTarget | None, *, asks: bool) -> str:
    """Why *action* may be neither asked nor run on *target*, or ""."""
    if not needs_target(action):
        return ""
    if target is None:
        return REFUSED_UNRESOLVED
    return REFUSED_TARGET_NOT_SHOWN if asks and not target.shown else ""


def on_target(context: SkillContext, target: ActionTarget | None) -> SkillContext:
    """*context* carrying *target*, or unchanged when there is none."""
    if target is None:
        return context
    fields: dict[str, Any] = {
        f.name: getattr(context, f.name, None) for f in dataclasses.fields(SkillContext)
    }
    return TargetedContext(**fields, target=target)


def target_of(context: object) -> ActionTarget | None:
    """The target *context*'s dispatch was resolved to, or None."""
    return context.target if isinstance(context, TargetedContext) else None


def asked_action(action: str, context: object) -> str:
    """*action* as an ask names it, with its target.

    Raises for an action whose target was not resolved or cannot be shown:
    no ask is sent without it.
    """
    target = target_of(context)
    if target is not None and target.shown:
        return f"{action} on {target.shown}"
    if needs_target(action):
        raise ValueError(f"an ask for {action!r} names its target")
    return action


async def run_executor(
    executor: Executor,
    resolvers: Mapping[str, Any],
    action: str,
    context: SkillContext,
) -> object:
    """Run *executor*, on the target *context* holds when *action* needs one.

    The target is resolved again first. One that is missing, or no longer the
    same, is refused, and nothing runs on another.
    """
    if needs_target(action):
        held = target_of(context)
        if held is None or resolve_target(resolvers, action, context) != held:
            logger.error(
                "ActionDispatcher: refusing action=%r — its target %r is no "
                "longer what it resolves to",
                action,
                "" if held is None else held.shown,
            )
            return REFUSED_TARGET_CHANGED
    return await executor(action, context)
