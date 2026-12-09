# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""reasoning-authority/v1: which tier reasons, and what its output may carry.

A trigger's `escalate_to` is a request. The runtime selects only a tier that
exists, never one above the request; tiers are ordered rule, local_slm,
gateway. A model's response reaches the runtime as a :class:`ModelReply`, and
:func:`received` turns it into a reasoning result before anything consumes it:
text and accounting only, never an action, a tier or a confidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ori.network.events import ReasoningResult
from ori.reasoning.action_registry import enforce_minimum_tier
from ori.reasoning.approval_bounds import MAX_PROPOSAL_LIFETIME_S

TIERS: tuple[str, ...] = ("rule", "local_slm", "gateway")
#: What a trigger that omits `escalate_to` requests, in every package version.
DEFAULT_REQUEST = "local_slm"
_SOURCE_OF = {"rule": "rule", "local_slm": "local_model", "gateway": "gateway_model"}
UNAVAILABLE = "unavailable"

#: The release bounds a package's `approval_timeout_seconds` is clamped to.
MIN_APPROVAL_TIMEOUT_S = 1
DEFAULT_APPROVAL_TIMEOUT_S = 300


@dataclass(frozen=True, slots=True)
class ModelReply:
    """A local or gateway model's response as received, before the normaliser.

    The `reported_*` members are what the model said beyond its text. Only
    :func:`received` reads them, and they go no further than it.
    """

    text: str
    model: str
    tokens_used: int = 0
    latency_ms: int = 0
    reported_action: str | None = None
    reported_action_tier: str | None = None
    reported_confidence: float | None = None


@dataclass(frozen=True, slots=True)
class Receipt:
    """A normalised result, and the two facts receipt may keep of a report.

    `claimed_tier` exists only for runtime-health/v4's override count; the
    action name only for an unmatched call, which may act on it at Tier A.
    """

    result: ReasoningResult
    reported_action: str | None
    claimed_tier: str | None


def requested_tier(escalate_to: object) -> str:
    """The tier a trigger requests: omitted is `local_slm`; unknown is `rule`."""
    if escalate_to is None or escalate_to == "":
        return DEFAULT_REQUEST
    value = str(escalate_to).strip().lower()
    return value if value in TIERS else "rule"


def local_reasoning_enabled(reasoning_cfg: Any) -> bool:
    """Whether the deployment enables local reasoning: `default_tier: local`.

    An absent setting reads as the parser's default, `local`.
    """
    if isinstance(reasoning_cfg, dict):
        raw = reasoning_cfg.get("default_tier", "local")
    else:
        raw = getattr(reasoning_cfg, "default_tier", "local")
    return str(raw or "").strip().lower() == "local"


def existing_tiers(
    *, local_enabled: bool, gateway_enabled: bool, gateway_reachable: bool
) -> tuple[str, ...]:
    """The tiers that exist for this deployment now, in tier order."""
    exists = {
        "rule": True,
        "local_slm": local_enabled,
        "gateway": gateway_enabled and gateway_reachable,
    }
    return tuple(tier for tier in TIERS if exists[tier])


def permitted_tiers(existing: tuple[str, ...], requested: str) -> tuple[str, ...]:
    """The tiers the runtime may select: those that exist, at or below *requested*."""
    ceiling = TIERS.index(requested) if requested in TIERS else 0
    return tuple(tier for tier in TIERS[: ceiling + 1] if tier in existing)


def lower_tiers(existing: tuple[str, ...], failed: str) -> tuple[str, ...]:
    """The tiers a result may fall back to when *failed* could not answer."""
    floor = TIERS.index(failed) if failed in TIERS else 0
    return tuple(tier for tier in TIERS[:floor] if tier in existing)


def reasoning_source(answered_by: str | None) -> str:
    """The `reasoning_source` of a result whose text *answered_by* produced."""
    return _SOURCE_OF.get(str(answered_by or ""), UNAVAILABLE)


def received(raw: Any, *, tier: str, prompt: str = "") -> Receipt:
    """Normalise a model's response at receipt.

    The result is built from the text and accounting alone; a reported action,
    tier or confidence never enters it, whatever *raw* carries.
    """
    text = getattr(raw, "text", "")
    result = ReasoningResult(
        text=text if isinstance(text, str) else str(text or ""),
        tier=tier,
        model=str(getattr(raw, "model", "") or tier),
        tokens_used=_count(getattr(raw, "tokens_used", 0)),
        latency_ms=_count(getattr(raw, "latency_ms", 0)),
        reasoning_source=reasoning_source(tier),
        prompt=prompt,
    )
    action = getattr(raw, "reported_action", None)
    claimed = getattr(raw, "reported_action_tier", None)
    return Receipt(
        result=result,
        reported_action=action if isinstance(action, str) and action else None,
        claimed_tier=claimed if isinstance(claimed, str) else None,
    )


def held_hook_result(returned: Any, original: ReasoningResult) -> ReasoningResult:
    """A `post_reasoning` hook's result, held to the normaliser's rule.

    The hook may change the text and the reasoning; every other member is the
    runtime's, and an action, tier or confidence it carries is dropped.
    """
    text = _member(returned, "text")
    reasoning = _member(returned, "reasoning")
    return ReasoningResult(
        text=text if isinstance(text, str) else original.text,
        tier=original.tier,
        model=original.model,
        tokens_used=original.tokens_used,
        latency_ms=original.latency_ms,
        reasoning_source=original.reasoning_source,
        prompt=original.prompt,
        reasoning=reasoning if isinstance(reasoning, str) else original.reasoning,
        reasoning_status=original.reasoning_status,
        correlation_id=original.correlation_id,
    )


def advisory_action(skill: Any, reported_action: str | None) -> str | None:
    """The action an unmatched call may act on, at Tier A, or None.

    Only a name the skill declares, with an explicit Tier A, that the action
    registry also holds at Tier A. Any other report is not acted on, at any
    tier and through no approval.
    """
    if not reported_action:
        return None
    actions = getattr(skill, "actions", None)
    available = actions.get("available") if isinstance(actions, dict) else None
    for entry in available if isinstance(available, list) else []:
        if isinstance(entry, dict) and entry.get("name") == reported_action:
            declared = str(entry.get("tier", "")).upper()
            if declared == "A" and enforce_minimum_tier(reported_action, "A") == "A":
                return reported_action
            return None
    return None


def declared_trigger(skill: Any, trigger_name: str) -> Any:
    """The trigger *skill* declares under *trigger_name*, or None."""
    if not trigger_name:
        return None
    for trigger in getattr(skill, "triggers", None) or []:
        name = (
            trigger.get("name")
            if isinstance(trigger, dict)
            else getattr(trigger, "name", None)
        )
        if name == trigger_name:
            return trigger
    return None


def requested_approval_timeout(context: Any) -> int | None:
    """The matched trigger's `approval_timeout_seconds`, or None if it has none."""
    trigger = declared_trigger(
        getattr(context, "skill", None), str(getattr(context, "trigger_name", "") or "")
    )
    raw = (
        trigger.get("approval_timeout_seconds")
        if isinstance(trigger, dict)
        else getattr(trigger, "approval_timeout_seconds", None)
    )
    return raw if type(raw) is int else None


def declared_safe_default(context: Any) -> str | None:
    """The matched trigger's `safe_default_action`, or None if it has none."""
    trigger = declared_trigger(
        getattr(context, "skill", None), str(getattr(context, "trigger_name", "") or "")
    )
    raw = (
        trigger.get("safe_default_action")
        if isinstance(trigger, dict)
        else getattr(trigger, "safe_default_action", None)
    )
    return raw if isinstance(raw, str) and raw else None


def plan_defaults(
    context: Any, safe_default_action: str, approval_timeout: object
) -> tuple[str, int]:
    """The safe default and effective timeout an approval plan takes.

    The matched trigger's declarations; the caller's values stand only where
    the context names no trigger that declares them.
    """
    requested = requested_approval_timeout(context)
    return (
        declared_safe_default(context) or safe_default_action,
        effective_approval_timeout(
            approval_timeout if requested is None else requested
        ),
    )


def effective_approval_timeout(
    requested: object,
    *,
    minimum: int = MIN_APPROVAL_TIMEOUT_S,
    maximum: int = MAX_PROPOSAL_LIFETIME_S,
) -> int:
    """*requested* clamped to the release bounds; a non-integer asks the default."""
    if type(requested) is not int:
        requested = DEFAULT_APPROVAL_TIMEOUT_S
    return max(minimum, min(int(requested), maximum))


def _member(value: Any, name: str) -> Any:
    if isinstance(value, dict):
        return value.get(name)
    return getattr(value, name, None)


def _count(value: object) -> int:
    return value if type(value) is int and value >= 0 else 0
