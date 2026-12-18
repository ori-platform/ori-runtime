# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The tier each action of a reasoning call dispatches at.

A call that came through the dispatch coordinator carries its trigger's plan
and runs only what the plan names, at the tier the plan earned. The one action
it runs unnamed is ``log_to_dashboard`` when the rejection cap substituted it
for a trigger with no declared Tier A action. Anything else is refused: a skill
reloaded after planning can hand the call a default no plan governed.

A call with no plan did not come through the coordinator (a direct caller, as
the elevator's own tests are). Its matched actions run at their own tier
through :func:`fallback_action_tier`; an unmatched call's run at Tier A.
"""

from __future__ import annotations

import logging

from ori.reasoning.dispatch_plan import PlannedAction, TriggerPlan, assign_action_tier
from ori.reasoning.rule_engine import RuleResult

logger = logging.getLogger(__name__)

#: What the rejection cap dispatches when a trigger declares no Tier A action.
REJECTION_CAP_SUBSTITUTE = "log_to_dashboard"


def action_dispatch_tier(
    *,
    action: str,
    declared_tier: str,
    plan: TriggerPlan | None,
    planned: PlannedAction | None,
    rule_result: RuleResult,
    rejection_capped: bool,
) -> str | None:
    """The tier one action of this call dispatches at, or None to skip it.

    *planned* is *plan*'s entry for *action*, if it names it. A planned action
    runs at the tier its plan earned, and not at all once the discovery barrier
    attempted it at Tier D or the plan refused it.
    """
    if planned is not None:
        if planned.tier_d_granted:
            # Already attempted at the discovery barrier, before any reasoning
            # was scheduled. Dispatching it again here would be a second
            # physical act for one condition.
            return None
        return planned.dispatch_tier if planned.admitted else None
    if plan is not None:
        if rejection_capped and action == REJECTION_CAP_SUBSTITUTE:
            return fallback_action_tier(action=action, declared_tier=declared_tier)
        logger.warning(
            "IntelligenceElevator: not dispatching action=%r — trigger=%r's plan "
            "does not name it",
            action,
            plan.trigger_name,
        )
        return None
    if not rule_result.matched:
        return "A"  # an advisory action, at its declared tier
    return fallback_action_tier(action=action, declared_tier=declared_tier)


def fallback_action_tier(*, action: str, declared_tier: str) -> str | None:
    """The authority one action runs under when no plan names it.

    The coordinator's two-axis rule with no binding, so the Tier D branch cannot
    hold and the result is the action's own tier, capped at C.

    Returns None when the action is refused at admission. A refusal is not a
    weak tier: dispatching a refused action at the tier the refusal left
    behind would run an ungoverned or unbound action as though it were
    informational.
    """
    planned = assign_action_tier(
        action=action,
        incident_tier="A",
        declared_tier=declared_tier,
        bypass_llm=False,
        first_party=False,
        declared_actions=(),
        binding=None,
        has_executor=False,
    )
    if planned.refusal:
        logger.warning(
            "IntelligenceElevator: not dispatching action=%r — %s",
            action,
            planned.refusal,
        )
        return None
    return planned.dispatch_tier
