# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The tier each action of a reasoning call dispatches at, and the gate that holds it.

`reason_and_dispatch` reaches the dispatcher only through :class:`DispatchGate`,
so every branch, the post-action path and the safety notice included, takes
its tier from :func:`action_dispatch_tier` or does not dispatch.

A call that came through the dispatch coordinator carries its trigger's plan
and runs only what the plan names, at the tier the plan earned. The one action
it runs unnamed is ``log_to_dashboard`` when the rejection cap substituted it
for a trigger with no declared Tier A action. Anything else is refused: the
call reads its action names from the skill's declaration, and the plan is the
only record of what was admitted and at what authority, so a name it does not
hold was never assigned one.

A call with no plan did not come through the coordinator (a direct caller, as
the elevator's own tests are). Each action passes admission through
:func:`fallback_action_tier`: a matched call's runs at its own tier, and an
unmatched call (an advisory, or the runtime's safety notice) runs only an
informational action, at Tier A.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING

from ori.network.events import ActionResult, ReasoningResult
from ori.reasoning.action_taken import REFUSED_TARGET_CHANGED
from ori.reasoning.dispatch_plan import (
    DispatchOutcome,
    PlannedAction,
    TriggerPlan,
    assign_action_tier,
)
from ori.reasoning.rule_engine import RuleResult
from ori.utils.time_utils import now_ms

if TYPE_CHECKING:
    from ori.reasoning.action_dispatcher import ActionDispatcher
    from ori.reasoning.elevator import SkillContext

logger = logging.getLogger(__name__)

#: What a result says when the gate refused its action before dispatch.
REFUSED_AT_THE_GATE = "refused_at_the_reasoning_gate"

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
    tier = fallback_action_tier(action=action, declared_tier=declared_tier)
    if rule_result.matched or tier is None or tier == "A":
        return tier
    # An unmatched call acts only on informational actions, at Tier A.
    logger.warning(
        "IntelligenceElevator: not dispatching action=%r — an unmatched call "
        "runs informational actions only",
        action,
    )
    return None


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


def record_planned_outcome(planned: PlannedAction, outcome: ActionResult) -> None:
    """Write back what one action actually reached, for cooldown accounting.

    Read from the dispatcher's own result rather than assumed at scheduling
    time: an action can be admitted into this path and still be refused at the
    resource gate, and a trigger refused there has not had its turn.
    """
    taken = str(getattr(outcome, "action_taken", "") or "")
    asked = getattr(outcome, "approved", None) is not None
    if taken.startswith("refused_") and not (asked and taken == REFUSED_TARGET_CHANGED):
        planned.outcome = DispatchOutcome.FULLY_REFUSED
        planned.refusal = taken[len("refused_") :]
    elif taken == "coalesced":
        planned.outcome = DispatchOutcome.JOINED_ATTEMPT
    elif asked:
        # An operator was asked. Asking again immediately is the noise cooldown
        # exists to stop, whatever the answer was and whether the target held.
        planned.outcome = DispatchOutcome.PROPOSAL_OPENED
    else:
        planned.outcome = DispatchOutcome.ATTEMPTED


class DispatchGate:
    """The dispatcher as one reasoning call holds it.

    Every action runs at the tier :func:`action_dispatch_tier` assigns, or not
    at all, so no branch of the call reaches the dispatcher another way. The
    caller sets :attr:`rule_result` and :attr:`rejection_capped` once it knows
    them; until then the call counts as unmatched.
    """

    def __init__(
        self,
        dispatcher: ActionDispatcher,
        *,
        plan: TriggerPlan | None,
        declared_tiers: Mapping[str, str],
    ) -> None:
        self._dispatcher = dispatcher
        self._plan = plan
        self._planned = {p.action: p for p in plan.actions} if plan is not None else {}
        self._declared_tiers = declared_tiers
        self.rule_result = RuleResult(matched=False, action_tier="A")
        self.rejection_capped = False

    async def dispatch(
        self, *, action: str, context: SkillContext, result: ReasoningResult
    ) -> ActionResult:
        """Dispatch *action* at the gate's tier and return the dispatcher's
        result; a refused action is not dispatched, and its result says so."""
        planned = self._planned.get(action)
        tier = action_dispatch_tier(
            action=action,
            declared_tier=self._declared_tiers.get(action, "A"),
            plan=self._plan,
            planned=planned,
            rule_result=self.rule_result,
            rejection_capped=self.rejection_capped,
        )
        if tier is None:
            return ActionResult(
                action_name=action,
                tier=self._declared_tiers.get(action, "A"),
                executed=False,
                approved=None,
                action_taken=REFUSED_AT_THE_GATE,
                timestamp=now_ms(),
            )
        if planned is None and self._plan is not None:
            # The rejection cap's substitute takes the trigger's turn, so the
            # plan records it: the plan's charge reads only what was recorded.
            planned = PlannedAction(
                action=action, dispatch_tier=tier, identity=None, tier_d_granted=False
            )
            self._plan.actions.append(planned)
        outcome = await self._dispatcher.dispatch(
            action=action, tier=tier, context=context, result=result
        )
        if planned is not None:
            record_planned_outcome(planned, outcome)
        return outcome
