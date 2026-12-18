# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The tier each action of a reasoning call dispatches at, planned or not.

The dispatch coordinator plans every default its trigger declares, so a matched
action reaches the fallback here in two cases only:

- the rejection cap left no declared Tier A action and the call substituted
  ``log_to_dashboard``, which the plan does not name;
- the call carries no plan, because it did not come through the coordinator (a
  direct caller, as the elevator's own tests are).

Either way the tier is the action's own, never the incident's.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


def action_dispatch_tier(
    *,
    action: str,
    declared_tier: str,
    first_party: bool,
    planned: Any,
    rule_result: Any,
    rejection_capped: bool,
) -> str | None:
    """The tier one action of this call dispatches at, or None to skip it.

    A planned action runs at the tier its plan earned, and not at all once the
    discovery barrier attempted it at Tier D or the plan refused it. An
    unmatched call's advisory action runs at Tier A. Any other action runs at
    its own tier through :func:`fallback_action_tier`.
    """
    if planned is not None:
        if planned.tier_d_granted:
            # Already attempted at the discovery barrier, before any reasoning
            # was scheduled. Dispatching it again here would be a second
            # physical act for one condition.
            return None
        return planned.dispatch_tier if planned.admitted else None
    if not rule_result.matched:
        return "A"  # an advisory action, at its declared tier
    return fallback_action_tier(
        action=action,
        declared_tier=declared_tier,
        first_party=first_party,
        rule_result=rule_result,
        incident_tier="A" if rejection_capped else rule_result.action_tier,
    )


def fallback_action_tier(
    *,
    action: str,
    declared_tier: str,
    first_party: bool,
    rule_result: Any,
    incident_tier: str,
) -> str | None:
    """The authority one matched action runs under when its plan does not name it.

    The same two-axis rule the coordinator applies, minus the parts only an
    event-wide view can decide: without a discovery barrier nothing here can
    establish that this is the licensed protective act for the condition, so
    the Tier D branch is not reachable and the result is capped at C.

    Returns None when the action is refused at admission. A refusal is not a
    weak tier: dispatching a refused action at the tier the refusal left
    behind would run an ungoverned or unbound action as though it were
    informational.
    """
    from ori.reasoning.dispatch_plan import assign_action_tier

    planned = assign_action_tier(
        action=action,
        incident_tier=str(incident_tier or "A"),
        declared_tier=declared_tier,
        bypass_llm=bool(getattr(rule_result, "bypass_llm", False)),
        first_party=first_party,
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
