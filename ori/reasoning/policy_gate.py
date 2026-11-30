# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Which Tier B and C actions the device policy lets run (device-policy/v3)."""

from __future__ import annotations

import logging
from typing import Any

from ori.network.events import ActionTier
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.tier_c_admission import governed_outcome

logger = logging.getLogger("ori.reasoning.action_dispatcher")


def permits_tier_b_c(
    action: str, tier: str, policy: DevicePolicy, *, relay_enabled: bool
) -> bool:
    """Whether *action* may run at *tier*.

    Every Tier B and C action consults the policy, whatever it drives; a relay
    outcome also needs `relay.enabled`, which is site wiring and governs nothing
    else. Tier A and D never consult it.
    """
    if tier not in (ActionTier.SOFT_PHYSICAL, ActionTier.HARD_PHYSICAL):
        return True
    if governed_outcome(action) is not None and not relay_enabled:
        return False
    return policy.permits_action(tier)


async def late_refusal(
    action: str,
    tier: str,
    *,
    permitted: bool,
    resource_gate: Any,
    gate_token: Any,
    proposal_id: str,
) -> str | None:
    """Why an approved action must not run after all, or None.

    The policy is consulted again before an approved action executes. A higher
    authority may also have taken the resource while the operator decided;
    acting then would undo the act that displaced this proposal, which for a
    Tier D trip means closing a circuit a safety condition had just opened.
    """
    if not permitted:
        logger.warning(
            "ActionDispatcher: refusing an approved %r — the device policy no "
            "longer permits Tier %s",
            action,
            tier,
        )
        return "refused_policy"
    if gate_token is None or resource_gate is None:
        return None
    if await resource_gate.reply_admitted(gate_token):
        return None
    logger.warning(
        "ActionDispatcher: refusing a late approval for action=%r proposal=%s — "
        "the resource is no longer this proposal's to drive",
        action,
        proposal_id,
    )
    return "refused_late_approval"
