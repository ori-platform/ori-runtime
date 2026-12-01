# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Holding a gateway reasoning result to its trigger's tier."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("ori.reasoning.elevator")


class GatewayTierHold:
    """Holds accepted gateway results to their matched trigger's tier, and
    counts the claims that differed for runtime-health/v4 `reasoning`."""

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled
        self._overrides = 0

    def hold(self, result: Any, rule_result: Any, rejection: object) -> None:
        """Count a claim off the trigger's tier, D included, before any hold or
        rejection cap; then hold the result, or cap it to A on a rejection."""
        if rule_result.matched and result.action_tier != rule_result.action_tier:
            self._overrides += 1
        hold_gateway_tier(result, rule_result, rejection)
        if rejection is not None:
            result.action_tier = "A"

    def health(self) -> dict[str, Any]:
        """`disabled` when no gateway reasoner was built; the count is held in
        the process and starts at 0."""
        if not self._enabled:
            return {"state": "disabled"}
        return {"state": "available", "gateway_tier_overrides": self._overrides}


def hold_gateway_tier(result: Any, rule_result: Any, rejection: object) -> None:
    """Hold a gateway reasoning result to a matched trigger's tier, logging any
    override.

    Reasoning grants no authority: a matched trigger's tier is authoritative.
    A gateway's claimed tier is logged whenever it is overridden, so a gateway
    attempting escalation is visible, not only one that claims D. A claimed D
    is left to the later clamp, and a rejected result to its own downgrade.
    """
    if not rule_result.matched or result.action_tier == "D" or rejection is not None:
        return
    if result.action_tier != rule_result.action_tier:
        logger.warning(
            "IntelligenceElevator: clamping action tier from %s to %s for "
            "trigger=%r (from gateway reasoning)",
            result.action_tier,
            rule_result.action_tier,
            rule_result.rule_name,
        )
    result.action_tier = rule_result.action_tier
