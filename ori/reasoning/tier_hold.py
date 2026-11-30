# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Holding a reasoning result to its trigger's tier."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("ori.reasoning.elevator")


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
