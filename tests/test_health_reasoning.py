# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health/v4 `reasoning`, through the real `_build_health_snapshot`."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from ori.reasoning.elevator import IntelligenceElevator
from ori.reasoning.tier_hold import GatewayTierHold
from tests.test_health_gateway_publication import _runtime


async def test_the_block_reads_disabled_before_an_elevator_exists(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    runtime._elevator = None
    snapshot = await runtime._build_health_snapshot()
    assert snapshot["reasoning"] == {"state": "disabled"}


async def test_the_block_carries_the_elevators_count(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    elevator = IntelligenceElevator(local_llm=AsyncMock(), gateway_reasoner=AsyncMock())
    elevator.gateway_tier._overrides = 3
    runtime._elevator = elevator
    snapshot = await runtime._build_health_snapshot()
    assert snapshot["reasoning"] == {"state": "available", "gateway_tier_overrides": 3}
    assert "status" not in snapshot and snapshot["critical"] is False


def test_a_response_to_no_matched_trigger_is_not_counted() -> None:
    hold = GatewayTierHold(enabled=True)
    result = SimpleNamespace(action_tier="C")
    hold.hold(result, SimpleNamespace(matched=False, action_tier="A"), None)
    assert hold.health() == {"state": "available", "gateway_tier_overrides": 0}
    assert result.action_tier == "C"


@pytest.mark.parametrize(
    ("trigger", "claimed", "counted"),
    [("C", "A", 1), ("C", "B", 1), ("B", "C", 1), ("B", "B", 0), ("C", "C", 0)],
)
def test_the_claim_is_compared_with_the_triggers_declared_tier(
    trigger: str, claimed: str, counted: int
) -> None:
    """Whichever way the claim differs from the trigger's tier, it counts once."""
    hold = GatewayTierHold(enabled=True)
    result = SimpleNamespace(action_tier=claimed)
    rule = SimpleNamespace(matched=True, action_tier=trigger, rule_name="probe")
    hold.hold(result, rule, None)
    assert hold.health()["gateway_tier_overrides"] == counted
    assert result.action_tier == trigger
