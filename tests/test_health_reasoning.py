# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health `reasoning`, through the real `_build_health_snapshot`."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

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


async def test_the_block_reports_no_override_under_gateway_api_v3(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    runtime._elevator = IntelligenceElevator(
        local_llm=AsyncMock(), gateway_reasoner=AsyncMock()
    )
    snapshot = await runtime._build_health_snapshot()
    assert snapshot["reasoning"] == {"state": "available", "gateway_tier_overrides": 0}
    assert "status" not in snapshot and snapshot["critical"] is False


def test_the_hold_reads_disabled_without_a_gateway() -> None:
    assert GatewayTierHold(enabled=False).health() == {"state": "disabled"}
