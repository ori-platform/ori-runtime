# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health's count of gateway tier claims off the trigger's tier."""

from __future__ import annotations

from typing import Any


class GatewayTierHold:
    """runtime-health `reasoning`: `gateway_tier_overrides` counts only a
    gateway-api/v2 response, and this runtime accepts gateway-api/v3 only,
    whose reply claims no tier (runtime-health/v5), so the count is 0."""

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled

    def health(self) -> dict[str, Any]:
        """`disabled` when no gateway reasoner was built."""
        if not self._enabled:
            return {"state": "disabled"}
        return {"state": "available", "gateway_tier_overrides": 0}
