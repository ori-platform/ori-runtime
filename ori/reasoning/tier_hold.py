# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health/v4's count of gateway tier claims off the trigger's tier."""

from __future__ import annotations

from typing import Any


class GatewayTierHold:
    """Counts accepted gateway responses whose claimed tier differs from the
    matched trigger's, for runtime-health/v4 `reasoning`.

    The claim is read only at receipt, before the normaliser drops it; the
    count is all that is kept, and nothing logs or acts on the claim.
    """

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled
        self._overrides = 0

    def count(self, claimed_tier: str | None, rule_result: Any) -> None:
        """Count one accepted response to a matched trigger that claimed another tier."""
        if getattr(rule_result, "matched", False) and claimed_tier != str(
            getattr(rule_result, "action_tier", "")
        ):
            self._overrides += 1

    def health(self) -> dict[str, Any]:
        """`disabled` when no gateway reasoner was built; the count is held in
        the process and starts at 0."""
        if not self._enabled:
            return {"state": "disabled"}
        return {"state": "available", "gateway_tier_overrides": self._overrides}
