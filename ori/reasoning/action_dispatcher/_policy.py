# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Policy and capability: the device policy, relay enablement and comms posture
the other dispatcher seams consult."""

from typing import Any

from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_dispatcher._core import DispatcherCore
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.policy_gate import permits_tier_b_c


class PolicyAndCapability(DispatcherCore):
    """What the held policy and the comms posture permit."""

    def update_policy(self, policy: DevicePolicy | None) -> None:
        """Update the active DevicePolicy; ``None`` holds none (`_no_policy`)."""
        self._policy = policy if policy is not None else self._no_policy()
        self._sync_policy_led_state()

    def _active_policy(self) -> DevicePolicy:
        """What decides: the held policy, or an expired lease with none held."""
        return self._policy if self._policy is not None else DevicePolicy.none_held()

    def update_capability_posture(self, posture: CapabilityPosture | None) -> None:
        self._capability_posture = posture

    def current_policy_version(self) -> int | None:
        if self._policy is None:
            return None
        return int(self._policy.policy_version)

    def get_policy_state_snapshot(self) -> dict[str, Any]:
        """Return current in-memory DevicePolicy state for diagnostics."""
        if self._policy is None:
            return {
                "available": False,
                "policy_version": None,
                "tier": None,
                "relay_b_enabled": None,
                "relay_c_enabled": None,
                "cloud_llm_enabled": None,
                "alert_sms_monthly_cap": None,
                "alert_whatsapp_monthly_cap": None,
                "valid_until": None,
                "issued_at": None,
                "is_expired": None,
            }
        return {
            "available": True,
            "policy_version": int(self._policy.policy_version),
            "tier": str(self._policy.tier),
            "relay_b_enabled": bool(self._policy.relay_b_enabled),
            "relay_c_enabled": bool(self._policy.relay_c_enabled),
            "cloud_llm_enabled": bool(self._policy.cloud_llm_enabled),
            "alert_sms_monthly_cap": self._policy.alert_sms_monthly_cap,
            "alert_whatsapp_monthly_cap": self._policy.alert_whatsapp_monthly_cap,
            "valid_until": int(self._policy.valid_until),
            "issued_at": int(self._policy.issued_at),
            "is_expired": bool(self._policy.is_expired),
        }

    def permits_tier_b_c_action(self, action: str, action_tier: str) -> bool:
        """device-policy/v3's decision for any action (`policy_gate`)."""
        return permits_tier_b_c(
            action,
            action_tier,
            self._active_policy(),
            relay_enabled=self._relay_b_c_enabled,
        )

    def permits_external_alert(
        self,
        *,
        channel: str,
        action_tier: str,
        current_month_count: int,
    ) -> bool:
        active_policy = self._active_policy()
        return active_policy.permits_external_alert(
            channel=channel,
            action_tier=str(action_tier).upper(),
            current_month_count=current_month_count,
        )

    def permits_alert_class(
        self, alert_class: str | None, *, action_tier: str = "A"
    ) -> bool:
        """Whether a customer preference leaves this alert class switched on."""
        active_policy = self._active_policy()
        return active_policy.permits_alert_class(
            alert_class, action_tier=str(action_tier).upper()
        )

    def _tier_c_comms_available(self) -> bool:
        if self._capability_posture is not None:
            return bool(
                self._capability_posture.sms_available
                or self._capability_posture.whatsapp_available
            )
        return bool(
            self._alert_sender is not None and self._config.get("operator_contact")
        )
