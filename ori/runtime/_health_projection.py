# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""What the health export sends: each block reduced to runtime-health/v4's members.

Inside every block only the members v4's remote projection lists, or the
current encoding's names for the same closed facts, leave the device, nested
objects and map values included, so sender numbers, device
identities, actuator wiring, prose and every path but `health_socket_path`
(which the current encoding requires) stay local, and a member added
later stays local until it is listed here. v4's counts take the place of
identity lists. The top-level member set and its JSON kinds stay the
runtime's current encoding, which a reader of an unmarked export checks;
v4's marker and minimal projection follow the snapshot's v4 adoption.
"""

from __future__ import annotations

from typing import Any

#: A member's rule: `True` keeps a scalar or a list of scalars; a dict filters
#: a nested object; a one-element list filters each item of an array; `Map`
#: keeps the names of a map whose names are data and filters each value.
_Rule = Any


class Map:
    """A map whose names are data: every name is kept, each value filtered."""

    def __init__(self, value: _Rule) -> None:
        self.value = value


_COUNT = "count"


def _members(*names: str) -> dict[str, _Rule]:
    # `available` and `enabled` are how the current encoding says a block has
    # not reported or is off; both are closed booleans.
    return dict.fromkeys(("state", "available", "enabled", *names), True)


_TOP_LEVEL = ("device_id", "uptime_s", "health_socket_path", "status", "critical")

BLOCKS: dict[str, _Rule] = {
    "degradation_reasons": True,
    "capability_posture": _members(
        "sms_available", "whatsapp_available", "gateway_reachable",
        "local_slm_loaded", "relay_connected", "internet_available",
        "checked_at_ms", "expires_at_ms", "gateway_last_heartbeat_ms",
    ),
    "sensors": [
        dict.fromkeys(
            (
                "id", "type", "protocol", "poll_interval_ms", "connection",
                "connected", "last_seen_ms", "stale", "measurement_degraded",
                "consecutive_refusals", "near_floor", "near_floor_ms",
            ),
            True,
        )
    ],
    "device_policy": _members(
        "policy_held", "policy_version", "tier", "relay_b_enabled",
        "relay_c_enabled", "cloud_llm_enabled", "alert_sms_monthly_cap",
        "alert_whatsapp_monthly_cap", "expiry", "valid_until", "issued_at",
        "is_expired",
    ),
    "alert_outbox": _members(
        "backlog_count", "tier_d_unresolved_count", "tier_d_max_attempts",
        "tier_d_oldest_age_ms", "tier_d_age_bound_ms",
        "protection_degraded_unresolved_count",
        "protection_degraded_max_attempts",
        "protection_degraded_oldest_age_ms", "oldest_non_tier_d_age_ms",
        "overdue_bound_ms", "oldest_queued_original_ts", "oldest_queued_at_ms",
        "oldest_queued_age_ms", "retry_interval_minutes",
        "max_non_tier_d_attempts", "tier_d_critical_warning_threshold",
        "batch_size",
    ),
    "alert_reports": _members(
        "report_key_loaded", "unreported_attempts", "unreported_observations",
        "unreported_withholdings", "dropped_optional_observations",
        "dropped_tier_d_observations",
        "dropped_protection_degraded_observations", "disabled_overflow",
        "capped_overflow", "refused_not_canonical", "refused_malformed",
        "refused_device_mismatch",
    ),
    "gateway_broker_posture": _members(
        "gateway_enabled", "deployment_check", "anonymous_access", "acl_policy",
        "require_credentials", "credentials_configured",
        "requires_acl_hardening",
    ),
    "state_store_encryption": _members(
        "mode", "satisfied", "marker_configured", "path_prefix_configured"
    ),
    "evidence": {
        **_members(
            "public_key_hex", "protocol_version", "action_event_type",
            "anchor_epoch_id", "inbound_route_connected", "posture_problems",
            "application_storage_fault", "application_defect_fault",
            "attestation_summary_available", "registration_available",
            "delivery_ledger_available", "chain_head_hash",
            "pending_export_count", "last_attested_action_id",
            "attestation_gap_count", "contributor_links_unresolved",
            "registration_status", "registration_pending_since_ms",
            "registration_confirmation_overdue", "registration_offer",
            "delivery_stop_status", "stopped_local_artifact_count",
            "stopped_local_bytes", "oldest_stopped_local_since_ms",
            "foreign_identity_pending_count", "ingest_refusal_count",
            "courier_answer_faults", "awaiting_receipt_count",
            "oldest_awaiting_receipt_age_ms",
        ),
        "status_counts": Map(_COUNT),
        "action_records": _members(
            "pending", "outcome_unknown", "dispatch_unproven", "lost",
            "ceiling", "unknown_live", "oldest_pending_age_ms",
            "recovery_failed",
        ),
        "last_disposition": dict.fromkeys(
            ("disposition", "scope", "observed_at_ms"), True
        ),
        "last_ingest_refusal": dict.fromkeys(
            ("artifact_type", "reason", "observed_at_ms"), True
        ),
    },
    "action_log_records": {
        **_members(
            "pending", "oldest_pending_age_ms", "ceiling", "lost",
            "stall_bound_ms", "decision_records_lost",
        ),
        "loss_incidents": [
            dict.fromkeys(
                (
                    "incident_id", "kind", "count", "first_observed_at_ms",
                    "acknowledged", "acknowledged_at_ms",
                ),
                True,
            )
        ],
    },
    "commissioning": {
        **_members(
            "binding_seq", "binding_hash", "anchors_configured",
            "actuation_licensed", "problems",
        ),
        # Actuator identities, mappings, proofs and driver state stay local.
        "zones": [
            dict.fromkeys(("zone_id", "sensor_id", "state", "availability"), True)
        ],
        # `stage` and `reason` are free text.
        "last_verdict": dict.fromkeys(("binding_seq", "at_ms"), True),
    },
    "safety_registry": _members("trip_verification_deadline_ms"),
    "safety_zones": [
        {
            **dict.fromkeys(
                (
                    "zone_id", "profile_id", "activation", "trip_state",
                    "command_status", "effect_verified",
                    "measurement_degraded", "rejected_input_active",
                    "last_rejected_reason", "binding_seq", "trip_age_ms",
                    "backend_drivability", "operating_state_unknown",
                    "protection_claim",
                ),
                True,
            ),
            "qualification": dict.fromkeys(
                (
                    "state", "fixture_hash", "expires_at_ms", "sessions_used",
                    "sessions_remaining", "min_acceptable_seq",
                ),
                True,
            ),
        }
    ],
    # The registry's pairs and machines are local diagnostics; the current
    # encoding still requires an object or null here.
    "safety": {},
    "firmware_mqtt_operator": dict.fromkeys(
        ("available", "contract", "schema_version"), True
    ),
    "community_skills": _members("anchor_usable", "refused_skills"),
    "config_authority": _members(
        "signature_required", "signature_verified", "dotenv_loaded",
        "unsigned_value_source",
    ),
    "skill_hooks": _members("required_unavailable", "optional_unavailable"),
    "telemetry_export": _members(
        "transport_available", "suspended", "queued_events",
        "retained_events", "dropped_events", "unconfirmed_events",
        "declined_events", "refused_events",
        # The current encoding's closed members; `refusal_detail` is prose.
        "refusal_status", "refused_at_ms", "duplicate_events",
        "nonconformant_responses", "unreadable_responses",
    ),
    "mqtt_ingress": {
        "state": True,
        "families": Map(
            dict.fromkeys(
                ("payload_too_large", "volume_dropped", "member_refused"), True
            )
        ),
    },
    "gateway_publication": _members(
        "heartbeat_clock_out_of_range", "signing_clock_refusing"
    ),
    "reasoning": _members("gateway_tier_overrides"),
    "process_supervision": _members("posture", "checked_at_ms"),
    "node_state": {"state": True, "withheld": True},
    "last_alert_timestamps": {"by_channel": Map(_COUNT)},
}  # fmt: skip

_FIRMWARE_LIVENESS = (
    "loop", "started_age_ms", "interval_ms", "per_device_timeout_ms",
    "max_concurrent", "expiry_window_ms", "supervised_devices",
    "supported_device_capacity", "worst_case_device_latency_ms",
    "consecutive_tick_failures", "last_successful_tick_age_ms", "degraded",
    # The current encoding's names for the same closed facts.
    "running", "started", "interval_s", "per_device_timeout_s",
    "last_successful_tick_age_s", "worst_case_device_latency_s", "critical",
    "over_capacity",
)  # fmt: skip
_LOCKOUT = (
    "enforcement_enabled", "risk_window_ms", "stale_after_ms",
    "incident_sender_limit",
)  # fmt: skip
_SCALAR = (str, int, float, bool, type(None))


def _filtered(value: Any, rule: _Rule) -> Any:
    """*value* under *rule*; a value not of the rule's shape projects as null,
    so nothing unlisted leaves inside a member of the wrong type."""
    if rule is _COUNT:
        return value if type(value) is int else None
    if rule is True:
        if isinstance(value, list):
            return value if all(isinstance(item, _SCALAR) for item in value) else None
        return value if isinstance(value, _SCALAR) else None
    if isinstance(rule, Map):
        if not isinstance(value, dict):
            return None
        return {name: _filtered(item, rule.value) for name, item in value.items()}
    if isinstance(rule, list):
        if not isinstance(value, list):
            return None
        return [_filtered(item, rule[0]) for item in value]
    if not isinstance(value, dict):
        return None
    return {name: _filtered(value[name], rule[name]) for name in rule if name in value}


def _counted(block: Any, members: tuple[str, ...], counts: dict[str, int]) -> Any:
    """*block*'s status; once it reports, *members* and *counts* in place of
    identity lists. A block of the current encoding has no `state` to say so."""
    if not isinstance(block, dict):
        return None
    if block.get("state", "available") != "available" or block.get("enabled") is False:
        return _filtered(block, _members())
    projected: dict[str, Any] = _filtered(block, _members(*members))
    projected.update(counts)
    return projected


def _items(block: Any, name: str) -> list[Any]:
    items = block.get(name) if isinstance(block, dict) else None
    return items if isinstance(items, list) else []


def _states(items: list[Any], name: str) -> list[Any]:
    return [item.get(name) for item in items if isinstance(item, dict)]


def _firmware(snapshot: dict[str, Any], exported: dict[str, Any]) -> None:
    if "remote_command_lockout" in snapshot:
        lockout = snapshot["remote_command_lockout"]
        locked = _states(_items(lockout, "senders"), "locked_out")
        exported["remote_command_lockout"] = _counted(
            lockout,
            _LOCKOUT,
            {
                "sender_count": len(locked),
                "locked_out_sender_count": locked.count(True),
            },
        )
    if "firmware_liveness" in snapshot:
        liveness = snapshot["firmware_liveness"]
        exported["firmware_liveness"] = _counted(
            liveness,
            _FIRMWARE_LIVENESS,
            {
                "expiring_device_count": len(_items(liveness, "expiring_device_ids")),
                "undeclared_device_count": len(
                    _items(liveness, "undeclared_device_ids")
                ),
            },
        )
    if "firmware_reading_age" in snapshot:
        ages = snapshot["firmware_reading_age"]
        bounds = _states(_items(ages, "devices"), "liveness_bound")
        exported["firmware_reading_age"] = _counted(
            ages,
            ("signing_runtime",),
            {
                "device_count": len(bounds),
                "unbounded_device_count": bounds.count("unbounded"),
            },
        )
    if "firmware_controller_profiles" in snapshot:
        profiles = snapshot["firmware_controller_profiles"]
        states = _states(_items(profiles, "alarm_channels"), "state")
        projected = _counted(
            profiles,
            (),
            {
                "documents_refused_count": len(_items(profiles, "documents_refused")),
                "alarm_channel_count": len(states),
                "alarm_as_of_count": states.count("as_of"),
                "alarm_unknown_count": states.count("unknown"),
            },
        )
        if projected is not None and "documents_held" in profiles:
            projected["documents_held"] = _filtered(
                profiles["documents_held"], [dict.fromkeys(("id", "digest"), True)]
            )
        exported["firmware_controller_profiles"] = projected


def health_export(snapshot: dict[str, Any]) -> dict[str, Any]:
    """*snapshot* as the health export sends it; *snapshot* is not changed."""
    exported: dict[str, Any] = {
        name: _filtered(snapshot[name], True) for name in _TOP_LEVEL if name in snapshot
    }
    for name, rule in BLOCKS.items():
        if name in snapshot:
            exported[name] = _filtered(snapshot[name], rule)
    _firmware(snapshot, exported)
    return exported
