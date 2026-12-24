# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""How component health folds into one status, and the degradation reasons."""

from typing import Any

from ori.gateway.node_heartbeat import (
    APPLICATION_DEFECT,
    CLOCK_REFUSED,
    DEGRADATION_REASON_FIRMWARE_LIVENESS,
    DELIVERY_STOPPED,
    REGISTRATION_OVERDUE,
    SIGNING_DOMAINS_UNDECLARED,
    SUBSYSTEM_STARTING,
    SUBSYSTEM_STATE_UNKNOWN_CRITICAL,
    snapshot_degradation_reasons,
)
from ori.runtime._alert_outbox_health import alert_outbox_conditions
from ori.security.evidence.registration import (
    DELIVERY_EPOCH_STOPPED,
    DELIVERY_IDENTITY_STOPPED,
    DELIVERY_STATUS_FIELD,
)

_HEALTH_SEVERITY_RANK = {"degraded": 1, "critical": 2}


def fold_health_status(severities: list[str]) -> str | None:
    """The most severe condition that holds, or None when none does.

    An unrecognised severity raises rather than ranking as either.
    """
    return max(severities, key=_HEALTH_SEVERITY_RANK.__getitem__, default=None)


#: runtime-health/v4 startup deadline: a block still initialising this long
#: after the process started reports `unavailable`, never `starting`.
STARTUP_DEADLINE_S = 300.0


def past_startup_deadline(started_monotonic: float, now_monotonic: float) -> bool:
    """Whether the startup deadline has been reached; reaching it is past it."""
    return now_monotonic - started_monotonic >= STARTUP_DEADLINE_S


#: Each condition `firmware_liveness_conditions` can name, at v4's severity.
FIRMWARE_LIVENESS_CONDITIONS = {
    SUBSYSTEM_STATE_UNKNOWN_CRITICAL: "critical",
    SUBSYSTEM_STARTING: "degraded",
    SIGNING_DOMAINS_UNDECLARED: "degraded",
}


def firmware_liveness_conditions(block: dict[str, Any]) -> list[str]:
    """The runtime-health/v4 conditions *block* holds beside the loop's own.

    Held manifests that cannot be listed, or a loop not started by the startup
    deadline, make the block `unavailable`; a loop still within it is
    `starting`. The loop's conditions are `degraded` and the umbrella token.
    """
    held: list[str] = []
    if block.get("state") == "unavailable":
        held.append(SUBSYSTEM_STATE_UNKNOWN_CRITICAL)
    if block.get("state") == "starting":
        held.append(SUBSYSTEM_STARTING)
    if block.get("undeclared_device_ids"):
        held.append(SIGNING_DOMAINS_UNDECLARED)
    return held


def firmware_liveness_severity(block: dict[str, Any]) -> str | None:
    """The most severe condition the `firmware_liveness` block holds, or None.

    A stopped or stalled liveness loop is critical or degraded as the
    scheduler reports, and one that does not say which is critical.
    """
    severities = [
        FIRMWARE_LIVENESS_CONDITIONS[held]
        for held in firmware_liveness_conditions(block)
    ]
    if block["degraded"]:
        severities.append("critical" if block.get("critical", True) else "degraded")
    return fold_health_status(severities)


def floor_conditions(snapshot: dict[str, Any]) -> list[str]:
    """The adopted-gateway-first runtime-health/v4 conditions the snapshot holds.

    Returned whether or not this build's gateway floor names them; the
    snapshot names only those in `snapshot_degradation_reasons()`.
    """
    held = firmware_liveness_conditions(snapshot["firmware_liveness"])
    held.extend(alert_outbox_conditions(snapshot["alert_outbox"]))
    publication = snapshot["gateway_publication"]
    if publication.get("heartbeat_clock_out_of_range") or publication.get(
        "signing_clock_refusing"
    ):
        held.append(CLOCK_REFUSED)
    # Both evidence members come from the one registration read; an unread
    # section leaves them absent, and absence holds neither condition.
    evidence = snapshot["evidence"]
    if evidence.get("registration_confirmation_overdue") is True:
        held.append(REGISTRATION_OVERDUE)
    if evidence.get(DELIVERY_STATUS_FIELD) in (
        DELIVERY_EPOCH_STOPPED,
        DELIVERY_IDENTITY_STOPPED,
    ):
        held.append(DELIVERY_STOPPED)
    if evidence.get("application_defect_fault") is True:
        held.append(APPLICATION_DEFECT)
    return held


def named_floor_conditions(snapshot: dict[str, Any]) -> list[str]:
    """The held floor conditions this build's gateway floor lets it name."""
    named = snapshot_degradation_reasons()
    return [token for token in floor_conditions(snapshot) if token in named]


def degradation_reasons(
    *, firmware_liveness_degraded: bool, floor_conditions: list[str]
) -> list[str]:
    """Named degradation reasons for the node heartbeat.

    Returns an empty list when nothing is degraded; the heartbeat omits the
    field entirely in that case. An empty array on the wire is malformed —
    absent and present-empty are different states, and encoding one as the
    other is the ambiguity the contract exists to remove.

    The vocabulary is owned by ``ori.gateway.node_heartbeat``, the wire
    boundary that enforces it: a token named here is publishable there or
    listed there as withheld.
    """
    reasons: list[str] = list(floor_conditions)
    if firmware_liveness_degraded:
        reasons.append(DEGRADATION_REASON_FIRMWARE_LIVENESS)
    return sorted(set(reasons))
