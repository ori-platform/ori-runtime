# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Health-snapshot members name runtime-health/v4's fields, never a dataclass's.

A field added to a dataclass for another purpose must not reach the health
snapshot unannounced, as a reading field once reached the telemetry wire.
"""

import dataclasses

from ori.security.commissioning.loader import VERDICT_HEALTH_MEMBERS, Verdict
from ori.security.remote_commands.lockout import (
    SENDER_HEALTH_MEMBERS,
    RemoteCommandLockoutState,
)

# runtime-health/v4: `senders[]` (without the snapshot's `stale`) and
# `commissioning.last_verdict`, member for member.
_V4_SENDER = {
    "channel",
    "from_number",
    "risk_level",
    "locked_out",
    "enforcement_enabled",
    "incident_count",
    "rejection_count",
    "window_ms",
    "checked_at_ms",
    "reason",
}
_V4_VERDICT = {"stage", "reason", "binding_seq", "at_ms"}


def test_the_named_members_are_runtime_health_v4s() -> None:
    assert set(SENDER_HEALTH_MEMBERS) == _V4_SENDER
    assert set(VERDICT_HEALTH_MEMBERS) == _V4_VERDICT


def test_every_dataclass_field_is_decided_for_the_health_snapshot() -> None:
    """A field added to either dataclass must be placed here, never leak."""
    lockout = {f.name for f in dataclasses.fields(RemoteCommandLockoutState)}
    assert lockout == _V4_SENDER
    verdict = {f.name for f in dataclasses.fields(Verdict)}
    assert verdict == _V4_VERDICT


def test_a_verdict_serialises_exactly_its_v4_members() -> None:
    verdict = Verdict(stage="load", reason="ok", binding_seq=None, at_ms=1)
    assert set(verdict.as_dict()) == _V4_VERDICT


async def test_a_member_a_lockout_state_lacks_stays_absent_from_the_snapshot() -> None:
    from ori.runtime import OriRuntime

    runtime = OriRuntime(config_path="ori.yaml")
    runtime._remote_command_lockout_states = {
        "sms:+2348012345678": {"channel": "sms", "from_number": "+2348012345678"}
    }
    snapshot = await runtime._build_health_snapshot()
    (sender,) = snapshot["remote_command_lockout"]["senders"]
    assert set(sender) == {"channel", "from_number", "stale"}
