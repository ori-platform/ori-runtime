# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The health export sends only runtime-health/v4's members inside each block."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from ori.runtime._health_projection import health_export

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "runtime_health" / "health-vectors-v4.json"
    ).read_text(encoding="utf-8")
)
CASES = {case["name"]: case for case in CORPUS["projection_cases"]}
LOCAL_ONLY = CASES["every_local_only_member"]
# The current encoding requires this member; it stays until the snapshot
# adopts v4's projection (ori-runtime#1265).
REQUIRED_PATH = "/run/ori/health.sock"
# The members a reader of an unmarked export requires, with their JSON kinds
# (gateway-api/v2, the pre-v4 snapshot member table).
REQUIRED_KINDS: dict[str, tuple[type, ...]] = {
    "device_id": (str,),
    "uptime_s": (int, float),
    "health_socket_path": (str,),
    "sensors": (list,),
    "degradation_reasons": (list,),
    "safety": (dict, type(None)),
    "alert_outbox": (dict,),
    "capability_posture": (dict,),
    "commissioning": (dict,),
    "community_skills": (dict,),
    "config_authority": (dict,),
    "device_policy": (dict,),
    "evidence": (dict,),
    "firmware_liveness": (dict,),
    "firmware_mqtt_operator": (dict,),
    "gateway_broker_posture": (dict,),
    "last_alert_timestamps": (dict,),
    "remote_command_lockout": (dict,),
    "state_store_encryption": (dict,),
    "telemetry_export": (dict,),
    "critical": (bool,),
    "firmware_reading_age": (dict,),
    "firmware_controller_profiles": (dict,),
}


def _current_encoding() -> dict[str, Any]:
    """The corpus's local-only snapshot with each member where the runtime puts it."""
    snapshot = copy.deepcopy(LOCAL_ONLY["snapshot"])
    diagnostics = snapshot.pop("diagnostics")
    snapshot["health_socket_path"] = REQUIRED_PATH
    snapshot["firmware_mqtt_operator"] = diagnostics["firmware_mqtt_operator"]
    snapshot["firmware_liveness"]["last_error"] = diagnostics["firmware_liveness"][
        "last_error"
    ]
    snapshot["last_alert_timestamps"] = {
        "by_channel": {"sms": 1},
        "by_trigger": {"dangerous_overcurrent": 1},
    }
    snapshot["safety"] = {
        "refused": [["zone-a", "profile-a", "anchor_unusable"]],
        "pairs": {"zone-a/profile-a": {"state": "armed"}},
    }
    return snapshot


def _runtime_shapes(snapshot: dict[str, Any]) -> list[str]:
    """Members the runtime puts where the corpus does not; their secret values."""
    snapshot["commissioning"]["zones"] = [
        {
            "zone_id": "zone-a",
            "sensor_id": "ct-1",
            "actuator": {
                "kind": "firmware_channel",
                "identity": {"firmware_device_id": "ori-fw-SECRET"},
            },
            "commissioned_mapping": {"coil": "MAPPING-SECRET"},
            "circuit_proof": {"method": "PROOF-SECRET", "performed_at_ms": 1},
            "control_path_proof": None,
            "state": "in_force",
            "availability": "available",
        }
    ]
    snapshot["commissioning"]["actuator"] = {"gpio_pin": 17, "coil": "COIL-SECRET"}
    snapshot["sensors"][0]["measurement_refusal_reason"] = "OSError: REFUSAL-SECRET"
    snapshot["telemetry_export"]["refusal_detail"] = "PRODUCT-SECRET"
    snapshot["community_skills"]["anchor_fault"] = "ANCHOR-SECRET"
    return [
        "ori-fw-SECRET", "MAPPING-SECRET", "PROOF-SECRET", "gpio_pin",
        "COIL-SECRET", "REFUSAL-SECRET", "PRODUCT-SECRET", "ANCHOR-SECRET",
        "anchor_unusable", "profile-a",
    ]  # fmt: skip


def test_no_local_only_member_leaves_the_device() -> None:
    snapshot = _current_encoding()
    secrets = _runtime_shapes(snapshot)
    text = json.dumps(health_export(snapshot))
    for local in [*LOCAL_ONLY["must_not_contain"], *secrets]:
        if local != REQUIRED_PATH:
            assert local not in text, local


def _inject(value: Any) -> None:
    if isinstance(value, dict):
        for item in list(value.values()):
            _inject(item)
        value["added_later"] = "s3cret"
    elif isinstance(value, list):
        for item in value:
            _inject(item)


def test_a_member_v4_does_not_list_stays_on_the_device() -> None:
    """An allowlist at every depth: a member added later is never exported."""
    snapshot = _current_encoding()
    _runtime_shapes(snapshot)
    _inject(snapshot)
    snapshot["new_block"] = {"state": "available"}
    exported = health_export(snapshot)
    assert "s3cret" not in json.dumps(exported)
    assert "new_block" not in exported


def test_the_current_encoding_keeps_its_members_and_kinds() -> None:
    exported = health_export(_current_encoding())
    for name, kinds in REQUIRED_KINDS.items():
        assert isinstance(exported.get(name, ...), kinds), name
    assert exported["health_socket_path"] == REQUIRED_PATH
    assert exported["safety"] == {}


def test_a_null_safety_block_stays_null() -> None:
    snapshot = _current_encoding()
    snapshot["safety"] = None
    assert health_export(snapshot)["safety"] is None


@pytest.mark.parametrize("name", sorted(set(CASES) - {"snapshot_fails_triple_check"}))
def test_each_block_is_the_corpus_projection(name: str) -> None:
    """Block by block, the export is v4's projection; the marker waits (#1265)."""
    case = CASES[name]
    exported = health_export(case["snapshot"])
    for block, expected in case["expected"].items():
        if block not in ("projection", "unknown_critical_blocks"):
            assert exported.get(block) == expected, block


def test_lists_become_v4_counts() -> None:
    snapshot = _current_encoding()
    snapshot["firmware_controller_profiles"]["alarm_channels"].append(
        {"device_id": "ori-fw-00000000", "state": "unknown"}
    )
    exported = health_export(snapshot)
    senders = snapshot["remote_command_lockout"]["senders"]
    lockout = exported["remote_command_lockout"]
    assert lockout["sender_count"] == len(senders)
    assert lockout["locked_out_sender_count"] == sum(
        1 for sender in senders if sender["locked_out"] is True
    )
    liveness = snapshot["firmware_liveness"]
    assert exported["firmware_liveness"]["expiring_device_count"] == len(
        liveness["expiring_device_ids"]
    )
    assert exported["firmware_liveness"]["undeclared_device_count"] == len(
        liveness["undeclared_device_ids"]
    )
    devices = snapshot["firmware_reading_age"]["devices"]
    ages = exported["firmware_reading_age"]
    assert ages["device_count"] == len(devices)
    assert ages["unbounded_device_count"] == sum(
        1 for device in devices if device["liveness_bound"] == "unbounded"
    )
    profiles = snapshot["firmware_controller_profiles"]
    states = [channel["state"] for channel in profiles["alarm_channels"]]
    projected = exported["firmware_controller_profiles"]
    assert projected["documents_refused_count"] == len(profiles["documents_refused"])
    assert projected["alarm_channel_count"] == len(states)
    assert projected["alarm_as_of_count"] == states.count("as_of")
    assert projected["alarm_unknown_count"] == states.count("unknown") > 0


def test_the_snapshot_is_not_changed() -> None:
    snapshot = _current_encoding()
    before = copy.deepcopy(snapshot)
    health_export(snapshot)
    assert snapshot == before


def test_a_member_of_the_wrong_shape_projects_as_null() -> None:
    snapshot = _current_encoding()
    snapshot["commissioning"]["last_verdict"] = ["stage text", "reason text"]
    snapshot["evidence"]["status_counts"] = {"queued": "s3cret"}
    snapshot["remote_command_lockout"] = None
    exported = health_export(snapshot)
    assert exported["commissioning"]["last_verdict"] is None
    assert exported["evidence"]["status_counts"] == {"queued": None}
    assert exported["remote_command_lockout"] is None


def test_a_block_that_has_not_reported_carries_no_counts() -> None:
    snapshot = _current_encoding()
    snapshot["firmware_liveness"] = {
        "state": "unavailable",
        "expiring_device_ids": ["ori-fw-7c9f2b3a"],
    }
    assert health_export(snapshot)["firmware_liveness"] == {"state": "unavailable"}


def test_a_zone_keeps_its_four_members() -> None:
    snapshot = _current_encoding()
    _runtime_shapes(snapshot)
    assert health_export(snapshot)["commissioning"]["zones"] == [
        {
            "zone_id": "zone-a",
            "sensor_id": "ct-1",
            "state": "in_force",
            "availability": "available",
        }
    ]
    assert "actuator" not in health_export(snapshot)["commissioning"]


def test_an_object_where_a_scalar_belongs_projects_as_null() -> None:
    snapshot = _current_encoding()
    snapshot["commissioning"]["problems"] = [{"path": "s3cret"}]
    snapshot["status"] = {"detail": "s3cret"}
    exported = health_export(snapshot)
    assert exported["commissioning"]["problems"] is None
    assert exported["status"] is None


def test_a_disabled_block_carries_no_counts() -> None:
    """A default never stands in for an observation."""
    snapshot = _current_encoding()
    snapshot["firmware_reading_age"] = {"enabled": False}
    assert health_export(snapshot)["firmware_reading_age"] == {"enabled": False}


def test_the_current_encoding_keeps_its_closed_liveness_facts() -> None:
    snapshot = _current_encoding()
    snapshot["firmware_liveness"].update(
        running=True, interval_s=15.0, last_successful_tick_age_s=None
    )
    liveness = health_export(snapshot)["firmware_liveness"]
    assert liveness["running"] is True
    assert liveness["interval_s"] == 15.0
    assert liveness["last_successful_tick_age_s"] is None
