# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-health/v4 `capability_posture`: `state` always, members only while available.

Each state is read from the real `_build_health_snapshot` and the health export;
the member sets come from the vendored v4 corpus's accepted responses.
"""

import json
import pathlib
import time
from typing import Any

import pytest

from ori import doctor
from ori.reasoning.capability_posture import CapabilityPostureTracker
from ori.runtime import OriRuntime
from ori.runtime._health_status import STARTUP_DEADLINE_S
from ori.utils import terminal

_VECTORS = json.loads(
    (
        pathlib.Path(__file__).resolve().parent
        / "vectors"
        / "runtime_health"
        / "health-vectors-v4.json"
    ).read_text()
)


def _corpus_blocks() -> dict[str, dict[str, Any]]:
    """The corpus's accepted `capability_posture` blocks, one per state."""
    blocks: dict[str, dict[str, Any]] = {}
    for case in _VECTORS["response_cases"]:
        if case["expected"] != "accept":
            continue
        health = json.loads(case["response"])["health"]
        block = health["capability_posture"]
        blocks.setdefault(block["state"], block)
    return blocks


CORPUS = _corpus_blocks()


def _runtime(*, past_deadline: bool) -> Any:
    runtime: Any = OriRuntime(config_path="ori.yaml")
    offset = STARTUP_DEADLINE_S + 1 if past_deadline else 0
    runtime._process_started_monotonic = time.monotonic() - offset
    return runtime


async def _blocks(runtime: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    local = (await runtime._build_health_snapshot())["capability_posture"]
    exported = (await runtime._exported_health_snapshot())["capability_posture"]
    return local, exported


def test_the_corpus_covers_available_and_unavailable() -> None:
    assert {"available", "unavailable"} <= set(CORPUS)


@pytest.mark.parametrize(
    ("past_deadline", "state"), [(False, "starting"), (True, "unavailable")]
)
async def test_no_tracker_carries_only_state_and_available(
    past_deadline: bool, state: str
) -> None:
    runtime = _runtime(past_deadline=past_deadline)
    assert runtime._capability_posture_tracker is None
    for block in await _blocks(runtime):
        assert block == {"state": state, "available": False}
        assert set(block) == set(CORPUS["unavailable"])


async def test_a_tracker_carries_every_member_of_v4s_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "ori.reasoning.capability_posture.probe_internet_available",
        lambda *_: True,
    )
    runtime = _runtime(past_deadline=True)
    tracker = CapabilityPostureTracker()
    tracker.record_gateway_heartbeat(1_700_000_000_000)
    await tracker.refresh(
        sms_available=True,
        whatsapp_available=False,
        local_slm_loaded=True,
        relay_connected=False,
    )
    runtime._capability_posture_tracker = tracker
    snapshot = tracker.get_snapshot()
    for block in await _blocks(runtime):
        assert set(block) == set(CORPUS["available"])
        assert block["state"] == "available" and block["available"] is True
        assert block["sms_available"] is True
        assert block["local_slm_loaded"] is True
        assert block["whatsapp_available"] is False
        assert block["internet_available"] is True
        assert block["gateway_reachable"] is True
        assert block["checked_at_ms"] == snapshot.checked_at_ms
        assert block["gateway_last_heartbeat_ms"] == 1_700_000_000_000


def test_doctor_reads_no_member_of_a_block_that_is_not_available() -> None:
    for state in ("starting", "unavailable", None):
        posture: dict[str, Any] = {"available": False}
        if state is not None:
            posture["state"] = state
        (check,) = doctor._capability_checks({"capability_posture": posture})
        assert check.status == terminal.WARN
        assert check.details == {"state": state}
        assert "SMS" not in check.message


def test_doctor_reads_the_members_of_an_available_block() -> None:
    (check,) = doctor._capability_checks(
        {"capability_posture": dict(CORPUS["available"])}
    )
    assert "SMS alerting" in check.details["available"]
    assert "Gateway" in check.details["unavailable"]
