# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-health/v5's `event_intake` block, served from a real coordinator.

`_verdict` judges a block under v5's shape, type and range rules and is held to
the vendored corpus; every block the runtime serves here is then judged by it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ori.reasoning.dispatch_coordinator import DispatchCoordinator, SensorIntake
from ori.runtime import OriRuntime
from ori.runtime._health_projection import health_export
from tests.empty_outbox import EmptyOutboxStore
from tests.test_event_intake_bounded import (
    HOLD_S,
    NORMAL,
    _Hook,
    _observer,
    _reading,
    _settled,
    _site,
)
from tests.waiting import wait_until

CASES = json.loads(
    (
        Path(__file__).parent / "vectors" / "runtime_health" / "delta-vectors-v5.json"
    ).read_text(encoding="utf-8")
)["event_intake_cases"]


def _count(value: object) -> bool:
    return type(value) is int and 0 <= value <= 2**53 - 1


def _verdict(block: dict[str, Any]) -> str:
    """The first verdict *block* draws: shape, then type and range, then order."""
    if set(block) != {"state", "sensors"}:
        return "shape_invalid"
    if not isinstance(block["state"], str) or not isinstance(block["sensors"], list):
        return "type_invalid"
    if block["state"] != "available":
        return "shape_invalid"
    sensors = block["sensors"]
    if any(set(s) != {"sensor_id", "superseded", "waiting_ms"} for s in sensors):
        return "shape_invalid"
    if any(not isinstance(s["sensor_id"], str) for s in sensors):
        return "type_invalid"
    for entry in sensors:
        waiting = entry["waiting_ms"]
        if not _count(entry["superseded"]) or not (waiting is None or _count(waiting)):
            return "integer_invalid"
    ids = [s["sensor_id"].encode() for s in sensors]
    if ids != sorted(set(ids)):
        return "shape_invalid"
    if any(s["superseded"] == 0 and s["waiting_ms"] is None for s in sensors):
        return "shape_invalid"
    return "ok"


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_the_checker_draws_each_corpus_verdict(case: dict[str, Any]) -> None:
    assert _verdict(json.loads(case["block_json"])) == case["expect"]


def _runtime(coordinator: DispatchCoordinator | None) -> OriRuntime:
    runtime = OriRuntime(config_path="ori.yaml")
    runtime._device_id = "dev-01"
    runtime._state_store = EmptyOutboxStore()  # type: ignore[assignment]
    runtime._dispatch_coordinator = coordinator
    return runtime


async def _block(coordinator: DispatchCoordinator | None) -> dict[str, Any]:
    """The served block, through JSON as the health socket sends it."""
    snapshot = await _runtime(coordinator)._build_health_snapshot()
    # It decides no condition, whatever it counts.
    assert "status" not in snapshot
    assert snapshot["degradation_reasons"] == []
    # Local only: the gateway export never carries it.
    assert "event_intake" not in health_export(snapshot)
    block: dict[str, Any] = json.loads(json.dumps(snapshot["event_intake"]))
    assert _verdict(block) == "ok"
    return block


async def test_before_any_coordinator_nothing_was_superseded() -> None:
    assert await _block(None) == {"state": "available", "sensors": []}


async def test_an_overrun_sensor_is_reported_waiting_then_only_counted() -> None:
    hook = _Hook(hold_s=HOLD_S)
    coordinator, bus, _dispatcher, _ = _site(
        [_observer(hook)], sensor_ids=["pump", "Pump", "quiet"]
    )
    try:
        for sensor in ("pump", "Pump", "quiet"):
            await bus.publish(_reading(sensor, NORMAL))
        await wait_until(
            lambda: set(coordinator._lanes) == {"pump", "Pump", "quiet"},
            what="each sensor running its lane",
        )
        for _ in range(3):
            await bus.publish(_reading("pump", NORMAL))
        await bus.publish(_reading("Pump", NORMAL))
        await wait_until(
            lambda: (
                coordinator.intake()["pump"].superseded == 2
                and coordinator.intake()["Pump"].waiting_age_s is not None
            ),
            what="both lanes holding a waiting reading",
        )
        sensors = (await _block(coordinator))["sensors"]
        # `quiet` runs its lane with nothing waiting, so it has no entry.
        assert [(s["sensor_id"], s["superseded"]) for s in sensors] == [
            ("Pump", 0),
            ("pump", 2),
        ]
        assert all(s["waiting_ms"] is not None for s in sensors)
    finally:
        hook.release.set()
    await _settled(coordinator)
    assert (await _block(coordinator))["sensors"] == [
        {"sensor_id": "pump", "superseded": 2, "waiting_ms": None}
    ]


async def test_entries_are_in_byte_order_and_the_unconfigured_lane_has_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = DispatchCoordinator()
    report = {
        "pump": SensorIntake(1, 0.0129),
        None: SensorIntake(4, 1.0),
        "Pump": SensorIntake(2, None),
    }
    monkeypatch.setattr(coordinator, "intake", lambda: report)
    assert (await _block(coordinator))["sensors"] == [
        {"sensor_id": "Pump", "superseded": 2, "waiting_ms": None},
        {"sensor_id": "pump", "superseded": 1, "waiting_ms": 12},
    ]
