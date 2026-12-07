# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-health/v4 `safety_zones[].backend_drivability`, joined in the snapshot.

`not_drivable` follows the `firmware_liveness.undeclared_device_ids` the same
snapshot emits, so a reader never sees the two disagree: when the block does
not carry the set, no pair is `not_drivable` either.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ori.runtime import OriRuntime
from ori.safety.registry import SafetyRegistry
from ori.state.store import StateStore, TripJournal
from tests.empty_outbox import EmptyOutboxStore
from tests.safety.test_registry import RATIFIED, FakeCommander, firmware_zone
from tests.test_health_status_fold import _Scheduler


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def _snapshot(store: StateStore, scheduler: _Scheduler) -> dict[str, Any]:
    runtime = OriRuntime(config_path="ori.yaml")
    runtime._device_id = "dev-01"
    runtime._state_store = EmptyOutboxStore()  # type: ignore[assignment]
    runtime._safety_registry = SafetyRegistry(
        RATIFIED,
        (firmware_zone("main-distribution", "fw-01"),),
        TripJournal(store),
        FakeCommander(),
        binding_seq=4,
    )
    runtime._firmware_liveness_scheduler = scheduler  # type: ignore[assignment]
    return await runtime._build_health_snapshot()


async def test_a_device_in_the_snapshots_undeclared_set_is_not_drivable(
    store: StateStore,
) -> None:
    snapshot = await _snapshot(store, _Scheduler(critical=None, undeclared=("fw-01",)))
    assert snapshot["firmware_liveness"]["undeclared_device_ids"] == ["fw-01"]
    (entry,) = snapshot["safety_zones"]
    assert entry["activation"] == "active"
    assert entry["backend_drivability"] == "not_drivable"
    assert entry["protection_claim"] == "unprotected"
    assert snapshot["status"] == "degraded"


@pytest.mark.parametrize(
    "scheduler",
    [
        _Scheduler(critical=None, undeclared=()),
        _Scheduler(critical=None, undeclared=("fw-01",), started=False),
        _Scheduler(critical=None, undeclared=None),
    ],
    ids=["declared", "starting", "unavailable"],
)
async def test_without_the_device_in_the_emitted_set_it_is_unestablished(
    store: StateStore, scheduler: _Scheduler
) -> None:
    snapshot = await _snapshot(store, scheduler)
    assert "fw-01" not in snapshot["firmware_liveness"].get("undeclared_device_ids", ())
    (entry,) = snapshot["safety_zones"]
    assert entry["backend_drivability"] == "unestablished"
    assert entry["protection_claim"] == "unprotected"
