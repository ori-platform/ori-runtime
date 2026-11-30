# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health/v4: sensor silence is judged on this process's monotonic
clock, so a wall step neither marks a live sensor stale nor hides a silent one.

`last_seen_ms` still reports the wall time of the last accepted reading.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.hal.base import silence_bound_ms
from ori.runtime import OriRuntime
from ori.utils.time_utils import monotonic_ms, now_ms
from tests.package_layout import patch_runtime

POLL_MS = 1000
BOUND_MS = silence_bound_ms(POLL_MS)
DAY_MS = 86_400_000


def _runtime(*, heard_ago_ms: int, reported: bool = True) -> Any:
    runtime: Any = OriRuntime(config_path="ori.yaml")
    runtime._runtime_started_at_ms = now_ms() - 60_000
    runtime._configured_sensors = [
        SimpleNamespace(
            id="s1", type="current", protocol="mqtt", poll_interval_ms=POLL_MS
        )
    ]
    runtime._connected_sensor_ids = {"s1"}
    # With no reading, the stamp is the connection's and last_seen is absent.
    runtime._sensor_last_seen_ms = {"s1": now_ms() - heard_ago_ms} if reported else {}
    runtime._sensor_heard_at_monotonic_ms = {"s1": monotonic_ms() - heard_ago_ms}
    return runtime


def _step_wall(monkeypatch: pytest.MonkeyPatch, by_ms: int) -> None:
    stepped = now_ms() + by_ms
    patch_runtime(monkeypatch, "now_ms", lambda: stepped)


async def _stale(runtime: Any) -> bool:
    snapshot = await runtime._build_health_snapshot()
    (sensor,) = snapshot["sensors"]
    return bool(sensor["stale"])


@pytest.mark.parametrize("reported", [True, False])
@pytest.mark.parametrize("by_ms", [DAY_MS, -DAY_MS])
async def test_a_wall_step_does_not_mark_a_live_sensor_stale(
    monkeypatch: pytest.MonkeyPatch, by_ms: int, reported: bool
) -> None:
    runtime = _runtime(heard_ago_ms=BOUND_MS // 4, reported=reported)
    _step_wall(monkeypatch, by_ms)
    assert await _stale(runtime) is False


@pytest.mark.parametrize("reported", [True, False])
@pytest.mark.parametrize("by_ms", [DAY_MS, -DAY_MS])
async def test_a_wall_step_does_not_hide_a_silent_sensor(
    monkeypatch: pytest.MonkeyPatch, by_ms: int, reported: bool
) -> None:
    runtime = _runtime(heard_ago_ms=BOUND_MS + 1000, reported=reported)
    _step_wall(monkeypatch, by_ms)
    assert await _stale(runtime) is True


async def test_the_warning_loop_ignores_a_wall_step_forward(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live sensor raises no warning however far the wall clock jumps."""
    runtime = _runtime(heard_ago_ms=0)
    runtime._shutdown_event = asyncio.Event()
    runtime._sensor_poll_interval_ms = {"s1": POLL_MS}
    runtime._stale_sensor_active = set()
    runtime._operator_contact = "+2340000000000"
    runtime._send_or_queue_alert = AsyncMock(return_value=True)
    patch_runtime(monkeypatch, "STALE_SENSOR_MIN_CHECK_INTERVAL_S", 0.001)
    _step_wall(monkeypatch, DAY_MS)
    task = asyncio.create_task(
        runtime._sensor_staleness_loop(alert_sender=AsyncMock(), check_interval_s=0.001)
    )
    await asyncio.sleep(0.05)
    runtime._shutdown_event.set()
    await task
    runtime._send_or_queue_alert.assert_not_awaited()
    assert runtime._stale_sensor_active == set()


async def test_the_warning_loop_warns_a_silent_sensor_after_a_wall_step_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = _runtime(heard_ago_ms=BOUND_MS + 1000)
    runtime._shutdown_event = asyncio.Event()
    runtime._sensor_poll_interval_ms = {"s1": POLL_MS}
    runtime._stale_sensor_active = set()
    runtime._primary_alert_channel = "sms"
    runtime._operator_contact = "+2340000000000"
    runtime._send_or_queue_alert = AsyncMock(return_value=True)
    patch_runtime(monkeypatch, "STALE_SENSOR_MIN_CHECK_INTERVAL_S", 0.001)
    _step_wall(monkeypatch, -DAY_MS)

    async def stop_once_warned() -> None:
        while runtime._send_or_queue_alert.await_count == 0:
            await asyncio.sleep(0.005)
        runtime._shutdown_event.set()

    await asyncio.wait_for(
        asyncio.gather(
            runtime._sensor_staleness_loop(
                alert_sender=AsyncMock(), check_interval_s=0.001
            ),
            stop_once_warned(),
        ),
        timeout=10,
    )
    assert runtime._stale_sensor_active == {"s1"}
