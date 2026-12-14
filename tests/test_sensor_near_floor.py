# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health/v4 *Near-floor readings*: how long a sensor has read at or
below its commissioned noise floor, through the real poll loop and health rows.
"""

from __future__ import annotations

import math
import random
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.hal import i2c_adapter as i2c_module
from ori.runtime._near_floor import FloorRun, near_floor_members, next_run
from ori.security.commissioning.binding import AcceptedBinding, AcceptedZone
from tests.ads_window_clock import hold_window_clock
from tests.test_ads1115_measurement_integrity import _coupled, _feed
from tests.test_cached_sensor_freshness import SENSOR, _runtime
from tests.test_i2c_adapter import _connected_ads_adapter

FLOOR = 0.05  # A; the bench's idle clamp read 0.016 to 0.037 A
POLL_MS = 1000
BOUND_MS = 2 * POLL_MS
_DT = 1.0 / 860


@pytest.fixture(autouse=True)
def _clear_ads1115_state():
    i2c_module._ADS1115_CLAIMS.clear()
    i2c_module._ADS1115_QUARANTINE.clear()
    yield
    i2c_module._ADS1115_CLAIMS.clear()
    i2c_module._ADS1115_QUARANTINE.clear()


@pytest.fixture(autouse=True)
def _window_clock(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    hold_window_clock(request, monkeypatch)


def _binding(
    *, sensor_id: str = SENSOR, floor: float = FLOOR, digest: str = "h1"
) -> AcceptedBinding:
    zone = AcceptedZone(
        zone_id="main-distribution",
        sensor_id=sensor_id,
        quantity="current",
        unit="A",
        direction="above",
        range_min=0.0,
        range_max=100.0,
        noise_floor=floor,
        calibration_ref="sct-013-030",
        rated_capacity_parameter="rated_current_a",
        rated_capacity_value=10.0,
        kind="local_gpio",
        identity={"gpio_pin": 17},
        mapping={},
        proof_method="observed_trip",
        proof_performed_at_ms=1,
    )
    return AcceptedBinding(
        binding_seq=1,
        canonical_hash=digest,
        inventory_generation=1,
        device_id="bench-runtime-01",
        signer_id="installer",
        issued_at_ms=1,
        supersedes=None,
        zones=(zone,),
        canonical_bytes=b"{}",
        signature="[]",
    )


def _after(prior: FloorRun | None, value: float, at_ms: int, digest: str = "h1"):
    return next_run(
        prior,
        value=value,
        floor=FLOOR,
        binding_hash=digest,
        at_ms=at_ms,
        poll_interval_ms=POLL_MS,
    )


def _members(run: FloorRun | None, binding: AcceptedBinding | None = None):
    return near_floor_members(run, binding or _binding(), SENSOR)


# ── the run rules ────────────────────────────────────────────────────────────


def test_a_sensor_no_zone_names_is_unbound() -> None:
    run = _after(None, 0.01, 1_000)
    assert near_floor_members(run, None, SENSOR) == ("unbound", None)
    assert _members(run, _binding(sensor_id="other")) == ("unbound", None)


def test_a_bound_sensor_with_no_reading_under_the_binding_in_force() -> None:
    assert _members(None) == ("no_reading", None)
    # A run under another binding says nothing about this one.
    assert _members(_after(None, 0.01, 1_000, digest="h0")) == ("no_reading", None)


def test_a_run_of_one_reading_is_zero() -> None:
    assert _members(_after(None, 0.01, 1_000)) == ("at_or_below_floor", 0)


@pytest.mark.parametrize("value", [FLOOR, -FLOOR, 0.0, -0.01])
def test_the_floor_bounds_the_absolute_value_inclusively(value: float) -> None:
    assert _members(_after(None, value, 1_000))[0] == "at_or_below_floor"


@pytest.mark.parametrize("value", [FLOOR + 1e-9, -FLOOR - 1e-9, 3.0])
def test_a_reading_above_the_floor_ends_the_run(value: float) -> None:
    run = _after(_after(None, 0.01, 1_000), value, 2_000)
    assert _members(run) == ("above_floor", None)
    # The next reading at or below the floor begins a new run.
    assert _members(_after(run, 0.01, 3_000)) == ("at_or_below_floor", 0)


def test_readings_within_the_silence_bound_extend_the_run() -> None:
    run = _after(None, 0.01, 1_000)
    run = _after(run, 0.02, 1_000 + BOUND_MS)
    run = _after(run, 0.03, 1_000 + 2 * BOUND_MS)
    assert _members(run) == ("at_or_below_floor", 2 * BOUND_MS)


def test_a_gap_past_the_silence_bound_starts_the_run_again() -> None:
    run = _after(_after(None, 0.01, 1_000), 0.01, 2_000)
    run = _after(run, 0.01, 2_000 + BOUND_MS + 1)
    assert _members(run) == ("at_or_below_floor", 0)


def test_the_silence_bound_has_its_200_ms_floor() -> None:
    run = next_run(
        None, value=0.0, floor=FLOOR, binding_hash="h1", at_ms=0, poll_interval_ms=10
    )
    kept = next_run(
        run, value=0.0, floor=FLOOR, binding_hash="h1", at_ms=200, poll_interval_ms=10
    )
    broken = next_run(
        run, value=0.0, floor=FLOOR, binding_hash="h1", at_ms=201, poll_interval_ms=10
    )
    assert kept.first_ms == 0
    assert broken.first_ms == 201


def test_a_change_of_the_binding_in_force_starts_the_run_again() -> None:
    run = _after(_after(None, 0.01, 1_000), 0.01, 2_000)
    run = _after(run, 0.01, 3_000, digest="h2")
    assert _members(run, _binding(digest="h2")) == ("at_or_below_floor", 0)


# ── through the poll loop and the health rows ────────────────────────────────


def _uncoupled(adapter: Any, noise_mv: float = 1.0, seed: int = 1) -> None:
    """A clamp off its conductor: the bias midpoint with noise-floor amplitude."""
    rnd = random.Random(seed)
    _feed(adapter, lambda i: 1.65 + rnd.gauss(0.0, noise_mv / 1000))


def _loaded(adapter: Any) -> None:
    volts, _ = _coupled("sine")
    _feed(adapter, lambda i: volts(50.0 * i * _DT))


def _floating(adapter: Any) -> None:
    _feed(adapter, lambda i: 0.6 + 0.003 * math.sin(2 * math.pi * 50.0 * i * _DT))


class _Monotonic:
    def __init__(self) -> None:
        self.now = 50_000

    def __call__(self) -> int:
        return self.now


@pytest.fixture
def mono(monkeypatch: pytest.MonkeyPatch) -> _Monotonic:
    clock = _Monotonic()
    for module in ("_sensors", "_health", "_startup"):
        monkeypatch.setattr(f"ori.runtime.{module}.monotonic_ms", clock)
    return clock


async def _poll(harness: Any, adapter: Any, poll_ms: int = POLL_MS) -> None:
    runtime = harness.runtime

    class _OnePass:
        async def read(self, sensor_id: str) -> Any:
            runtime._shutdown_event.set()
            return await adapter.read(sensor_id)

    runtime._shutdown_event.clear()
    sensor_cfg: Any = SimpleNamespace(id=SENSOR, poll_interval_ms=poll_ms)
    await runtime._poll_sensor(_OnePass(), sensor_cfg, harness.bus, "bench")  # type: ignore[arg-type]


def _row(runtime: Any) -> dict[str, Any]:
    runtime._configured_sensors = [
        SimpleNamespace(
            id=SENSOR, type="ads1115_current", protocol="i2c", poll_interval_ms=POLL_MS
        )
    ]
    runtime._connected_sensor_ids = {SENSOR}
    (row,) = runtime._sensors_health()
    return row


def _bind(runtime: Any, binding: AcceptedBinding | None) -> None:
    runtime._commissioning_state = SimpleNamespace(in_force=binding)


async def test_an_uncoupled_clamp_reports_how_long_it_has_read_the_floor(
    tmp_path: Path, mono: _Monotonic
) -> None:
    """The issue's bench case: a clamp off its conductor holds the midpoint and
    reads noise at full quality; health says how long it has, asserting no fault.
    """
    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        _bind(runtime, _binding())
        assert _row(runtime)["near_floor"] == "no_reading"

        for step in range(4):
            _uncoupled(adapter, seed=step)
            await _poll(harness, adapter)
            assert 0.0 <= harness.observed[-1][1] <= FLOOR
            if step < 3:
                mono.now += POLL_MS
        row = _row(runtime)
        assert (row["near_floor"], row["near_floor_ms"]) == (
            "at_or_below_floor",
            3 * POLL_MS,
        )

        # Silence keeps both members; `stale` says they are not current.
        mono.now += 10 * BOUND_MS
        row = _row(runtime)
        assert row["stale"] is True
        assert (row["near_floor"], row["near_floor_ms"]) == (
            "at_or_below_floor",
            3 * POLL_MS,
        )
        # The next reading after that gap starts the run again.
        _uncoupled(adapter)
        await _poll(harness, adapter)
        assert _row(runtime)["near_floor_ms"] == 0

        # A coupled load ends the run.
        mono.now += POLL_MS
        _loaded(adapter)
        await _poll(harness, adapter)
        row = _row(runtime)
        assert (row["near_floor"], row["near_floor_ms"]) == ("above_floor", None)


async def test_a_refused_window_ends_a_run_only_through_its_gap(
    tmp_path: Path, mono: _Monotonic
) -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        _bind(runtime, _binding())
        _uncoupled(adapter)
        await _poll(harness, adapter)

        mono.now += POLL_MS
        _floating(adapter)
        await _poll(harness, adapter)
        assert runtime._measurement_refusals[SENSOR] == 1
        assert _row(runtime)["near_floor_ms"] == 0

        mono.now += POLL_MS
        _uncoupled(adapter)
        await _poll(harness, adapter)
        assert _row(runtime)["near_floor_ms"] == BOUND_MS

        # Refused windows long enough to leave a gap past the bound end it.
        mono.now += BOUND_MS + 1
        _uncoupled(adapter)
        await _poll(harness, adapter)
        assert _row(runtime)["near_floor_ms"] == 0


async def test_without_a_binding_in_force_the_sensor_is_unbound(
    tmp_path: Path, mono: _Monotonic
) -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        assert _row(runtime)["near_floor"] == "unbound"
        _uncoupled(adapter)
        await _poll(harness, adapter)
        row = _row(runtime)
        assert (row["near_floor"], row["near_floor_ms"]) == ("unbound", None)
        # A binding that arrives later has no reading under it yet.
        _bind(runtime, _binding())
        assert _row(runtime)["near_floor"] == "no_reading"


async def test_a_reading_under_a_new_binding_does_not_continue_the_old_run(
    tmp_path: Path, mono: _Monotonic
) -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        _bind(runtime, _binding(digest="h1"))
        _uncoupled(adapter)
        await _poll(harness, adapter)
        _bind(runtime, _binding(digest="h2"))
        assert _row(runtime)["near_floor"] == "no_reading"
        mono.now += POLL_MS
        _uncoupled(adapter)
        await _poll(harness, adapter)
        assert _row(runtime)["near_floor_ms"] == 0


async def test_a_reading_with_no_binding_in_force_ends_the_run(
    tmp_path: Path, mono: _Monotonic
) -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        _bind(runtime, _binding())
        _uncoupled(adapter)
        await _poll(harness, adapter)
        _bind(runtime, None)
        mono.now += POLL_MS
        await _poll(harness, adapter)
        _bind(runtime, _binding())
        assert _row(runtime)["near_floor"] == "no_reading"


@pytest.mark.parametrize(("poll_ms", "bound_ms"), [(50, 200), (5_000, 10_000)])
async def test_the_gap_is_judged_by_the_sensors_own_poll_interval(
    tmp_path: Path, mono: _Monotonic, poll_ms: int, bound_ms: int
) -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        _bind(runtime, _binding())
        _uncoupled(adapter)
        await _poll(harness, adapter, poll_ms)
        mono.now += bound_ms
        await _poll(harness, adapter, poll_ms)
        assert _row(runtime)["near_floor_ms"] == bound_ms
        mono.now += bound_ms + 1
        await _poll(harness, adapter, poll_ms)
        assert _row(runtime)["near_floor_ms"] == 0
