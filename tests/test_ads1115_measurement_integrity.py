# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""What the current path claims about a window, through the real adapter.

A refused window is not a hardware failure, so it neither opens the circuit
breaker nor depends on it to light the fault indicator. A load narrower than
the samples resolve is published at reduced quality, never at full quality,
and one no sample catches reads as an idle circuit, which is pinned here as the
limit it is.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Callable

import pytest

from ori.hal import i2c_adapter as i2c_module
from ori.hal.ac_measurement import (
    SIGNAL_SAMPLES_PER_CYCLE,
    UNRESOLVED_QUALITY,
    WindowSpec,
    summarise_window,
)
from ori.hal.base import (
    AdapterReadError,
    CircuitState,
    HardwareCircuitBreaker,
    MeasurementRefusedError,
)
from ori.hardware.led_indicator import LEDIndicator, StatusSignalingConfig
from tests.ads_window_clock import hold_window_clock
from tests.test_cached_sensor_freshness import SENSOR, _poll, _runtime
from tests.test_i2c_adapter import _connected_ads_adapter

_RATE = 860
_DT = 1.0 / _RATE
_FULL_SCALE = 4.096  # PGA gain 1, as `_connected_ads_adapter` configures it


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


def _unit(shape: str, phase: float) -> float:
    """One period of a load shape at phase 0..1, before its mean is removed."""
    if shape.startswith("pulse"):
        return 1.0 if phase < float(shape.removeprefix("pulse")) else 0.0
    if shape.startswith("cut"):
        # A dimmer firing this many degrees into each half cycle.
        fires = float(shape.removeprefix("cut")) / 180
        return math.sin(2 * math.pi * phase) if (phase % 0.5) / 0.5 >= fires else 0.0
    if shape == "square":
        return 1.0 if phase < 0.5 else -1.0
    if shape == "half_wave":
        return max(0.0, math.sin(2 * math.pi * phase))
    return math.sin(2 * math.pi * phase)


def _coupled(
    shape: str, *, bias: float = 1.65
) -> tuple[Callable[[float], float], float]:
    """The load as a clamp couples it, filling the input's usable span.

    Returns the voltage at a phase and the true RMS of the waveform.
    """
    grid = [_unit(shape, i / 7200) for i in range(7200)]
    mean = math.fsum(grid) / len(grid)
    low, high = min(grid) - mean, max(grid) - mean
    scale = min((3.3 - 0.06 - bias) / high, (bias - 0.06) / -low)
    true_rms = scale * math.sqrt(math.fsum((g - mean) ** 2 for g in grid) / len(grid))
    return (lambda phase: bias + scale * (_unit(shape, phase % 1.0) - mean)), true_rms


SPEC = WindowSpec(
    mains_frequency_hz=50.0,
    window_cycles=2,
    min_samples=16,
    full_scale_volts=3.3,
    clip_margin_volts=0.05,
    overrun_tolerance=1.5,
    expected_bias_volts=1.65,
    bias_tolerance_volts=0.169125,
)
# What the bench measured the paced loop delivering at 860 SPS and 50 Hz.
_COUNT, _ELAPSED = 36, 0.04109


def _windows(shape: str, *, true_hz: float = 50.0, starts: int = 192):
    """Every start phase of one load, summarised as the adapter summarises it."""
    volts, true_rms = _coupled(shape)
    for step in range(starts):
        start = step / starts
        samples = [volts(start + true_hz * i * _DT) for i in range(_COUNT)]
        yield summarise_window(samples, _ELAPSED, SPEC), true_rms


# ── a load narrower than the samples resolve ─────────────────────────────────


@pytest.mark.parametrize("shape", ["pulse0.05", "pulse0.95", "cut162", "cut170"])
def test_a_load_narrower_than_the_samples_is_never_full_quality(shape: str) -> None:
    """Every start phase of the issue's loads is marked unresolved.

    These are the shapes a simulation published near 0 A at full quality: a
    conduction narrower than the nominal 1.16 ms sample interval, caught by one sample
    a cycle or fewer.
    """
    for result, _ in _windows(shape):
        assert result.unresolved is not None, (
            f"{shape}: {result.signal_samples:.2f} signal samples passed as resolved"
        )


@pytest.mark.parametrize("shape", ["pulse0.01", "pulse0.02", "pulse0.03"])
def test_a_pulse_no_sample_catches_reads_as_an_idle_circuit(shape: str) -> None:
    """The limit, pinned: a window that caught the pulse is unresolved, and one
    that caught none of it is flat at the bias and reads 0 A at full quality.

    Nothing in such a window differs from an idle circuit, so no check on the
    samples can refuse it.
    """
    missed = caught = 0
    for result, _ in _windows(shape):
        if result.unresolved is None:
            assert result.rms_volts == pytest.approx(0.0, abs=1e-9)
            missed += 1
        else:
            caught += 1
    assert missed and caught


@pytest.mark.parametrize(
    "shape",
    ["sine", "square", "half_wave", "pulse0.3", "pulse0.2", "cut90", "cut120"],
)
@pytest.mark.parametrize("true_hz", [45.0, 50.0, 55.0])
def test_a_load_the_samples_resolve_keeps_full_quality(
    shape: str, true_hz: float
) -> None:
    """The check must not reduce the loads a site normally presents."""
    for result, _ in _windows(shape, true_hz=true_hz):
        assert result.unresolved is None, (
            f"{shape} at {true_hz} Hz: {result.signal_samples:.2f} signal samples"
        )


@pytest.mark.parametrize(
    "shape",
    [
        "pulse0.2",
        "pulse0.1",
        "pulse0.07",
        "pulse0.05",
        "cut90",
        "cut120",
        "cut135",
        "cut144",
        "cut150",
        "cut162",
    ],
)
@pytest.mark.parametrize("true_hz", [45.0, 50.0, 55.0])
def test_what_full_quality_still_admits_is_bounded(shape: str, true_hz: float) -> None:
    """Where a steep load is published at full quality, how far it reads low.

    The residual is the window's geometry on a steep waveform, which a 90
    degree phase cut and a 0.2 duty pulse show as well as the narrow loads, and
    it stays above 0.75 of the true RMS across the band (0.78 at worst),
    apart from a window no sample of which caught the load: that one reads 0 A,
    the limit pinned above.
    """
    for result, true_rms in _windows(shape, true_hz=true_hz):
        if result.unresolved is None and result.rms_volts > 0.0:
            assert result.rms_volts / true_rms > 0.75


def test_the_boundary_is_two_signal_samples_per_declared_cycle() -> None:
    """A flat-topped pulse caught by k samples carries about k of them."""
    needed = SIGNAL_SAMPLES_PER_CYCLE * SPEC.window_cycles
    for hits, resolved in ((needed - 1, False), (needed + 1, True)):
        samples = [1.65 + 1.0] * hits + [1.65] * (_COUNT - hits)
        result = summarise_window(samples, _ELAPSED, SPEC)
        assert (result.unresolved is None) is resolved, result.signal_samples
    # Exactly at the boundary, in exact binary arithmetic: two samples either
    # side of the bias carry four.
    exact = [2.0, 2.0, 1.0, 1.0] + [1.5] * (_COUNT - 4)
    result = summarise_window(exact, _ELAPSED, SPEC)
    assert result.signal_samples == needed
    assert result.unresolved is None


@pytest.mark.parametrize("noise_mv", [0.3, 0.6, 1.2])
def test_an_idle_clamps_noise_is_not_marked_unresolved(noise_mv: float) -> None:
    """The bench's idle clamp read 0.5 to 1.2 mV RMS of noise."""
    import random

    rnd = random.Random(noise_mv)
    lsb = _FULL_SCALE / 32768
    for _ in range(2000):
        samples = [
            round((1.65 + rnd.gauss(0.0, noise_mv / 1000)) / lsb) * lsb
            for _ in range(_COUNT)
        ]
        assert summarise_window(samples, _ELAPSED, SPEC).unresolved is None


# ── through the adapter ──────────────────────────────────────────────────────


def _feed(adapter: Any, volts: Callable[[int], float]) -> None:
    """Drive the chip's conversion register: sample *i* of each window reads
    ``volts(i)``, as raw counts through the adapter's own scaling."""
    index = {"i": 0}

    def raw(*_args: Any, **_kwargs: Any) -> int:
        value = volts(index["i"])
        index["i"] += 1
        counts = round(value / _FULL_SCALE * 32768)
        return counts & 0xFFFF

    adapter._ads.get_last_result.side_effect = raw


def _narrow_load(adapter: Any) -> None:
    """A duty 0.05 pulse that read 18 catches, inside the sample floor of any
    window the adapter accepts (read 0 is the pointered read before it)."""
    volts, _ = _coupled("pulse0.05")
    _feed(adapter, lambda i: volts(50.0 * i * _DT))


async def test_the_adapter_publishes_a_narrow_load_at_reduced_quality() -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    _narrow_load(adapter)

    reading = await adapter.read(SENSOR)

    assert reading.quality == UNRESOLVED_QUALITY
    assert 0.0 < reading.quality < 1.0
    assert "did not resolve the waveform" in reading.metadata["unresolved"]
    assert reading.metadata["signal_samples"] < 2 * SIGNAL_SAMPLES_PER_CYCLE


async def test_the_adapter_keeps_full_quality_for_a_sine() -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    volts, _ = _coupled("sine")
    _feed(adapter, lambda i: volts(50.0 * i * _DT))

    reading = await adapter.read(SENSOR)

    assert reading.quality == 1.0
    assert "unresolved" not in reading.metadata


async def test_a_reduced_quality_overcurrent_still_trips(tmp_path: Path) -> None:
    """Reduced, not withheld: the safety registry still evaluates the reading.

    A refusal would degrade the channel and leave the overcurrent unjudged.
    """
    adapter = _connected_ads_adapter(
        "ads1115_current",
        calibration={"sensitivity_v_per_amp": 0.01, "mains_frequency_hz": 50},
    )
    _narrow_load(adapter)
    async with _runtime(tmp_path) as harness:
        await _poll(harness, adapter)
        assert len(harness.observed) == 1
        assert harness.observed[0][1] > 20.0
        assert harness.commander.outcome_calls == [
            ("main-distribution", "open_protected_circuit")
        ]


# ── a refused window is not a hardware failure ───────────────────────────────


def _floating(adapter: Any) -> None:
    """A disconnected A0: hum on the 0.6 V a floating input settles at."""
    _feed(adapter, lambda i: 0.6 + 0.003 * math.sin(2 * math.pi * 50.0 * i * _DT))


def _connected(adapter: Any) -> None:
    volts, _ = _coupled("sine")
    _feed(adapter, lambda i: volts(50.0 * i * _DT))


async def test_refused_windows_do_not_open_the_breaker() -> None:
    """The bench opened it after five; the channel then stayed withheld for
    300 s after the input was restored."""
    adapter = _connected_ads_adapter("ads1115_current")
    _floating(adapter)
    for _ in range(adapter._breaker.failure_threshold * 2):
        with pytest.raises(MeasurementRefusedError, match="bias midpoint"):
            await adapter.read(SENSOR)
    assert adapter._breaker.state is CircuitState.CLOSED
    assert adapter._breaker.failure_count == 0

    _connected(adapter)
    reading = await adapter.read(SENSOR)
    assert reading.quality == 1.0


async def test_clipped_windows_do_not_open_the_breaker() -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    _feed(adapter, lambda i: 3.29)
    for _ in range(adapter._breaker.failure_threshold * 2):
        with pytest.raises(MeasurementRefusedError, match="clipped"):
            await adapter.read(SENSOR)
    assert adapter._breaker.state is CircuitState.CLOSED


@pytest.mark.parametrize(
    "failure",
    [OSError(121, "Remote I/O error"), RuntimeError("driver"), ValueError("short")],
    ids=["os_error", "runtime_error", "value_error"],
)
async def test_a_configuration_readback_that_fails_opens_the_breaker(
    failure: Exception,
) -> None:
    """A readback that could not be performed is a failed read, whatever the
    driver raised; only a completed readback is evidence about the signal."""
    adapter = _connected_ads_adapter("ads1115_current")
    adapter._ads._read_register.side_effect = failure
    for _ in range(adapter._breaker.failure_threshold):
        with pytest.raises(AdapterReadError, match="could not read back") as raised:
            await adapter.read(SENSOR)
        assert not isinstance(raised.value, MeasurementRefusedError)
    assert adapter._breaker.state is CircuitState.OPEN
    with pytest.raises(AdapterReadError, match="circuit breaker OPEN"):
        await adapter.read(SENSOR)


async def test_a_sample_the_bus_could_not_read_still_opens_the_breaker() -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    adapter._ads.get_last_result.side_effect = OSError(5, "Input/output error")
    for _ in range(adapter._breaker.failure_threshold):
        with pytest.raises(AdapterReadError):
            await adapter.read(SENSOR)
    assert adapter._breaker.state is CircuitState.OPEN


async def test_a_refusal_neither_closes_nor_reopens_a_half_open_breaker() -> None:
    breaker = HardwareCircuitBreaker("I2CAdapter", {})
    breaker.state = CircuitState.HALF_OPEN
    for _ in range(breaker.success_threshold + 1):
        with pytest.raises(MeasurementRefusedError):
            async with breaker:
                raise MeasurementRefusedError("refused")
    assert breaker.state is CircuitState.HALF_OPEN


# ── the fault indicator follows measurement degradation ──────────────────────


async def test_a_degraded_measurement_lights_the_fault_indicator(
    tmp_path: Path,
) -> None:
    """Without the breaker opening, the indicator must still show the fault,
    and must stay lit until the measurement has recovered."""
    from ori.runtime import (
        MEASUREMENT_REFUSALS_BEFORE_DEGRADED,
        MEASUREMENT_WINDOWS_TO_RECOVER,
    )

    adapter = _connected_ads_adapter("ads1115_current")
    async with _runtime(tmp_path) as harness:
        runtime = harness.runtime
        indicator = LEDIndicator(StatusSignalingConfig())
        runtime._status_indicator = indicator

        _floating(adapter)
        for _ in range(MEASUREMENT_REFUSALS_BEFORE_DEGRADED - 1):
            await _poll(harness, adapter)
        assert indicator._hardware_fault is False
        await _poll(harness, adapter)
        assert SENSOR in runtime._measurement_degraded
        assert indicator._hardware_fault is True
        assert adapter._breaker.state is CircuitState.CLOSED

        _connected(adapter)
        for _ in range(MEASUREMENT_WINDOWS_TO_RECOVER):
            await _poll(harness, adapter)
            assert indicator._hardware_fault is True
        await runtime._measurement_writer.drain(5.0)
        assert SENSOR not in runtime._measurement_degraded
        await _poll(harness, adapter)
        assert indicator._hardware_fault is False


async def test_an_open_breaker_still_lights_the_fault_indicator(
    tmp_path: Path,
) -> None:
    adapter = _connected_ads_adapter("ads1115_current")
    adapter._ads.get_last_result.side_effect = OSError(5, "Input/output error")
    async with _runtime(tmp_path) as harness:
        indicator = LEDIndicator(StatusSignalingConfig())
        harness.runtime._status_indicator = indicator
        for _ in range(adapter._breaker.failure_threshold):
            await _poll(harness, adapter)
        assert indicator._hardware_fault is False
        await _poll(harness, adapter)
        assert indicator._hardware_fault is True
