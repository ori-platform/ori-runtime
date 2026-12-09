# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""How long a sensor's accepted readings have sat at or below its noise floor.

runtime-health/v4 *Near-floor readings*: the rows assert no fault and decide
nothing; they say how long the sensor has been unable to tell an idle circuit
from an uncoupled one.
"""

from __future__ import annotations

from dataclasses import dataclass

from ori.hal.base import silence_bound_ms
from ori.security.commissioning.binding import AcceptedBinding


@dataclass(frozen=True)
class FloorRun:
    """A sensor's latest accepted reading under one binding in force.

    ``first_ms`` is the monotonic instant of the current run's first reading,
    or None when the latest reading is above the floor.
    """

    binding_hash: str
    first_ms: int | None
    latest_ms: int


def noise_floor(binding: AcceptedBinding | None, sensor_id: str) -> float | None:
    """The floor the binding in force declares for the sensor, if a zone names it."""
    if binding is None:
        return None
    for zone in binding.zones:
        if zone.sensor_id == sensor_id:
            return zone.noise_floor
    return None


def next_run(
    prior: FloorRun | None,
    *,
    value: int | float,
    floor: float,
    binding_hash: str,
    at_ms: int,
    poll_interval_ms: int,
) -> FloorRun:
    """The run after one accepted reading at monotonic ``at_ms``."""
    if abs(value) > floor:
        return FloorRun(binding_hash, None, at_ms)
    continues = (
        prior is not None
        and prior.first_ms is not None
        and prior.binding_hash == binding_hash
        and at_ms - prior.latest_ms <= silence_bound_ms(poll_interval_ms)
    )
    first = prior.first_ms if continues and prior is not None else at_ms
    return FloorRun(binding_hash, first, at_ms)


def near_floor_members(
    run: FloorRun | None, binding: AcceptedBinding | None, sensor_id: str
) -> tuple[str, int | None]:
    """``(near_floor, near_floor_ms)`` for the sensor's health row."""
    if binding is None or noise_floor(binding, sensor_id) is None:
        return "unbound", None
    if run is None or run.binding_hash != binding.canonical_hash:
        return "no_reading", None
    if run.first_ms is None:
        return "above_floor", None
    return "at_or_below_floor", run.latest_ms - run.first_ms
