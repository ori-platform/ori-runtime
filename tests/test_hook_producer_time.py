# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""skills-package/v3 HookContext: a time a hook receives says what it is.

The context's `timestamp` is the reading's, with its `producer_time` beside
it, and `history.last_timestamp` answers only for a measured row. Both hold
the same for the reading and for an event that carries none.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from ori.network.events import OriEvent, SensorReading
from ori.skills.hooks_api import HookContext, HookHistoryAdapter

MEASURED_MS = 1_752_537_600_000
EVENT_MS = MEASURED_MS + 5_000


def _event(producer_time: str) -> OriEvent:
    reading = SensorReading(
        sensor_id="s1",
        sensor_type="current_clamp",
        value=4.0,
        unit="ampere",
        timestamp=MEASURED_MS,
        quality=1.0,
        producer_time=producer_time,
    )
    event = OriEvent.from_reading(reading, device_id="dev-01")
    # An event time apart from the reading's, so the context shows which it took.
    event.timestamp = EVENT_MS
    return event


@pytest.mark.parametrize("producer_time", ["reported", "not_reported", "unknown"])
def test_the_context_carries_the_readings_time_and_basis(
    producer_time: str,
) -> None:
    ctx = HookContext.build(_event(producer_time), None, "probe")
    assert ctx.timestamp == MEASURED_MS
    assert ctx.producer_time == producer_time
    assert ctx.received_at_ms > 0
    assert ctx.reading.timestamp == MEASURED_MS
    assert ctx.reading.producer_time == producer_time
    assert ctx.history._reference_timestamp_ms == MEASURED_MS


def test_with_no_reading_the_basis_is_unknown() -> None:
    event = _event("reported")
    event.reading = None
    ctx = HookContext.build(event, None, "probe")
    assert ctx.timestamp == EVENT_MS
    assert ctx.producer_time == "unknown"
    assert ctx.reading is None


def test_a_carried_marker_outside_the_three_reads_as_unknown() -> None:
    event = _event("reported")
    event.reading = SimpleNamespace(  # type: ignore[assignment]
        sensor_id="s1",
        value=4.0,
        timestamp=MEASURED_MS,
        metadata={},
        producer_time="measured",
    )
    ctx = HookContext.build(event, None, "probe")
    assert ctx.producer_time == "unknown"


class _Store:
    """A history holding one row, as `hooks_get_history` returns rows."""

    def __init__(self, row: Any) -> None:
        self._row = row

    def hooks_get_history(self, sensor_id: str, limit: int = 100, **_: Any) -> list:
        return [self._row]


def _row(**fields: Any) -> SimpleNamespace:
    row = {
        "sensor_id": "s1",
        "sensor_type": "current_clamp",
        "value": 4.0,
        "unit": "ampere",
        "timestamp": MEASURED_MS,
        "quality": 1.0,
        "metadata": {},
        "received_at_ms": EVENT_MS,
    }
    return SimpleNamespace(**{**row, **fields})


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (_row(producer_time="reported"), MEASURED_MS),
        (_row(producer_time="not_reported"), None),
        (_row(producer_time="unknown"), None),
        (_row(producer_time="Reported"), None),
        (_row(producer_time=None), None),
        (_row(), None),
    ],
    ids=["reported", "not_reported", "unknown", "case_variant", "null", "absent"],
)
def test_last_timestamp_answers_only_for_a_measured_row(
    row: Any, expected: int | None
) -> None:
    answer = HookHistoryAdapter(_Store(row)).last_timestamp("s1")
    assert answer == expected
    assert answer is None or type(answer) is int


def test_with_no_event_no_baseline_is_computed() -> None:
    ctx = HookContext.build(None, _Store(_row()), "probe")  # type: ignore[arg-type]
    expected = ctx.history.same_weekday_hour_baseline("s1")
    assert expected["reason"] == "no_reference_timestamp"


def test_the_baseline_anchors_to_the_readings_instant_and_zone() -> None:
    event = _event("not_reported")
    ctx = HookContext.build(event, None, "probe", {"timezone": "Africa/Lagos"})
    assert ctx.history._reference_timestamp_ms == MEASURED_MS
    assert ctx.history._timezone == "Africa/Lagos"


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_a_non_finite_measured_time_is_none(bad: float) -> None:
    store = _Store(_row(producer_time="reported", timestamp=bad))
    assert HookHistoryAdapter(store).last_timestamp("s1") is None
