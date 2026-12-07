# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""skills-package/v3 HookContext: a time a hook receives says what it is.

The context's `timestamp` is the reading's, with its `producer_time` beside
it, and `history.last_timestamp` answers only for a measured row. Both hold
the same in process and in the sandbox.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.network.events import OriEvent, SensorReading
from ori.skills.hooks_api import HookContext, HookHistoryAdapter
from ori.skills.os_sandbox import (
    OSSandboxHookRunner,
    _ChildHookContext,
    _serialize_hook_context,
)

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


def _sandboxed(ctx: HookContext) -> _ChildHookContext:
    """The context as the sandboxed child rebuilds it, across the JSON pipe."""
    payload = json.loads(json.dumps(_serialize_hook_context(ctx, include_result=False)))
    return _ChildHookContext(payload["hook_ctx"], lambda method, params: None)


@pytest.mark.parametrize("producer_time", ["reported", "not_reported", "unknown"])
def test_the_context_carries_the_readings_time_and_basis_on_both_paths(
    producer_time: str,
) -> None:
    ctx = HookContext.build(_event(producer_time), None, "probe")
    child = _sandboxed(ctx)
    for surface in (ctx, child):
        assert surface.timestamp == MEASURED_MS
        assert surface.producer_time == producer_time
        assert surface.received_at_ms == ctx.received_at_ms > 0
        assert surface.reading.timestamp == MEASURED_MS
        assert surface.reading.producer_time == producer_time
        assert surface.history._reference_timestamp_ms == MEASURED_MS


def test_with_no_reading_the_basis_is_unknown_on_both_paths() -> None:
    event = _event("reported")
    event.reading = None
    ctx = HookContext.build(event, None, "probe")
    child = _sandboxed(ctx)
    for surface in (ctx, child):
        assert surface.timestamp == EVENT_MS
        assert surface.producer_time == "unknown"
        assert surface.reading is None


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
    child = _sandboxed(ctx)
    assert child.producer_time == "unknown"
    assert child.reading.producer_time == "unknown"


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
def test_last_timestamp_answers_only_for_a_measured_row_on_both_paths(
    row: Any, expected: int | None, tmp_path: Path
) -> None:
    store = _Store(row)
    in_process = HookHistoryAdapter(store).last_timestamp("s1")
    runner = OSSandboxHookRunner(
        hooks_path=tmp_path / "hooks.py",
        state_store=store,
        skill_name="probe",
        os_sandbox_config={},
    )
    isolated = runner._handle_rpc_request(
        {"method": "history.last_timestamp", "params": {"sensor_id": "s1"}},
        None,
    )["result"]
    assert in_process == isolated == expected
    assert isolated is None or type(isolated) is int


def test_both_paths_anchor_the_baseline_to_the_same_instant_and_zone() -> None:
    event = _event("not_reported")
    ctx = HookContext.build(event, None, "probe", {"timezone": "Africa/Lagos"})
    child = _sandboxed(ctx)
    assert child.history._reference_timestamp_ms == MEASURED_MS
    assert child.history._timezone == ctx.history._timezone == "Africa/Lagos"


def test_with_no_event_neither_path_computes_a_baseline() -> None:
    ctx = HookContext.build(None, _Store(_row()), "probe")  # type: ignore[arg-type]
    child = _sandboxed(ctx)
    expected = ctx.history.same_weekday_hour_baseline("s1")
    assert expected["reason"] == "no_reference_timestamp"
    assert child.history.same_weekday_hour_baseline("s1") == expected


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_a_non_finite_measured_time_is_none_on_both_paths(
    bad: float, tmp_path: Path
) -> None:
    store = _Store(_row(producer_time="reported", timestamp=bad))
    runner = OSSandboxHookRunner(
        hooks_path=tmp_path / "hooks.py",
        state_store=store,
        skill_name="probe",
        os_sandbox_config={},
    )
    answer = runner._handle_rpc_request(
        {"method": "history.last_timestamp", "params": {"sensor_id": "s1"}}, None
    )
    assert answer["ok"] is True
    assert answer["result"] is None
    assert HookHistoryAdapter(store).last_timestamp("s1") is None
