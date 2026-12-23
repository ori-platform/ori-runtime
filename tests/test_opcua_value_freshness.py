# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""An OPC UA server can serve its own cached value as fresh.

The adapter holds no cache, but the server it reads may: a value is accepted
only when its status code is Good and its source timestamp, if any, is within
the sensor's silence bound at the time of the read.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from ori.hal.base import AdapterReadError, CircuitState, silence_bound_ms
from ori.hal.opcua_adapter import OpcUaAdapter
from ori.network.events import SensorReading
from tests.test_cached_sensor_freshness import (
    HAZARD,
    SENSOR,
    _Harness,
    _poll,
    _runtime,
)
from tests.test_opcua_adapter import _config, _DataValue

READ_MS = 1_766_000_000_000
READ_AT = datetime.fromtimestamp(READ_MS / 1000, tz=timezone.utc)
GOOD = 0x0000_0000
GOOD_LOCAL_OVERRIDE = 0x0096_0000
UNCERTAIN = 0x4000_0000
UNCERTAIN_LAST_USABLE = 0x408F_0000
BAD = 0x8000_0000
BAD_RESERVED_SEVERITY = 0xC000_0000


class _Node:
    def __init__(self) -> None:
        self.data_value: object = None

    async def read_data_value(self) -> object:
        return self.data_value


class _Client:
    node = _Node()

    def __init__(self, url: str) -> None:
        self.url = url

    async def connect(self) -> None:
        return None

    async def disconnect(self) -> None:
        return None

    def get_node(self, _node_id: str) -> _Node:
        return type(self).node


@pytest.fixture
def read_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ori.hal.opcua_adapter.now_ms", lambda: READ_MS)


async def _adapter(
    poll_interval_ms: int = 1000, failure_threshold: int = 3
) -> OpcUaAdapter:
    _Client.node = _Node()
    adapter = OpcUaAdapter()
    config = {
        **_config(sensor_type="current", failure_threshold=failure_threshold),
        "poll_interval_ms": poll_interval_ms,
    }
    with (
        patch("ori.hal.opcua_adapter._ASYNCUA_AVAILABLE", True),
        patch("ori.hal.opcua_adapter._AsyncUaClient", _Client),
    ):
        await adapter.connect(config)
    return adapter


async def _read(adapter: OpcUaAdapter, data_value: object) -> SensorReading:
    _Client.node.data_value = data_value
    with patch("ori.hal.opcua_adapter._ASYNCUA_AVAILABLE", True):
        return await adapter.read(SENSOR)


def _aged(ms: float) -> datetime:
    return READ_AT - timedelta(milliseconds=ms)


# ── Through the runtime's poll path ──────────────────────────────────────────


async def _observed(
    tmp_path: Path, data_value: object
) -> tuple[_Harness, OpcUaAdapter]:
    adapter = await _adapter()
    _Client.node.data_value = data_value
    async with _runtime(tmp_path) as harness:
        with patch("ori.hal.opcua_adapter._ASYNCUA_AVAILABLE", True):
            await _poll(harness, adapter)
        return harness, adapter


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize("status", [UNCERTAIN, UNCERTAIN_LAST_USABLE, BAD])
async def test_the_runtime_does_not_observe_a_value_that_is_not_good(
    status: int, tmp_path: Path
) -> None:
    harness, _ = await _observed(tmp_path, _DataValue(HAZARD, status=status))
    assert harness.observed == []
    assert harness.published == []
    assert SENSOR not in harness.runtime._sensor_last_seen_ms


@pytest.mark.usefixtures("read_clock")
async def test_the_runtime_observes_a_good_value(tmp_path: Path) -> None:
    harness, _ = await _observed(tmp_path, _DataValue(HAZARD, status=GOOD))
    assert harness.observed == [(SENSOR, HAZARD)]
    assert SENSOR in harness.runtime._sensor_last_seen_ms


@pytest.mark.usefixtures("read_clock")
async def test_the_runtime_does_not_observe_a_value_older_than_the_bound(
    tmp_path: Path,
) -> None:
    stale = _DataValue(HAZARD, source=_aged(silence_bound_ms(1000) + 1))
    harness, _ = await _observed(tmp_path, stale)
    assert harness.observed == []
    assert SENSOR not in harness.runtime._sensor_last_seen_ms


@pytest.mark.usefixtures("read_clock")
async def test_the_runtime_observes_a_value_inside_the_bound(tmp_path: Path) -> None:
    fresh = _DataValue(HAZARD, source=_aged(silence_bound_ms(1000)))
    harness, _ = await _observed(tmp_path, fresh)
    assert harness.observed == [(SENSOR, HAZARD)]


@pytest.mark.usefixtures("read_clock")
async def test_a_future_source_timestamp_is_timed_by_the_read(tmp_path: Path) -> None:
    future = _DataValue(HAZARD, source=READ_AT + timedelta(days=1))
    harness, _ = await _observed(tmp_path, future)
    assert harness.observed == [(SENSOR, HAZARD)]
    assert [event.reading.timestamp for event in harness.published] == [READ_MS]


# ── The adapter's boundaries ─────────────────────────────────────────────────


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize("status", [GOOD, GOOD_LOCAL_OVERRIDE])
async def test_a_good_severity_is_accepted(status: int) -> None:
    reading = await _read(await _adapter(), _DataValue(12.0, status=status))
    assert reading.value == 12.0


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize(
    "status",
    [UNCERTAIN, UNCERTAIN_LAST_USABLE, BAD, BAD_RESERVED_SEVERITY, 0xFFFF_FFFF],
)
async def test_a_status_that_is_not_good_is_refused(status: int) -> None:
    with pytest.raises(AdapterReadError, match="is not Good"):
        await _read(await _adapter(), _DataValue(12.0, status=status))


class _NoStatus:
    def __init__(self) -> None:
        self.Value = 12.0
        self.SourceTimestamp = None


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize("status", [None, True, False, -1, 0x1_0000_0000, "Good"])
async def test_a_status_that_cannot_be_read_is_refused(status: object) -> None:
    with pytest.raises(AdapterReadError, match="no readable status code"):
        await _read(await _adapter(), _DataValue(12.0, status=status))


@pytest.mark.usefixtures("read_clock")
async def test_a_bare_value_with_no_status_is_refused() -> None:
    with pytest.raises(AdapterReadError, match="no readable status code"):
        await _read(await _adapter(), _NoStatus())


@pytest.mark.usefixtures("read_clock")
async def test_an_asyncua_data_value_is_judged_by_its_status_code() -> None:
    ua = pytest.importorskip("asyncua").ua
    adapter = await _adapter()
    good = ua.DataValue(ua.Variant(7.0), SourceTimestamp=_aged(0))
    assert (await _read(adapter, good)).value == 7.0
    uncertain = ua.DataValue(
        ua.Variant(7.0),
        StatusCode=ua.StatusCode(ua.StatusCodes.UncertainLastUsableValue),
    )
    with pytest.raises(AdapterReadError, match="is not Good"):
        await _read(adapter, uncertain)


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize(
    ("poll_interval_ms", "bound_ms"), [(1000, 2000), (50, 200), (99, 200), (101, 202)]
)
async def test_the_bound_is_two_intervals_with_a_200_ms_floor(
    poll_interval_ms: int, bound_ms: int
) -> None:
    adapter = await _adapter(poll_interval_ms=poll_interval_ms)
    reading = await _read(adapter, _DataValue(1.0, source=_aged(bound_ms)))
    assert reading.value == 1.0
    with pytest.raises(AdapterReadError, match="stale value"):
        await _read(adapter, _DataValue(1.0, source=_aged(bound_ms + 1)))


@pytest.fixture
def far_from_utc() -> Iterator[None]:
    """Run under a zone 14 hours from UTC, so local-time reading is caught anywhere."""
    if not hasattr(time, "tzset"):
        pytest.skip("time.tzset is unavailable on this platform")
    saved = os.environ.get("TZ")
    os.environ["TZ"] = "Etc/GMT-14"
    time.tzset()
    try:
        yield
    finally:
        if saved is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = saved
        time.tzset()


@pytest.mark.usefixtures("read_clock", "far_from_utc")
async def test_a_naive_source_timestamp_is_utc() -> None:
    assert time.timezone == -14 * 3600
    adapter = await _adapter()
    naive_stale = _aged(2001).replace(tzinfo=None)
    with pytest.raises(AdapterReadError, match="stale value"):
        await _read(adapter, _DataValue(1.0, source=naive_stale))
    naive_fresh = _aged(0).replace(tzinfo=None)
    assert (await _read(adapter, _DataValue(1.0, source=naive_fresh))).value == 1.0


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize("ahead", [timedelta(milliseconds=1), timedelta(days=3650)])
async def test_a_future_source_timestamp_never_refuses_or_dates_the_reading(
    ahead: timedelta,
) -> None:
    reading = await _read(await _adapter(), _DataValue(1.0, source=READ_AT + ahead))
    assert reading.timestamp == READ_MS


@pytest.mark.usefixtures("read_clock")
async def test_a_missing_source_timestamp_is_timed_by_the_read() -> None:
    reading = await _read(await _adapter(), _DataValue(1.0, source=None))
    assert reading.timestamp == READ_MS


@pytest.mark.usefixtures("read_clock")
@pytest.mark.parametrize("source", [READ_MS, "2026-12-23T00:00:00Z"])
async def test_a_source_timestamp_that_is_not_a_time_is_refused(
    source: object,
) -> None:
    with pytest.raises(AdapterReadError, match="is not a time"):
        await _read(await _adapter(), _DataValue(1.0, source=source))


@pytest.mark.usefixtures("read_clock")
async def test_a_refused_value_counts_against_the_breaker() -> None:
    adapter = await _adapter(failure_threshold=2)
    for data_value in (
        _DataValue(1.0, status=BAD),
        _DataValue(1.0, source=_aged(silence_bound_ms(1000) + 1)),
    ):
        with pytest.raises(AdapterReadError):
            await _read(adapter, data_value)
    assert adapter._breaker is not None
    assert adapter._breaker.state == CircuitState.OPEN


class _ValueOnlyNode:
    async def read_value(self) -> float:
        return 1.0


@pytest.mark.usefixtures("read_clock")
async def test_a_node_without_a_data_value_read_is_refused() -> None:
    adapter = await _adapter()
    adapter._node = _ValueOnlyNode()
    with (
        patch("ori.hal.opcua_adapter._ASYNCUA_AVAILABLE", True),
        pytest.raises(AdapterReadError, match="no read_data_value"),
    ):
        await adapter.read(SENSOR)
