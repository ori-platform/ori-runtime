# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""An average over the last hours answers from every row of its window and reads few.

The store keeps exact sums per slot of receipts in memory and reads only rows
it has not counted. These cases hold that answer to the rows themselves, summed
here as exact fractions, and to the one-statement query, over stores that take
late, early and misdated rows, stepped clocks, compaction and restarts.
"""

from __future__ import annotations

import ast
import asyncio
import math
import random
import re
import sqlite3
import threading
from collections.abc import AsyncGenerator, Callable
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from ori.network.events import SensorReading
from ori.state import _history
from ori.state._history_window import SLOT_MS, RawWindow, WindowBounds, exact_parts
from ori.state.store import RECEIPT_READ_TOLERANCE_MS, StateStore

_HOUR = 3_600_000
_START = 1_790_000_000_000
_COMPACTED = [
    f"sensor_history_{kind}{tier}"
    for kind in ("", "basis_")
    for tier in ("5min", "hourly", "daily")
]


class _Clock:
    def __init__(self) -> None:
        self.ms = _START

    def __call__(self) -> int:
        return self.ms


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(_history, "now_ms", fake)
    return fake


@pytest.fixture
async def store(tmp_path: Path) -> AsyncGenerator[StateStore, None]:
    opened = StateStore(str(tmp_path / "state.db"))
    await opened.open()
    try:
        yield opened
    finally:
        await opened.close()


def _reading(sensor_id: str, value: float, timestamp: int, basis: str) -> SensorReading:
    return SensorReading(
        sensor_id=sensor_id,
        sensor_type="power",
        value=value,
        unit="W",
        timestamp=timestamp,
        quality=1.0,
        producer_time=basis,
    )


async def _insert(store: StateStore, readings: list[SensorReading]) -> None:
    def write() -> None:
        for reading in readings:
            store._insert_reading_sync(reading)

    await store._run_write(write)


async def _fill(
    store: StateStore, sensor_id: str, *, hours: float, every_ms: int, end_ms: int
) -> None:
    """Rows received every *every_ms* for the *hours* up to *end_ms*."""
    rows = [
        (sensor_id, 100.0 + (at // every_ms) % 7 / 3, at, at)
        for at in range(end_ms - int(hours * _HOUR), end_ms, every_ms)
    ]

    def write() -> None:
        assert store._conn is not None
        store._conn.executemany(
            "INSERT INTO sensor_history (sensor_id, sensor_type, value, unit, "
            "timestamp, quality, received_at_ms) VALUES (?, 'power', ?, 'W', ?, 1.0, ?)",
            rows,
        )
        store._conn.commit()

    await store._run_write(write)


def _present(
    store: StateStore, sensor_id: str, hours: int, frontier: int | None
) -> float | None:
    conn, _close = store._open_read_conn_sync()
    try:
        return store._avg_window_by_query(conn, sensor_id, hours, frontier)
    finally:
        conn.close()


def _exact(
    store: StateStore, sensor_id: str, hours: int, frontier: int | None, now: int
) -> float | None:
    """The window's average from its rows, chosen and summed without SQL."""
    start, end = now - hours * _HOUR, now + RECEIPT_READ_TOLERANCE_MS
    conn = sqlite3.connect(store._db_path)
    try:
        chosen = [
            (value, 1)
            for row_id, value, received, measured in conn.execute(
                "SELECT id, value, received_at_ms, timestamp FROM sensor_history "
                "WHERE sensor_id = ?",
                (sensor_id,),
            )
            if start <= received <= end
            and measured >= start
            and (frontier is None or row_id <= frontier)
        ]
        for table in _COMPACTED:
            chosen += [
                (average * samples, samples)
                for average, samples, received, bucket in conn.execute(
                    f"SELECT avg_value, sample_count, max_received_at_ms, bucket_ms "
                    f"FROM {table} WHERE sensor_id = ?",
                    (sensor_id,),
                )
                if start <= received <= end and bucket >= start
            ]
    finally:
        conn.close()
    if not chosen:
        return None
    return float(sum(Fraction(value) for value, _ in chosen)) / sum(
        samples for _, samples in chosen
    )


def _measured_at(rng: random.Random, now: int) -> int:
    """A producer's time for a reading received *now*: mostly just before it."""
    return max(
        0,
        rng.choice(
            [
                now,
                now - rng.randrange(5_000),
                now - rng.randrange(5_000),
                now - rng.randrange(60 * _HOUR),  # a late flush
                now + rng.randrange(80 * _HOUR),  # a producer ahead
                rng.randrange(10_000),  # a clock never set
            ]
        ),
    )


def _value(rng: random.Random) -> float:
    return rng.choice(
        [
            rng.gauss(230.0, 3.0),
            rng.gauss(0.0, 5_000.0),
            float(rng.randrange(-20, 20)),
            rng.uniform(-1, 1) * 10.0 ** rng.randrange(-12, 12),
        ]
    )


@pytest.mark.parametrize("seed", range(12))
async def test_the_average_is_the_exact_average_of_the_window_s_rows(
    seed: int, tmp_path: Path, clock: _Clock
) -> None:
    rng = random.Random(seed)
    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    frontiers: list[int | None] = [None, 0]
    answers = compactions = 0
    try:
        for _step in range(90):
            act = rng.random()
            if act < 0.62:
                burst = []
                for _ in range(rng.randrange(1, 25)):
                    clock.ms += rng.choice([0, 7, 900, 5_000, 61_000])
                    burst.append(
                        _reading(
                            rng.choice("ab"),
                            _value(rng),
                            _measured_at(rng, clock.ms),
                            rng.choice(["reported", "not_reported"]),
                        )
                    )
                    await _insert(store, burst[-1:])
                frontiers.append(store.history_frontier - rng.randrange(12))
            elif act < 0.74:
                clock.ms += rng.randrange(20 * _HOUR)
            elif act < 0.82:
                clock.ms -= rng.randrange(30 * _HOUR)  # stepped back
            elif act < 0.95:
                await store.compact_history()
                compactions += 1
            else:
                await store.close()
                store = StateStore(store._db_path)
                await store.open()
            for _ in range(3):
                sensor = rng.choice("ab")
                hours = rng.choice([0, 1, 2, 24, 24, 47, 49, 200, 10_000_000])
                frontier = rng.choice([None, store.history_frontier, *frontiers[-4:]])
                got = (
                    store.hooks_avg_last_hours(sensor, hours, frontier=frontier)
                    if rng.random() < 0.5
                    else await store.avg_last_hours(sensor, hours, frontier=frontier)
                )
                assert got == _exact(store, sensor, hours, frontier, clock.ms)
                present = _present(store, sensor, hours, frontier)
                if got is None or present is None:
                    assert got is present
                else:
                    # The same real number; SQLite rounds its sum its own way.
                    assert math.isclose(got, present, rel_tol=1e-9, abs_tol=1e-6)
                    answers += 1
        assert answers > 50 and compactions > 3
    finally:
        await store.close()


async def test_it_equals_the_present_query_for_readings_of_one_sign(
    store: StateStore, clock: _Clock
) -> None:
    """Without cancellation SQLite's own sum is good to a few last places."""
    await _fill(store, "a", hours=30, every_ms=5_000, end_ms=_START)
    present = _present(store, "a", 24, None)
    got = store.hooks_avg_last_hours("a", 24)
    assert got is not None and present is not None
    tolerance = 4 if sqlite3.sqlite_version_info >= (3, 44) else 17_280
    assert abs(got - present) <= tolerance * math.ulp(got)


async def test_concurrent_reads_at_many_frontiers_agree_while_the_store_changes(
    store: StateStore, clock: _Clock
) -> None:
    """Hooks and rule conditions read one sensor at once, each at its frontier."""
    await _fill(store, "a", hours=72, every_ms=20_000, end_ms=_START)
    last = store._history_sequence_sync(store._conn)  # type: ignore[arg-type]
    expected = {
        frontier: _exact(store, "a", 24, frontier, _START)
        for frontier in range(last - 40, last + 1)
    }
    wrong: list[Any] = []
    stop = threading.Event()

    def read(seed: int) -> None:
        rng = random.Random(seed)
        while not stop.is_set():
            frontier = rng.choice(list(expected))
            got = store.hooks_avg_last_hours("a", 24, frontier=frontier)
            if got != expected[frontier]:
                wrong.append((frontier, got, expected[frontier]))

    threads = [threading.Thread(target=read, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    try:
        for n in range(60):
            await _insert(store, [_reading("a", 5.0 + n, _START, "reported")])
            if n % 10 == 0:
                await store.compact_history()
                await asyncio.sleep(0.01)
    finally:
        stop.set()
        for thread in threads:
            await asyncio.to_thread(thread.join)
    assert wrong == []


async def test_a_deletion_is_seen_when_an_earlier_receipt_follows_it(
    store: StateStore, clock: _Clock
) -> None:
    """Compaction empties a slot, the clock steps back, and a row joins that slot."""
    slot = _START // SLOT_MS * SLOT_MS
    for offset, value in ((100_000, 10.0), (110_000, 20.0)):
        clock.ms = slot + offset
        await _insert(store, [_reading("a", value, clock.ms, "reported")])
    clock.ms = slot + 200_000
    assert store.hooks_avg_last_hours("a", 1) == 15.0
    clock.ms += 49 * _HOUR
    await store.compact_history()
    clock.ms = slot + 50_000
    await _insert(store, [_reading("a", 90.0, clock.ms, "reported")])
    clock.ms = slot + 200_000
    # The rolled-up pair, bucketed at the slot's start, and the new row.
    assert store.hooks_avg_last_hours("a", 1) == (30.0 + 90.0) / 3


async def test_a_deletion_is_seen_when_it_takes_only_a_later_arrival(
    store: StateStore, clock: _Clock
) -> None:
    """A row that joined a counted slot below its first receipt goes alone."""
    slot = _START // SLOT_MS * SLOT_MS
    for offset, value in ((100_000, 10.0), (50_000, 30.0)):
        clock.ms = slot + offset
        await _insert(store, [_reading("a", value, clock.ms, "reported")])
        assert store.hooks_avg_last_hours("a", 1) == (10.0 if offset > 50_000 else 20.0)
    clock.ms = slot + 75_000 + 48 * _HOUR
    await store.compact_history()
    clock.ms = slot + 200_000
    # Counted once each: the 30 from its bucket, the 10 from its row.
    assert store.hooks_avg_last_hours("a", 1) == 20.0


async def test_a_longer_window_adds_only_the_slots_before_it(
    store: StateStore, clock: _Clock
) -> None:
    """A row received on the boundary between them belongs to one."""
    slot = _START // SLOT_MS * SLOT_MS
    for at, value in ((slot - 1, 1.0), (slot, 2.0), (slot + 1, 6.0)):
        clock.ms = at
        await _insert(store, [_reading("a", value, at, "reported")])
    clock.ms = slot + _HOUR
    assert store.hooks_avg_last_hours("a", 1) == 4.0
    assert store.hooks_avg_last_hours("a", 2) == 3.0


async def test_rows_rolled_up_during_a_read_are_counted_once(
    store: StateStore, clock: _Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A compaction that lands between the raw rows and the rolled-up ones."""
    await _insert(
        store, [_reading("a", v, clock.ms, "reported") for v in (3.0, 5.0, 13.0)]
    )
    total = RawWindow.total

    def then_compacted(
        self: RawWindow, conn: sqlite3.Connection, bounds: WindowBounds
    ) -> tuple[list[float], int]:
        answer = total(self, conn, bounds)
        with sqlite3.connect(store._db_path) as other:
            other.execute(
                "INSERT INTO sensor_history_basis_5min (sensor_id, sensor_type, "
                "bucket_ms, avg_value, unit, sample_count, max_received_at_ms, "
                "producer_time) SELECT sensor_id, sensor_type, timestamp, value, unit, "
                "1, received_at_ms, producer_time FROM sensor_history WHERE id = 1"
            )
            other.execute("DELETE FROM sensor_history WHERE id = 1")
        other.close()
        monkeypatch.setattr(RawWindow, "total", total)
        return answer

    monkeypatch.setattr(RawWindow, "total", then_compacted)
    assert store.hooks_avg_last_hours("a", 1) == 7.0
    assert store.hooks_avg_last_hours("a", 1) == 7.0


def _steps(store: StateStore, read: Callable[[], Any]) -> int:
    """SQLite virtual-machine steps *read* costs on this thread's hook connection."""
    counted = 0

    def tick() -> int:
        nonlocal counted
        counted += 1
        return 0

    conn = store._hook_connection()
    conn.set_progress_handler(tick, 1)
    try:
        read()
    finally:
        conn.set_progress_handler(None, 1)
    return counted


async def test_an_average_s_cost_does_not_follow_the_rows_retained(
    store: StateStore, clock: _Clock
) -> None:
    clock.ms = _START // SLOT_MS * SLOT_MS + SLOT_MS // 2
    await _fill(store, "sparse", hours=48, every_ms=300_000, end_ms=clock.ms)
    await _fill(store, "dense", hours=48, every_ms=2_000, end_ms=clock.ms)
    costs = {}
    for sensor in ("sparse", "dense"):
        store.hooks_avg_last_hours(sensor, 24)
        clock.ms += 5
        await _insert(store, [_reading(sensor, 1.0, clock.ms, "reported")])
        costs[sensor] = _steps(store, lambda: store.hooks_avg_last_hours(sensor, 24))
    conn = store._hook_connection()
    scanned = _steps(store, lambda: store._avg_window_by_query(conn, "dense", 24, None))
    assert scanned > 86_400_000 // 2_000 * 5  # the measure sees a scan of the window
    # One slot's rows at the window's edge, never the window's 43,200.
    assert costs["dense"] < (SLOT_MS // 2_000) * 20 + 1_000, costs
    assert costs["sparse"] < 1_000, costs


async def test_a_flush_of_late_rows_does_not_keep_the_window_reading_them(
    store: StateStore, clock: _Clock
) -> None:
    """Rows measured before the window share a slot with ordinary ones."""
    clock.ms = _START // SLOT_MS * SLOT_MS + 1_000
    late = [
        _reading("a", 1.0, clock.ms - 30 * _HOUR + n, "reported") for n in range(2_000)
    ]
    await _insert(store, [*late, _reading("a", 7.0, clock.ms, "reported")])
    assert store.hooks_avg_last_hours("a", 24) == 7.0
    clock.ms += 5
    assert _steps(store, lambda: store.hooks_avg_last_hours("a", 24)) < 1_000


async def test_values_with_no_finite_sum_are_answered_by_the_query(
    store: StateStore, clock: _Clock
) -> None:
    for value in (1.7e308, 1.7e308, 3.0):
        await _insert(store, [_reading("a", value, clock.ms, "reported")])
    assert store.hooks_avg_last_hours("a", 1) == _present(store, "a", 1, None)


async def test_a_read_that_fails_leaves_nothing_half_counted(
    store: StateStore, clock: _Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next reader may already hold the window the failed one was counting."""
    await _fill(store, "a", hours=2, every_ms=60_000, end_ms=_START)
    window = store._raw_windows.setdefault("a", RawWindow("a"))
    merge = RawWindow._merge
    merged: list[int] = []

    def fails_midway(self: RawWindow, index: int, age: int, rows: list[Any]) -> None:
        merged.append(1)
        if len(merged) == 5:
            raise sqlite3.OperationalError("disk I/O error")
        merge(self, index, age, rows)

    monkeypatch.setattr(RawWindow, "_merge", fails_midway)
    with pytest.raises(sqlite3.OperationalError):
        store.hooks_avg_last_hours("a", 2)
    store._raw_windows["a"] = window
    assert store.hooks_avg_last_hours("a", 2) == _exact(store, "a", 2, None, _START)


async def test_a_reopened_store_counts_its_file_afresh(
    store: StateStore, clock: _Clock
) -> None:
    await _insert(store, [_reading("a", 4.0, clock.ms, "reported")])
    assert store.hooks_avg_last_hours("a", 1) == 4.0
    await store.close()
    with sqlite3.connect(store._db_path) as conn:
        conn.execute("UPDATE sensor_history SET value = 6.0")
    conn.close()
    await store.open()
    assert store.hooks_avg_last_hours("a", 1) == 6.0


async def test_only_sensors_with_rows_are_kept(
    store: StateStore, clock: _Clock
) -> None:
    for n in range(50):
        assert store.hooks_avg_last_hours(f"absent-{n}", 24) is None
    assert store._raw_windows == {}


async def test_a_departed_sensor_s_sums_go_with_its_last_raw_row(
    store: StateStore, clock: _Clock
) -> None:
    """Sensors that come, are averaged and leave are never averaged again."""
    for generation in range(3):
        names = [f"gone-{generation}-{n}" for n in range(30)]
        await _insert(store, [_reading(n, 1.0, clock.ms, "reported") for n in names])
        for name in names:
            assert store.hooks_avg_last_hours(name, 24) == 1.0
        assert set(names) <= set(store._raw_windows)
        clock.ms += 49 * _HOUR
        await _insert(store, [_reading("stays", 2.0, clock.ms, "reported")])
        assert store.hooks_avg_last_hours("stays", 24) == 2.0
        await store.compact_history()
        assert set(store._raw_windows) == {"stays"}
    assert store.hooks_avg_last_hours("stays", 24) == 2.0


def test_parts_sum_to_exactly_what_the_values_do() -> None:
    rng = random.Random(7)
    for _ in range(300):
        values = [
            rng.uniform(-1, 1) * 2.0 ** rng.randrange(-1074, 900)
            for _ in range(rng.randrange(0, 40))
        ]
        parts = exact_parts(values)
        assert sum(map(Fraction, parts)) == sum(map(Fraction, values))
        assert len(parts) <= 41
    for bad in ([math.inf], [math.nan], [math.inf, -math.inf], [1.7e308, 1.7e308]):
        with pytest.raises((ValueError, OverflowError)):
            exact_parts(bad)


def test_raw_history_is_only_ever_inserted_and_deleted_by_receipt() -> None:
    """What the kept sums rest on; a new statement here needs them reconsidered.

    It reads string literals in ``ori/`` that name ``sensor_history`` as a
    statement's target. A name put together at run time is not seen: the
    receipt migration drops and rebuilds the tables that way, at open, before
    any sum exists.
    """
    target = re.compile(
        r"\b(UPDATE|DELETE\s+FROM|(?:INSERT|REPLACE)(?:\s+OR\s+\w+)?\s+INTO)"
        r"\s+sensor_history\b(.*)",
        re.IGNORECASE | re.DOTALL,
    )
    found = []
    for path in sorted(Path(_history.__file__).parents[1].rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for verb, rest in target.findall(node.value):
                    where = " ".join(rest.split()) if "DELETE" in verb.upper() else ""
                    found.append((path.name, " ".join(verb.upper().split()), where))
    assert sorted(found) == [
        ("_history.py", "DELETE FROM", "WHERE received_at_ms < ?"),
        ("_history.py", "INSERT INTO", ""),
    ]


@pytest.mark.parametrize("hours", [24, 48])
async def test_an_in_memory_store_answers_by_the_query(
    hours: int, clock: _Clock
) -> None:
    store = StateStore(":memory:")
    await store.open()
    try:
        await _insert(store, [_reading("a", 4.0, clock.ms, "reported")])
        assert await store.avg_last_hours("a", hours) == 4.0
        assert store._raw_windows == {}
    finally:
        await store.close()
