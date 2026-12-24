# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""One sensor's raw history, summed by receipt slot, so an average reads few rows.

A window over the last hours is an average of rows that almost never change:
each reading adds one and compaction takes the oldest. :class:`RawWindow` keeps
an exact sum per five-minute slot in memory and reads the store only for rows it
has not counted and for slots a bound cuts through. It is derived from the store
alone, checked against it on every read, and lost with the process.

Its answer is the present rows' answer because of three facts about
``sensor_history``, which ``tests/test_history_average_cost.py`` holds:

- ids are assigned in commit order and never reused, so the rows it has not
  counted are exactly those with a greater id;
- a row is never updated;
- rows are deleted only as every row received before some instant, so while the
  earliest-received row it counted is still stored, all of them are.
"""

from __future__ import annotations

import math
import sqlite3
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

#: Width of a slot of receipts, and of the ages its rows are grouped by.
SLOT_MS = 300_000

#: SQLite's greatest integer.
_INT_MAX = 2**63 - 1
#: Rows held at once while counting.
_BATCH_ROWS = 4096

#: received_at_ms, timestamp, id, value.
_Row = tuple[int, int, int, float]


def exact_parts(values: Iterable[float]) -> tuple[float, ...]:
    """A few floats whose exact sum is the exact sum of *values*.

    ``math.fsum`` rounds the exact sum once, so subtracting each answer and
    summing again leaves exactly what the rounding dropped, down to nothing.
    Sums of parts are therefore the same whichever way rows were grouped.
    """
    rest = list(values)
    parts: list[float] = []
    while total := math.fsum(rest):
        if not math.isfinite(total):
            raise ValueError("values with no finite exact sum")
        parts.append(total)
        rest.append(-total)
    return tuple(parts)


@dataclass(slots=True)
class _Cell:
    """Rows of one slot whose measured age falls in one five-minute group."""

    parts: tuple[float, ...]
    count: int
    # The older of receipt and measurement: what a window's start is held to.
    oldest: int
    newest: int
    first_receipt: int
    last_receipt: int
    first_id: int
    last_id: int


@dataclass(slots=True)
class _Slot:
    """The rows received in one slot, and the one compaction would take first."""

    anchor_receipt: int
    anchor_id: int
    cells: dict[int, _Cell] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WindowBounds:
    """A row is inside when received and measured at or after *start_ms*,
    received by *end_ms*, and inserted at or before *frontier* when given."""

    start_ms: float
    end_ms: int
    frontier: int | None = None

    @property
    def last_id(self) -> int:
        return _INT_MAX if self.frontier is None else self.frontier

    def holds(self, row: _Row) -> bool:
        received, measured, row_id, _value = row
        return (
            self.start_ms <= received <= self.end_ms
            and measured >= self.start_ms
            and row_id <= self.last_id
        )


class RawWindow:
    """Exact per-slot sums of one sensor's raw rows.

    Counted: every row stored with a receipt at or after ``_floor`` and an id at
    or below ``_top``. The caller holds ``lock`` from before its read
    transaction starts until it ends, so no caller brings an older snapshot
    than the one the sums were last checked against. A read that fails leaves
    nothing counted, so the next one starts afresh.
    """

    def __init__(self, sensor_id: str) -> None:
        self.lock = threading.Lock()
        self.sensor_id = sensor_id
        self._forget()

    def _forget(self) -> None:
        self._slots: dict[int, _Slot] = {}
        self._floor: int | None = None
        self._top = 0

    @property
    def empty(self) -> bool:
        """Whether no stored row is counted, so nothing is worth keeping."""
        return not self._slots

    def total(
        self, conn: sqlite3.Connection, bounds: WindowBounds
    ) -> tuple[list[float], int]:
        """Floats summing exactly to the window's values, and how many rows.

        Raises ValueError or OverflowError for values with no finite exact sum.
        """
        try:
            self._drop_deleted(conn)
            self._count_new(conn, bounds)
        except BaseException:
            self._forget()
            raise
        parts: list[float] = []
        count = 0
        start, end, last_id = bounds.start_ms, bounds.end_ms, bounds.last_id
        for index, slot in self._slots.items():
            whole: list[_Cell] = []
            for cell in slot.cells.values():
                if (
                    cell.newest < start
                    or cell.first_receipt > end
                    or cell.first_id > last_id
                ):
                    continue
                if (
                    cell.oldest < start
                    or cell.last_receipt > end
                    or cell.last_id > last_id
                ):
                    break  # a bound cuts through this cell: read its slot's rows
                whole.append(cell)
            else:
                for cell in whole:
                    parts += cell.parts
                    count += cell.count
                continue
            values = [r[3] for r in self._stored(conn, index) if bounds.holds(r)]
            parts += values
            count += len(values)
        return parts, count

    def _drop_deleted(self, conn: sqlite3.Connection) -> None:
        """Recount from the earliest slot until one's earliest row is still stored."""
        for index in sorted(self._slots):
            if self._query(
                conn,
                "SELECT 1 FROM sensor_history WHERE id = ?",
                (self._slots[index].anchor_id,),
            ):
                return
            del self._slots[index]
            self._add(self._stored(conn, index))

    def _count_new(self, conn: sqlite3.Connection, bounds: WindowBounds) -> None:
        ((top,),) = self._query(
            conn,
            "SELECT MAX(id) FROM sensor_history WHERE sensor_id = ? AND id <= ?",
            (self.sensor_id, bounds.last_id),
        )
        if top is not None and top > self._top:
            if self._floor is not None:
                # A unary plus keeps SQLite off the index on that column: here
                # the ids bound the few new rows, below the receipts do.
                self._read(
                    conn,
                    "id > ? AND id <= ? AND +received_at_ms >= ?",
                    (self._top, top, self._floor),
                )
            self._top = top
        # No receipt is below 1, so an earlier start needs no earlier slot.
        floor = int(max(bounds.start_ms, 0)) // SLOT_MS * SLOT_MS
        counted_from = _INT_MAX if self._floor is None else self._floor
        if self._top and floor < counted_from:
            self._read(
                conn,
                "received_at_ms >= ? AND received_at_ms < ? AND +id <= ?",
                (floor, counted_from, self._top),
            )
            self._floor = floor

    def _read(
        self, conn: sqlite3.Connection, where: str, params: tuple[int, ...]
    ) -> None:
        """Count the sensor's rows matching *where*, a bounded batch at a time."""
        cursor = conn.cursor()
        cursor.row_factory = None
        cursor.execute(
            "SELECT received_at_ms, timestamp, id, value FROM sensor_history "
            f"WHERE sensor_id = ? AND {where}",
            (self.sensor_id, *params),
        )
        while rows := cursor.fetchmany(_BATCH_ROWS):
            self._add(rows)

    def _add(self, rows: Sequence[_Row]) -> None:
        grouped: dict[tuple[int, int], list[_Row]] = {}
        for row in rows:
            received, measured = row[0], row[1]
            older = received if received < measured else measured
            grouped.setdefault((received // SLOT_MS, older // SLOT_MS), []).append(row)
        for (index, age), group in grouped.items():
            self._merge(index, age, group)

    def _merge(self, index: int, age: int, rows: list[_Row]) -> None:
        receipts, measured, ids, values = zip(*rows, strict=True)
        older = [min(pair) for pair in zip(receipts, measured, strict=True)]
        anchor_receipt, anchor_id = min(zip(receipts, ids, strict=True))
        slot = self._slots.setdefault(index, _Slot(anchor_receipt, anchor_id))
        if anchor_receipt < slot.anchor_receipt:
            slot.anchor_receipt, slot.anchor_id = anchor_receipt, anchor_id
        cell = _Cell(
            exact_parts(values),
            len(rows),
            min(older),
            max(older),
            min(receipts),
            max(receipts),
            min(ids),
            max(ids),
        )
        held = slot.cells.get(age)
        if held is not None:
            cell = _Cell(
                exact_parts(held.parts + cell.parts),
                held.count + cell.count,
                min(held.oldest, cell.oldest),
                max(held.newest, cell.newest),
                min(held.first_receipt, cell.first_receipt),
                max(held.last_receipt, cell.last_receipt),
                min(held.first_id, cell.first_id),
                max(held.last_id, cell.last_id),
            )
        slot.cells[age] = cell

    def _stored(self, conn: sqlite3.Connection, index: int) -> list[_Row]:
        """The counted rows of one slot, as the store holds them now."""
        start = index * SLOT_MS
        return self._query(
            conn,
            """
            SELECT received_at_ms, timestamp, id, value FROM sensor_history
            WHERE sensor_id = ? AND received_at_ms BETWEEN ? AND ? AND +id <= ?
            """,
            (self.sensor_id, start, start + SLOT_MS - 1, self._top),
        )

    @staticmethod
    def _query(
        conn: sqlite3.Connection, sql: str, params: tuple[object, ...]
    ) -> list[Any]:
        cursor = conn.cursor()
        cursor.row_factory = None  # plain tuples: a Row per reading costs more
        return cursor.execute(sql, params).fetchall()
