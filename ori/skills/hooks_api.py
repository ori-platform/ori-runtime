# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import copy
import math
from dataclasses import dataclass, field
from typing import Any, Optional

from ori.network.events import OriEvent, event_received_at_ms
from ori.network.producer_time import REPORTED, UNKNOWN, read_producer_time
from ori.utils.time_utils import now_ms


def history_row(r: Any) -> dict[str, Any]:
    """One stored reading as every hook history surface returns it."""
    return {
        "sensor_id": r.sensor_id,
        "sensor_type": r.sensor_type,
        "value": r.value,
        "unit": r.unit,
        "timestamp": r.timestamp,
        "quality": r.quality,
        "metadata": r.metadata,
        "received_at_ms": r.received_at_ms,
        "producer_time": read_producer_time(getattr(r, "producer_time", None)),
    }


def reported_timestamp(row: dict[str, Any]) -> int | None:
    """`last_timestamp`'s answer for a `history_row`: its time only when measured."""
    if row["producer_time"] != REPORTED:
        return None
    return HookHistoryAdapter._optional_int(row["timestamp"])


def no_reference_baseline(sensor_id: str) -> dict[str, Any]:
    """The baseline answer when the context has no reference instant."""
    return {
        "sensor_id": str(sensor_id),
        "avg_value": None,
        "sample_count": 0,
        "covered_weeks": 0,
        "usable": False,
        "reason": "no_reference_timestamp",
        "tier": "hourly",
    }


class HookHistoryAdapter:
    """Synchronous adapter to wrap StateStore for skill hooks."""

    def __init__(
        self,
        store: Any,
        *,
        reference_timestamp_ms: int | None = None,
        timezone: str = "UTC",
        frontier: int | None = None,
    ):
        self._store = store
        self._reference_timestamp_ms = reference_timestamp_ms
        self._timezone = str(timezone or "UTC")
        # Rows committed after the evaluated reading was admitted are not its
        # history, and neither is the reading's own row.
        self._as_of: dict[str, int] = {} if frontier is None else {"frontier": frontier}

    def _read(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        """Execute a stable StateStore hook-sync method."""
        if not self._store:
            return None
        method = getattr(self._store, method_name, None)
        if callable(method):
            return method(*args, **kwargs)
        return None

    @staticmethod
    def _optional_float(value: Any) -> Optional[float]:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        return float(value)

    @staticmethod
    def _optional_int(value: Any) -> Optional[int]:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return int(value)

    def avg_hours(self, sensor_id: str, hours: int) -> Optional[float]:
        if not self._store:
            return None
        return self._optional_float(
            self._read("hooks_avg_last_hours", sensor_id, hours, **self._as_of)
        )

    def avg_last_n(self, sensor_id: str, n: int) -> Optional[float]:
        if not self._store:
            return None
        return self._optional_float(
            self._read("hooks_avg_last_n", sensor_id, n, **self._as_of)
        )

    def last_value(self, sensor_id: str) -> Optional[float]:
        if not self._store:
            return None
        history = self._read("hooks_get_history", sensor_id, 1, **self._as_of) or []
        if history:
            return self._optional_float(getattr(history[0], "value", None))
        return None

    def last_timestamp(self, sensor_id: str) -> Optional[int]:
        if not self._store:
            return None
        history = self._read("hooks_get_history", sensor_id, 1, **self._as_of) or []
        if history:
            return reported_timestamp(history_row(history[0]))
        return None

    def fetch_history(self, sensor_id: str, limit: int = 1) -> list[dict[str, Any]]:
        if not self._store:
            return []
        history = self._read("hooks_get_history", sensor_id, limit, **self._as_of) or []
        return [history_row(r) for r in history]

    def same_weekday_hour_baseline(
        self,
        sensor_id: str,
        lookback_weeks: int = 8,
        min_weeks: int = 3,
    ) -> dict[str, Any]:
        if not self._store or self._reference_timestamp_ms is None:
            return no_reference_baseline(sensor_id)
        result = self._read(
            "hooks_time_of_week_baseline",
            sensor_id,
            self._reference_timestamp_ms,
            self._timezone,
            lookback_weeks,
            min_weeks,
        )
        return result if isinstance(result, dict) else {}


class HookStateAdapter:
    """Provides key-value persistence specifically isolated to the active skill."""

    def __init__(self, store: Any, skill_name: str):
        self._store = store
        self._skill_name = skill_name

    def _read(self, method_name: str, *args: Any) -> Any:
        """Execute a stable StateStore hook-sync method."""
        if not self._store:
            return None
        method = getattr(self._store, method_name, None)
        if callable(method):
            return method(*args)
        return None

    def get(self, key: str) -> Optional[str]:
        if not self._store or not self._skill_name:
            return None
        value = self._read("hooks_get_skill_state", self._skill_name, key)
        return value if isinstance(value, str) else None

    def set(self, key: str, value: str) -> None:
        if not self._store or not self._skill_name:
            return
        fn = getattr(self._store, "hooks_set_skill_state", None)
        if callable(fn):
            fn(self._skill_name, key, value)

    def set_all(self, values: dict[str, str]) -> None:
        """Write every value, or none when the store refuses."""
        if not self._store or not self._skill_name:
            return
        fn = getattr(self._store, "hooks_set_skill_states", None)
        if callable(fn):
            fn(self._skill_name, values)


class BufferedHookState:
    """A hook's skill-state writes, held until the hook's result is accepted.

    Reads see the hook's own pending writes first. ``commit`` writes them to
    the store, all or none; a hook that is skipped, times out or is abandoned
    has its writes discarded, so a reading the runtime declared skipped leaves
    no state.
    """

    def __init__(self, inner: "HookStateAdapter | BufferedHookState") -> None:
        # Never on another hook's buffer: its pending writes are not this hook's,
        # and nothing would commit it again.
        self._inner: HookStateAdapter = (
            inner._inner if isinstance(inner, BufferedHookState) else inner
        )
        self._pending: dict[str, str] = {}

    def get(self, key: str) -> Optional[str]:
        if key in self._pending:
            return self._pending[key]
        return self._inner.get(key)

    def set(self, key: str, value: str) -> None:
        self._pending[str(key)] = str(value)

    def commit(self) -> None:
        pending, self._pending = self._pending, {}
        if pending:
            self._inner.set_all(pending)


@dataclass
class HookContext:
    """Context block provided to synchronous skill hooks."""

    event: OriEvent | None
    trigger_name: str
    readings: dict[str, Any]
    history: HookHistoryAdapter
    state: HookStateAdapter | BufferedHookState
    # The reading's `timestamp` when the event carries one; `producer_time`
    # says whether it is a measurement, an arrival, or of unstated basis.
    timestamp: int
    config: dict[str, Any] = field(default_factory=dict)
    derived: dict[str, Any] = field(default_factory=dict)
    # The runtime's clock when it received the event: the honest "now" for a
    # persistence window or a staleness check, which a device clock is not.
    received_at_ms: int = 0
    producer_time: str = UNKNOWN

    @property
    def reading(self) -> Any:
        """Convenience accessor for hook compatibility."""
        if self.event is None:
            return None
        return self.event.reading

    @classmethod
    def build(
        cls,
        event: OriEvent,
        store: Any,
        skill_name: str,
        skill_config: dict[str, Any] | None = None,
    ) -> "HookContext":
        """A hook's context, over copies of *event* and *skill_config*.

        Nothing a hook changes reaches the runtime's event or configuration:
        only its `derived` values and its returned text are read back.
        """
        event = copy.deepcopy(event)
        skill_config = copy.deepcopy(skill_config)
        readings = {}
        event_context = (
            event.context if event and isinstance(event.context, dict) else {}
        )
        tz_name = (
            str(event_context.get("device_timezone") or "").strip()
            or str((skill_config or {}).get("timezone") or "").strip()
            or "UTC"
        )
        reading = event.reading if event else None
        timestamp = event.timestamp if event else now_ms()
        producer_time = UNKNOWN
        if reading is not None:
            timestamp = reading.timestamp
            producer_time = read_producer_time(getattr(reading, "producer_time", None))
            readings[reading.sensor_id] = reading.value
            # Also spread meta into readings for easy trigger addressing
            if isinstance(reading.metadata, dict):
                readings.update(reading.metadata)

        return cls(
            event=event,
            trigger_name="",
            readings=readings,
            history=HookHistoryAdapter(
                store,
                reference_timestamp_ms=timestamp if event else None,
                timezone=tz_name,
                frontier=event.history_frontier if event else None,
            ),
            state=HookStateAdapter(store, skill_name),
            timestamp=timestamp,
            config=skill_config if isinstance(skill_config, dict) else {},
            received_at_ms=event_received_at_ms(event),
            producer_time=producer_time,
        )
