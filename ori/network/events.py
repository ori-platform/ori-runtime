# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from ori.network.producer_time import PRODUCER_TIMES, UNKNOWN
from ori.utils.time_utils import now_ms


@dataclass
class SensorReading:
    sensor_id: str
    sensor_type: str  # 'temperature' | 'current' | 'voltage' | 'humidity' etc.
    value: float
    unit: str  # 'celsius' | 'ampere' | 'volt' | 'percent' etc.
    timestamp: int  # unix milliseconds, always UTC
    quality: float  # 0.0 to 1.0
    metadata: dict[str, Any] = field(default_factory=dict)
    raw: Optional[bytes] = None
    # What `timestamp` is, under gateway-api/v2 Producer Time; decided at ingest.
    producer_time: str = field(default=UNKNOWN, kw_only=True)

    def __post_init__(self) -> None:
        if self.producer_time not in PRODUCER_TIMES:
            raise ValueError(f"unknown producer_time {self.producer_time!r}")


@dataclass
class StoredReading(SensorReading):
    """A reading read back from the store, with the store's own receipt beside it."""

    # The store's clock at insert, never a caller's.
    received_at_ms: int = field(kw_only=True)


@dataclass
class OriEvent:
    event_id: str
    event_type: str  # 'sensor.reading' | 'device.heartbeat' | 'skill.trigger'
    device_id: str
    sensor_id: str
    timestamp: int  # unix milliseconds, always UTC
    reading: Optional[SensorReading]
    context: dict[str, Any] = field(default_factory=dict)
    source: str = ""  # 'gpio' | 'i2c' | 'serial' | 'mqtt' | 'sysfs' | 'psutil'
    fingerprint: str = ""
    # The runtime's clock when it built the event; 0 means never stamped.
    received_at_ms: int = 0
    # The last history row the store had committed when this reading was
    # admitted to it. Evaluation-time history reads rows up to it, so the
    # reading is never part of its own history. None: not admitted.
    history_frontier: Optional[int] = None

    @classmethod
    def from_reading(cls, reading: SensorReading, device_id: str) -> "OriEvent":
        return cls(
            event_id=str(uuid.uuid4()),
            event_type="sensor.reading",
            device_id=device_id,
            sensor_id=reading.sensor_id,
            timestamp=reading.timestamp,
            reading=reading,
            source=reading.metadata.get("source", ""),
            received_at_ms=now_ms(),
        )

    @classmethod
    def published_reading(
        cls, reading: SensorReading, device_id: str, *, default_source: str = ""
    ) -> "OriEvent":
        """The event a producer publishes for *reading*: typed, sourced, fingerprinted.

        Every producer builds its event here, so the shape consumers such as
        HTTP telemetry export expect is stated once. *default_source* names
        the producer when the reading carries no ``metadata["source"]``.
        """
        event = cls.from_reading(reading, device_id)
        event.event_type = f"sensor.{reading.sensor_type}"
        event.source = reading.metadata.get("source", default_source)
        event.fingerprint = compute_fingerprint(reading, device_id)
        return event


def history_as_of(event: Optional[OriEvent]) -> dict[str, int]:
    """The keyword that bounds an evaluation-time history read to *event*'s frontier."""
    frontier = getattr(event, "history_frontier", None) if event is not None else None
    if isinstance(frontier, int) and not isinstance(frontier, bool):
        return {"frontier": frontier}
    return {}


def event_received_at_ms(event: Optional[OriEvent]) -> int:
    """The runtime's own time for an event: its receipt, or now for one never stamped."""
    if event is not None and int(getattr(event, "received_at_ms", 0) or 0) > 0:
        return int(event.received_at_ms)
    return now_ms()


@dataclass
class ActionResult:
    """Returned by ActionDispatcher after every action attempt."""

    action_name: str
    tier: str  # 'A' | 'B' | 'C' | 'D'
    executed: bool
    approved: bool | None  # None for Tiers A/B/D (no approval step)
    action_taken: str  # actual action executed (may be safe_default)
    timestamp: int
    operator_response: str | None = None
    proposal_id: str | None = None
    safe_default_used: bool = False
    correlation_id: str = ""


#: reasoning-authority/v1: which tier's text a reasoning result carries.
REASONING_SOURCES = frozenset({"rule", "local_model", "gateway_model", "unavailable"})


@dataclass(slots=True)
class ReasoningResult:
    """Returned by the Intelligence Elevator after every reasoning call.

    events/v2's reasoning result: labelled text and its `reasoning_source`, and
    no action, action tier or confidence (reasoning-authority/v1). Slotted, so
    no code path can attach one.
    """

    text: str
    tier: str  # 'rule' | 'local_slm' | 'gateway'
    model: str
    tokens_used: int
    latency_ms: int
    reasoning_source: str = field(kw_only=True)
    prompt: str = ""  # LLM prompt used to produce this result; "" for rule engine
    reasoning: str = (
        ""  # fuller explanation for Tier C approval messages; falls back to text
    )
    reasoning_status: str = ""  # "complete" | "incomplete" | "skipped"
    correlation_id: str = ""

    def __post_init__(self) -> None:
        if self.reasoning_source not in REASONING_SOURCES:
            raise ValueError(f"unknown reasoning_source {self.reasoning_source!r}")


class ActionTier:
    INFORMATIONAL = "A"
    SOFT_PHYSICAL = "B"
    HARD_PHYSICAL = "C"
    SAFETY_CRITICAL = "D"


def compute_fingerprint(reading: SensorReading, device_id: str) -> str:
    """sha256(device_id + sensor_id + sensor_type + str(round(value, 1)))

    Timestamp is intentionally excluded — deduplication windows are enforced
    by :class:`~ori.network.deduplicator.EventDeduplicator` using
    ``first_seen``, avoiding edge-case leakage at bucket boundaries.
    """
    raw = (
        device_id
        + reading.sensor_id
        + reading.sensor_type
        + str(round(reading.value, 1))
    )
    return hashlib.sha256(raw.encode()).hexdigest()
