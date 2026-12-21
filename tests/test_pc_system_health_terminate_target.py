# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The shipped Tier C termination trigger proposes only a process that exists.

`pc-system-health` raises `terminate_process` for operator approval only when
the executor's own resolver names one process target; a sleep-blocking reading
without one raises the Tier A notice alone.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.network.event_bus import EventBus
from ori.network.events import OriEvent, SensorReading
from ori.reasoning.action_registry import ACTION_REGISTRY
from ori.reasoning.dispatch_coordinator import DispatchCoordinator
from ori.reasoning.elevator import IntelligenceElevator
from ori.skills.loader import SkillLoader
from ori.utils.time_utils import now_ms
from tests.waiting import quiesce


async def _dispatched_for(
    metadata: dict[str, Any], value: float, context: dict[str, Any] | None = None
) -> list[tuple[str, str]]:
    """What the shipped skill dispatches for one sleep-blocking reading."""
    skill = next(
        s for s in SkillLoader().load_all("skills") if s.name == "pc-system-health"
    )
    dispatched: list[tuple[str, str]] = []

    async def record(**kwargs: object) -> None:
        dispatched.append((str(kwargs["action"]), str(kwargs["tier"])))

    dispatcher = AsyncMock()
    dispatcher.dispatch.side_effect = record
    dispatcher._executors = dict.fromkeys(ACTION_REGISTRY, object())
    coordinator = DispatchCoordinator(
        elevator=IntelligenceElevator(), dispatcher=dispatcher, state_store=None
    )
    coordinator.add_skill(skill)
    bus = EventBus()
    SkillLoader(coordinator=coordinator).register(skill, bus)

    reading = SensorReading(
        sensor_id="sleep-blockers",
        sensor_type="sleep_blocking_process",
        value=value,
        unit="count",
        timestamp=now_ms(),
        quality=1.0,
        metadata=metadata,
    )
    event = OriEvent.from_reading(reading, "bench-device")
    if context:
        event.context.update(context)
    await bus.publish(event)
    await quiesce(what="the reading's dispatch")
    return dispatched


@pytest.mark.parametrize(
    ("metadata", "value"),
    [
        pytest.param({}, 2.0, id="no-metadata"),
        pytest.param(
            {"processes": [{"pid": 1, "name": "A"}, {"pid": 2, "name": "B"}]},
            2.0,
            id="two-processes-none-recommended",
        ),
        pytest.param(
            {
                "processes": [{"pid": -1, "name": "gnome-shell"}],
                "recommended_process": {"pid": -1, "name": "gnome-shell"},
            },
            1.0,
            id="unparsed-linux-pid",
        ),
        pytest.param({"processes": [{"pid": True, "name": "A"}]}, 1.0, id="bool-pid"),
        pytest.param(
            {"processes": [{"pid": "²", "name": "A"}]}, 1.0, id="non-ascii-digit-pid"
        ),
        pytest.param(
            {"processes": [{"pid": 4242, "name": "  "}]}, 1.0, id="blank-name"
        ),
    ],
)
async def test_no_termination_is_proposed_without_a_target(
    metadata: dict[str, Any], value: float
) -> None:
    dispatched = await _dispatched_for(metadata, value)

    assert not [d for d in dispatched if d[0] == "terminate_process"], dispatched
    assert ("alert_whatsapp", "A") in dispatched, dispatched


@pytest.mark.parametrize(
    ("metadata", "value", "context"),
    [
        pytest.param(
            {"processes": [{"pid": 4242, "name": "Zoom"}]}, 1.0, None, id="one-process"
        ),
        pytest.param(
            {
                "processes": [{"pid": 1, "name": "A"}, {"pid": 2, "name": "B"}],
                "recommended_process": {"pid": 1, "name": "A"},
            },
            2.0,
            None,
            id="recommended-process",
        ),
        pytest.param(
            {"processes": [{"pid": "4242", "name": "Zoom"}]},
            1.0,
            None,
            id="digit-string-pid",
        ),
        pytest.param(
            {},
            1.0,
            {"terminate_process": {"pid": 4242, "name": "Zoom"}},
            id="context-override",
        ),
    ],
)
async def test_exactly_one_termination_is_proposed_for_a_target(
    metadata: dict[str, Any], value: float, context: dict[str, Any] | None
) -> None:
    dispatched = await _dispatched_for(metadata, value, context)

    assert [d for d in dispatched if d[0] == "terminate_process"] == [
        ("terminate_process", "C")
    ], dispatched


def test_a_non_ascii_digit_pid_resolves_to_no_target_rather_than_raising() -> None:
    """`"²".isdigit()` holds and `int("²")` raises; the resolver names no target."""
    from types import SimpleNamespace

    from ori.actions.executor_targets import process_target_from_context

    reading = SensorReading(
        sensor_id="sleep-blockers",
        sensor_type="sleep_blocking_process",
        value=1.0,
        unit="count",
        timestamp=now_ms(),
        quality=1.0,
        metadata={"processes": [{"pid": "²", "name": "A"}]},
    )
    ctx = SimpleNamespace(event=OriEvent.from_reading(reading, "bench-device"))
    assert process_target_from_context(ctx) == (None, "")
