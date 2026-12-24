# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The registry's retry loop: what must not end it, and what it must not repeat."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest

from ori.safety import registry as registry_module
from ori.safety.registry import SafetyRegistry
from ori.safety.trip_state import CommandSequenceError
from ori.state.store import StateStore, TripJournal
from tests.safety.test_registry import (
    FIRST,
    RATIFIED,
    SENSOR,
    FakeClock,
    FakeCommander,
    build,
    zone,
)
from tests.waiting import settle, wait_until


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


@contextlib.asynccontextmanager
async def retrying(
    registry: SafetyRegistry, monkeypatch: pytest.MonkeyPatch
) -> AsyncGenerator[asyncio.Task[None], None]:
    """The real retry loop with no backoff; it must still be running at the end."""
    monkeypatch.setattr(registry_module, "RETRY_BACKOFF_BASE_S", 0.0)
    monkeypatch.setattr(registry_module, "RETRY_BACKOFF_CAP_S", 0.0)
    shutdown = asyncio.Event()
    loop = asyncio.create_task(registry.run_retry_loop(shutdown))
    try:
        yield loop
        assert not loop.done()
    finally:
        shutdown.set()
        await settle([loop], what="the retry loop to end")
    assert loop.exception() is None


async def test_the_retry_loop_never_takes_a_trip_from_its_own_attempt(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The loop passes at every point of each attempt."""
    zones = [zone(f"zone-{n}") for n in range(25)]
    registry, commander = build(store, *zones)
    await registry.start()
    async with retrying(registry, monkeypatch):
        for z in zones:
            [decision] = await registry.observe_reading(
                z.sensor_id, 25.0, "ampere", 1.0
            )
            assert decision.driver_accepted is True
    assert commander.outcome_calls == [
        (z.zone_id, "open_protected_circuit") for z in zones
    ]
    for z in zones:
        _, entries = await TripJournal(store).load(z.zone_id, FIRST[1])
        assert [next(iter(e)) for e in entries] == ["intent", "record"]


async def test_a_raising_sink_ends_neither_the_retry_loop_nor_another_notice(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    told: list[str] = []

    class Raising:
        async def send(
            self, *, kind: str, zone_id: str, profile_id: str, message: str
        ) -> bool:
            told.append(zone_id)
            raise RuntimeError("sink defect")

    commander, clock = FakeCommander(), FakeClock()
    commander.accept = False
    registry = SafetyRegistry(
        RATIFIED,
        (zone("a"), zone("b")),
        TripJournal(store),
        commander,
        binding_seq=4,
        alert_sink=Raising(),
        clock=clock,
    )
    await registry.start()
    await registry.observe_reading("a-current", 25.0, "ampere", 1.0)
    clock.now += 60_001
    commander.accept = True
    async with retrying(registry, monkeypatch):
        await wait_until(lambda: len(commander.outcome_calls) == 2, what="the retry")
    assert sorted(told) == ["a", "b"]


async def test_a_failing_retry_step_ends_no_other_step(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry, commander = build(store)
    await registry.start()
    commander.accept = False
    await registry.observe_reading(SENSOR, 25.0, "ampere", 1.0)
    recovered = asyncio.Event()

    async def watch() -> None:
        raise RuntimeError("watch defect")

    async def recover() -> int:
        recovered.set()
        raise RuntimeError("recovery defect")

    monkeypatch.setattr(registry, "watch_measurement_loss", watch)
    monkeypatch.setattr(registry, "retry_records_once", recover)
    commander.accept = True
    async with retrying(registry, monkeypatch):
        await wait_until(lambda: len(commander.outcome_calls) == 2, what="the retry")
        await wait_until(recovered.is_set, what="the recovery step")


async def test_a_retry_that_cannot_begin_stops_no_other_pairs_retry(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry, commander = build(store, zone("a"), zone("b"))
    await registry.start()
    commander.accept = False
    for name in ("a", "b"):
        await registry.observe_reading(f"{name}-current", 25.0, "ampere", 1.0)

    def broken() -> None:
        raise RuntimeError("lease defect")

    pairs = list(registry._machines)
    monkeypatch.setattr(registry._machines[pairs[0]], "begin_driver_attempt", broken)
    commander.accept = True
    async with retrying(registry, monkeypatch):
        await wait_until(lambda: len(commander.outcome_calls) == 3, what="the retry")
    assert registry._machines[pairs[1]].command_status == "command_issued"


async def test_the_retry_loop_ends_when_it_is_cancelled(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry, _ = build(store)
    await registry.start()
    entered, release, shutdown = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def held() -> None:
        entered.set()
        await release.wait()

    monkeypatch.setattr(registry, "watch_measurement_loss", held)
    loop = asyncio.create_task(registry.run_retry_loop(shutdown))
    await wait_until(entered.is_set, what="the loss watch")
    loop.cancel()
    release.set()
    shutdown.set()
    await settle([loop], what="the retry loop to end")
    assert loop.cancelled()


async def _cancelled(observing: asyncio.Task[Any]) -> None:
    observing.cancel()
    await settle([observing], what="the observation to end")
    assert observing.cancelled()


@pytest.mark.parametrize(
    "early_exit",
    [
        "cancelled before the attempt begins",
        "cancelled while the intent is appended",
        "cancelled while the driver is asked",
        "the driver raises",
        "the driver is cancelled",
        "the append cannot start",
    ],
)
async def test_an_attempt_that_ends_early_is_retried(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, early_exit: str
) -> None:
    """Whatever ends the first attempt, the loop commands the trip once more."""
    registry, commander = build(store)
    await registry.start()
    append = registry._journal.append_intent
    command = commander.command_outcome
    asked, held = asyncio.Event(), asyncio.Event()

    async def slow_append(*pair: str, **intent: Any) -> None:  # noqa: ANN401
        await held.wait()
        await append(*pair, **intent)

    def no_append(*_pair: str, **_intent: object) -> None:
        monkeypatch.setattr(registry._journal, "append_intent", append)
        raise RuntimeError("journal defect")

    async def once(_zone: str, _outcome: str) -> bool:
        monkeypatch.setattr(commander, "command_outcome", command)
        asked.set()
        if early_exit == "the driver raises":
            raise RuntimeError("driver defect")
        if early_exit == "the driver is cancelled":
            raise asyncio.CancelledError
        await held.wait()
        return True

    if early_exit == "the append cannot start":
        monkeypatch.setattr(registry._journal, "append_intent", no_append)
    elif "driver" in early_exit:
        monkeypatch.setattr(commander, "command_outcome", once)
    else:
        monkeypatch.setattr(registry._journal, "append_intent", slow_append)
    observing = asyncio.create_task(
        registry.observe_reading(SENSOR, 25.0, "ampere", 1.0)
    )
    if early_exit == "cancelled while the driver is asked":
        await wait_until(asked.is_set, what="the driver call")
        await _cancelled(observing)
    elif early_exit.startswith("cancelled"):
        # One turn judges the reading; the attempt's own task runs on the next.
        turns = 1 if early_exit.endswith("begins") else 3
        for _ in range(turns):
            await asyncio.sleep(0)
        assert registry._machines[FIRST].state == "tripped"
        await _cancelled(observing)
    else:
        await settle([observing], what="the observation to end")
    held.set()
    assert commander.outcome_calls == []
    async with retrying(registry, monkeypatch):
        await wait_until(
            lambda: registry._machines[FIRST].command_status == "command_issued",
            what="the retry",
        )
    assert commander.outcome_calls == [("main-distribution", "open_protected_circuit")]


async def test_an_answer_that_follows_a_reset_leaves_no_record(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record after the clear would bring the reset pair back tripped."""
    registry, commander = build(store)
    await registry.start()
    asked, answer = asyncio.Event(), asyncio.Event()

    async def slow(_zone: str, _outcome: str) -> bool:
        asked.set()
        await answer.wait()
        return True

    monkeypatch.setattr(commander, "command_outcome", slow)
    observing = asyncio.create_task(
        registry.observe_reading(SENSOR, 25.0, "ampere", 1.0)
    )
    await wait_until(asked.is_set, what="the driver call")
    await registry.observe_reading(SENSOR, 5.0, "ampere", 1.0)
    machine = registry._machines[FIRST]
    assert machine.reset().refusal is None
    await registry._journal.append_clear(*FIRST, created_at_ms=2)
    answer.set()
    await settle([observing], what="the observation to end")
    assert isinstance(observing.exception(), CommandSequenceError)
    durable, entries = await TripJournal(store).load(*FIRST)
    assert [next(iter(e)) for e in entries][-1] == "clear"
    assert durable != "tripped"
    assert not machine._driver_attempt_in_flight


async def test_a_record_leaves_the_marker_of_a_later_intent(store: StateStore) -> None:
    registry, _ = build(store)
    await registry.start()
    await registry.observe_reading(SENSOR, 25.0, "ampere", 1.0)
    landed: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    landed.set_result(None)
    later: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    registry._unsettled_intents[FIRST] = later
    await registry._persist_record(FIRST, registry._machines[FIRST], after=landed)
    assert registry._unsettled_intents[FIRST] is later
    later.set_result(None)
