# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Signed node telemetry reaches the safety registry before anything else.

safety-profile/v2 *Source classes* and *Bridged readings*, driven from the bytes
a broker delivers. Nothing here ran on a node or a Pi.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ori.network.events import SensorReading
from ori.runtime import OriRuntime
from ori.state.store import StateStore
from tests.safety.node_site import NODE, OVER, PAIR, SAFE, ZONE, NodeSite, signed
from tests.waiting import wait_until

OPENED = [(ZONE, "open_protected_circuit")]


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def test_a_node_reading_trips_its_zone_before_it_is_published(
    store: StateStore,
) -> None:
    site = await NodeSite(store).start()
    await site.read(("ch0", SAFE))
    assert site.commander.outcome_calls == []
    await site.read(("ch0", OVER))
    assert site.commander.outcome_calls == OPENED
    assert site.published == [
        (f"{NODE}:ch0", SAFE, "inactive"),
        (f"{NODE}:ch0", OVER, "tripped"),
    ]


async def test_every_reading_of_an_envelope_is_judged_before_any_is_published(
    store: StateStore,
) -> None:
    site = await NodeSite(store).start()
    await site.read(("ch1", 230.0), ("bridged", SAFE), ("ch0", OVER))
    assert site.commander.outcome_calls == OPENED
    assert [state for _, _, state in site.published] == ["tripped"] * 3


def _tampered(site: NodeSite) -> bytes:
    message = json.loads(signed(site.envelope(("ch0", SAFE))))
    message["envelope"]["readings"][0]["value"] = OVER
    return json.dumps(message).encode()


def _with_reading(**over: object) -> Callable[[NodeSite], bytes]:
    def build(site: NodeSite) -> bytes:
        envelope = site.envelope(("ch0", OVER))
        envelope["readings"][0].update(over)
        return signed(envelope)

    return build


def _not_finite(token: str) -> Callable[[NodeSite], bytes]:
    return lambda site: signed(site.envelope(("ch0", OVER))).replace(
        str(OVER).encode(), token.encode()
    )


def _over(**members: object) -> Callable[[NodeSite], bytes]:
    return lambda site: signed(site.envelope(("ch0", OVER), **members))


def _numbered(step: int) -> Callable[[NodeSite], bytes]:
    return lambda site: signed(site.envelope(("ch0", OVER), seq=site.seq + step))


#: Each hostile payload, and the reason it must be refused for.
REFUSED: dict[str, tuple[str, Callable[[NodeSite], bytes]]] = {
    "altered after signing": ("signature_verification_failed", _tampered),
    "signed by another key": (
        "signature_verification_failed",
        lambda site: signed(site.envelope(("ch0", OVER)), bytes([0x55]) * 32),
    ),
    "unsigned": (
        "does not carry exactly one",
        lambda site: json.dumps({"envelope": site.envelope(("ch0", OVER))}).encode(),
    ),
    "at the mark": ("sequence_replay", _numbered(0)),
    "behind the mark": ("sequence_replay", _numbered(-1)),
    "an earlier boot": ("boot_rollback", _over(boot_id=40)),
    "uptime gone back": ("uptime_regression", _over(device_uptime_ms=1)),
    "another device's id": ("anchor_missing", _over(device_id="ori-fw-other")),
    "another manifest": (
        "capability_hash_mismatch",
        _over(capability_hash="sha256:" + "0" * 64),
    ),
    "an undeclared unit": (
        "does not match the accepted manifest channel",
        _with_reading(unit="volt"),
    ),
    "an undeclared channel": ("unsupported_channel", _with_reading(channel="ch9")),
    "a boolean value": ("value not numeric", _with_reading(value=True)),
    "a string value": ("value not numeric", _with_reading(value="25.0")),
    "a quality above one": ("quality out of range", _with_reading(quality=2.0)),
    "NaN": ("non-finite number", _not_finite("NaN")),
    "Infinity": ("non-finite number", _not_finite("Infinity")),
    "an overflowing literal": ("non-finite number", _not_finite("1e999")),
    "not JSON": ("ignoring non-JSON payload", lambda site: b"\xff\x00{"),
}


@pytest.mark.parametrize(("reason", "build"), REFUSED.values(), ids=REFUSED.keys())
async def test_a_refused_envelope_never_reaches_the_registry(
    store: StateStore,
    reason: str,
    build: Callable[[NodeSite], bytes],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Over the trip point in every case, so an evaluation would be a trip."""
    site = await NodeSite(store).start()
    # A first envelope, on the other channel, sets the mark and the uptime.
    await site.read(("ch1", 230.0))
    site.published.clear()
    with caplog.at_level("DEBUG"):
        await site.deliver(build(site))
    assert reason in caplog.text
    assert site.commander.outcome_calls == []
    assert site.pair["state"] == "inactive"
    assert site.pair["last_credible_at_ms"] is None
    assert site.sink.notices == []
    assert site.published == []
    # The refusal is of that message, not of the node.
    await site.read(("ch0", OVER))
    assert site.commander.outcome_calls == OPENED


async def test_a_replayed_reading_refreshes_nothing(store: StateStore) -> None:
    """A replayed safe reading would hide a silent sensor."""
    site = await NodeSite(store).start()
    payload = signed(site.envelope(("ch0", SAFE)))
    await site.deliver(payload)
    seen = site.pair["last_credible_at_ms"]
    site.clock.now += 60_001
    await site.deliver(payload)
    await site.registry.watch_measurement_loss()
    assert site.pair["last_credible_at_ms"] == seen
    assert site.entry["measurement_degraded"] is True


async def test_a_revoked_node_is_not_evaluated(store: StateStore) -> None:
    site = await NodeSite(store).start()
    assert await site.gate.revoke_device(NODE, actor="op", reason="lost")
    await site.read(("ch0", OVER))
    assert site.commander.outcome_calls == []
    assert site.published == []


async def test_a_restarted_node_is_evaluated_and_its_earlier_boot_is_not(
    store: StateStore,
) -> None:
    site = await NodeSite(store).start()
    await site.read(("ch0", SAFE))
    buffered = signed(site.envelope(("ch0", OVER)))
    site.boot_id += 1
    await site.read(("ch0", SAFE), device_uptime_ms=5)
    assert site.entry["measurement_degraded"] is False
    await site.deliver(buffered)
    assert site.commander.outcome_calls == []
    await site.read(("ch0", OVER), device_uptime_ms=6)
    assert site.commander.outcome_calls == OPENED


async def test_a_bridged_channel_is_never_evaluated(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever the binding names: the zone reads as unmeasured, is told so once
    the loss bound passes, and never trips. Skills still see the reading."""
    seen: list[str] = []
    site = await NodeSite(store, channel="bridged").start()
    evaluate = site.subscriber._evaluate_safety

    async def spy(
        reading: SensorReading, start: int | None, commanded: Callable[[], None]
    ) -> None:
        seen.append(reading.sensor_id)
        await evaluate(reading, start, commanded)

    monkeypatch.setattr(site.subscriber, "_evaluate_safety", spy)
    await site.read(("bridged", OVER), ("ch0", OVER))
    assert seen == [f"{NODE}:ch0"]
    assert site.commander.outcome_calls == []
    assert {sensor for sensor, _, _ in site.published} == {
        f"{NODE}:bridged",
        f"{NODE}:ch0",
    }
    assert site.entry["measurement_degraded"] is True
    assert site.entry["protection_claim"] == "unprotected"
    site.clock.now += 60_001
    await site.registry.watch_measurement_loss()
    assert site.sink.notices == [("measurement_loss", ZONE)]


async def test_a_channel_in_another_unit_than_its_zone_is_rejected_input(
    store: StateStore,
) -> None:
    site = await NodeSite(store, channel="ch1").start()
    await site.read(("ch1", 230.0))
    assert site.commander.outcome_calls == []
    assert site.entry["last_rejected_reason"] == "unit_mismatch"
    assert site.sink.notices == [("rejected_input", ZONE)]
    assert [sensor for sensor, _, _ in site.published] == [f"{NODE}:ch1"]


async def test_a_store_locked_after_acceptance_stops_no_trip(
    store: StateStore,
) -> None:
    """The circuit is commanded, and the reading published, while the store is
    still held."""
    site = await NodeSite(store).start()
    holder = sqlite3.connect(store._db_path, isolation_level=None)
    advance = store.advance_firmware_freshness

    async def advance_then_lock(device_id: str, **message: Any) -> bool:  # noqa: ANN401
        accepted = await advance(device_id, **message)
        holder.execute("BEGIN EXCLUSIVE")
        return accepted

    store.advance_firmware_freshness = advance_then_lock  # type: ignore[method-assign]
    try:
        site.send(signed(site.envelope(("ch0", OVER))))
        await wait_until(
            lambda: site.commander.outcome_calls == OPENED, what="the trip command"
        )
        await wait_until(lambda: site.published, what="the reading's publication")
        assert holder.in_transaction
        assert site.subscriber._jobs.taken == 1
    finally:
        holder.close()
    await _ended(site)


def _values(site: NodeSite, channel: str = "ch0") -> list[float]:
    return [v for sensor, v, _ in site.published if sensor == f"{NODE}:{channel}"]


async def _ended(site: NodeSite) -> None:
    await wait_until(
        lambda: site.subscriber._jobs.taken == 0, what="every payload's job to end"
    )


async def _stored(site: NodeSite, count: int) -> list[float]:
    """The channel's history, newest first, once it holds `count` rows."""

    async def full() -> bool:
        return len(await site.store.get_history(f"{NODE}:ch0")) >= count

    await wait_until(full, what="the history rows")
    return [row.value for row in await site.store.get_history(f"{NODE}:ch0")]


async def test_a_slow_notice_delays_no_reading_and_reorders_none(
    store: StateStore,
) -> None:
    """The rejected reading comes first in the envelope and its notice hangs."""
    site = await NodeSite(store).start()
    site.sink.answer = asyncio.Event()
    site.send(signed(site.envelope(("ch0", -1.0), ("ch1", 230.0))))
    for value in (SAFE, SAFE + 1, OVER):
        site.send(signed(site.envelope(("ch0", value))))
    await wait_until(
        lambda: len(site.published) == 5, what="every reading's publication"
    )
    assert site.sink.notices == [("rejected_input", ZONE)]
    await wait_until(
        lambda: site.subscriber._jobs.taken == 1, what="every job but the notice's"
    )
    assert _values(site) == [-1.0, SAFE, SAFE + 1, OVER]
    assert _values(site, "ch1") == [230.0]
    assert await _stored(site, 4) == [OVER, SAFE + 1, SAFE, -1.0]
    assert site.commander.outcome_calls == OPENED
    site.sink.answer.set()
    await _ended(site)


async def test_a_slow_command_leaves_history_and_the_pair_on_the_latest_reading(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the tripping reading's own publication waits for the driver."""
    site = await NodeSite(store).start()
    answer = asyncio.Event()
    command = site.commander.command_outcome

    async def slow(zone_id: str, outcome: str) -> bool:
        await answer.wait()
        return await command(zone_id, outcome)

    monkeypatch.setattr(site.commander, "command_outcome", slow)
    site.send(signed(site.envelope(("ch0", OVER), ("ch1", 230.0))))
    named = site.envelope(("ch0", SAFE), v=2, liveness_nonce=site.nonce())
    site.send(signed(named))
    await wait_until(lambda: _values(site) == [SAFE], what="the newer publication")
    assert _values(site, "ch1") == [230.0]
    assert await _stored(site, 2) == [SAFE, OVER]
    assert site.registry._machines[PAIR]._condition_active is False
    answer.set()
    await _ended(site)
    assert _values(site) == [SAFE, OVER]
    assert site.commander.outcome_calls == OPENED


async def test_one_envelopes_readings_of_a_channel_are_published_in_order(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The later one waits behind the trip; another channel does not, and the
    later one is judged without waiting."""
    site = await NodeSite(store).start()
    answer = asyncio.Event()
    command = site.commander.command_outcome

    async def slow(zone_id: str, outcome: str) -> bool:
        await answer.wait()
        return await command(zone_id, outcome)

    monkeypatch.setattr(site.commander, "command_outcome", slow)
    named = site.envelope(
        ("ch0", OVER), ("ch0", SAFE), ("ch1", 230.0), v=2, liveness_nonce=site.nonce()
    )
    site.send(signed(named))
    await wait_until(lambda: site.published, what="the other channel's publication")
    assert await _stored(site, 2) == [SAFE, OVER]
    assert site.registry._machines[PAIR]._condition_active is False
    assert _values(site) == []
    answer.set()
    await _ended(site)
    assert _values(site) == [OVER, SAFE]
    assert site.commander.outcome_calls == OPENED


async def test_publication_waits_for_no_trip_record(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = await NodeSite(store).start()
    written = asyncio.Event()
    append = site.registry._journal.append_record

    async def slow(*pair: str, **record: Any) -> None:  # noqa: ANN401
        await written.wait()
        await append(*pair, **record)

    monkeypatch.setattr(site.registry._journal, "append_record", slow)
    site.send(signed(site.envelope(("ch0", OVER))))
    await wait_until(lambda: site.published, what="the publication")
    assert site.commander.outcome_calls == OPENED
    assert site.subscriber._jobs.taken == 1
    written.set()
    await _ended(site)
    assert site.pair["record"] == "committed"


def _hold_first_device_read(site: NodeSite) -> asyncio.Event:
    """Hold the first envelope's device read, so any later one could pass it."""
    release = asyncio.Event()
    read = site.store.get_firmware_device
    calls = 0

    async def held(device_id: str) -> dict[str, Any] | None:
        nonlocal calls
        calls += 1
        mine = calls
        row = await read(device_id)
        if mine == 1:
            await release.wait()
        return row

    site.store.get_firmware_device = held  # type: ignore[method-assign]
    return release


async def _settle_reads(site: NodeSite) -> None:
    """Until a later message has passed the held one, or had ample time to."""
    for _ in range(50):
        with sqlite3.connect(site.store._db_path) as conn:
            [mark] = conn.execute(
                "SELECT last_seq FROM firmware_device_registry"
            ).fetchone()
        conn.close()
        if mark:
            return
        await asyncio.sleep(0.005)


@pytest.mark.parametrize("first", ["envelope", "fault"])
async def test_a_message_is_never_overtaken_by_the_next(
    store: StateStore, first: str, caplog: pytest.LogCaptureFixture
) -> None:
    site = await NodeSite(store).start()
    release = _hold_first_device_read(site)
    if first == "fault":
        site.send(site.fault())
        site.send(signed(site.envelope(("ch0", OVER))))
    else:
        site.send(signed(site.envelope(("ch0", OVER))))
        site.send(site.fault())
    await _settle_reads(site)
    release.set()
    await _ended(site)
    assert "rejected" not in caplog.text
    assert "firmware fault accepted" in caplog.text
    assert site.commander.outcome_calls == OPENED


@pytest.mark.parametrize("second", [("ch1", 230.0), ("ch0", SAFE)])
async def test_a_burst_loses_no_trip(
    tmp_path: Path, second: tuple[str, float], caplog: pytest.LogCaptureFixture
) -> None:
    for run in range(25):
        store = StateStore(db_path=str(tmp_path / f"state-{run}.db"))
        await store.open()
        try:
            site = await NodeSite(store).start()
            site.send(signed(site.envelope(("ch0", OVER))))
            named = site.envelope(second, v=2, liveness_nonce=site.nonce())
            site.send(signed(named))
            await _ended(site)
            assert site.commander.outcome_calls == OPENED, run
            assert len(site.published) == 2
            if second == ("ch0", SAFE):
                assert await _stored(site, 2) == [SAFE, OVER]
                assert site.registry._machines[PAIR]._condition_active is False
        finally:
            await store.close()
    assert "sequence_replay" not in caplog.text


async def test_closing_cancels_the_envelopes_waiting_to_be_accepted(
    store: StateStore,
) -> None:
    site = await NodeSite(store).start()
    _hold_first_device_read(site)
    for _ in range(3):
        site.send(signed(site.envelope(("ch0", OVER))))
    await _settle_reads(site)
    assert site.subscriber._jobs.taken == 3
    await site.subscriber._jobs.close()
    assert site.subscriber._jobs.taken == 0
    assert site.commander.outcome_calls == []
    # The next envelope of a reopened route is accepted.
    site.subscriber._jobs.open()
    await site.read(("ch0", OVER))
    assert site.commander.outcome_calls == OPENED


async def test_a_stored_channel_with_no_source_is_never_evaluated(
    store: StateStore,
) -> None:
    """A channel map that does not say who measured the channel withholds it."""
    site = await NodeSite(store).start()
    with sqlite3.connect(store._db_path) as conn:
        [stored] = conn.execute(
            "SELECT channel_map_json FROM firmware_device_registry"
        ).fetchone()
        channels = json.loads(stored)
        del channels["ch0"]["source"]
        conn.execute(
            "UPDATE firmware_device_registry SET channel_map_json = ?",
            (json.dumps(channels),),
        )
    conn.close()
    await site.read(("ch0", OVER))
    assert _values(site) == [OVER]
    assert site.commander.outcome_calls == []
    assert site.pair["last_credible_at_ms"] is None
    assert site.entry["measurement_degraded"] is True
    assert site.entry["protection_claim"] == "unprotected"


async def test_a_failed_evaluation_stops_no_other_reading(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    site = await NodeSite(store).start()
    evaluate = site.subscriber._evaluate_safety

    async def broken(
        reading: SensorReading, start: int | None, commanded: Callable[[], None]
    ) -> None:
        if reading.sensor_id.endswith(":ch1"):
            raise RuntimeError("evaluator defect")
        await evaluate(reading, start, commanded)

    monkeypatch.setattr(site.subscriber, "_evaluate_safety", broken)
    await site.read(("ch1", 230.0), ("ch0", OVER))
    assert site.commander.outcome_calls == OPENED
    assert len(site.published) == 2
    assert "evaluating a firmware reading" in caplog.text


async def test_the_runtime_start_gives_the_subscriber_its_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.package_layout import patch_runtime
    from tests.safety import test_runtime_wiring as wiring

    given: list[object] = []

    def capture(*_args: object, **kwargs: object) -> tuple[None, None, None, None]:
        given.append(kwargs["evaluate_safety"])
        return None, None, None, None

    wiring._write_binding(tmp_path)
    wiring._patch_environment(tmp_path, monkeypatch, ratified=True)
    patch_runtime(monkeypatch, "build_firmware_liveness_stack", capture)
    runtime = OriRuntime(config_path=str(wiring._write_config(tmp_path)))
    registry = await wiring._run_until(
        runtime, lambda: runtime._safety_registry if given else None
    )
    assert registry.activation.activated
    assert given == [runtime._evaluate_node_reading]
