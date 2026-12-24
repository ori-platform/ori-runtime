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
from tests.safety.node_site import NODE, OVER, SAFE, ZONE, NodeSite, signed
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

    async def spy(reading: SensorReading) -> None:
        seen.append(reading.sensor_id)
        await evaluate(reading)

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


async def test_a_store_locked_after_acceptance_delays_no_trip(
    store: StateStore,
) -> None:
    """The circuit is commanded while the store is still held."""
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
        assert holder.in_transaction
        assert site.published == []
    finally:
        holder.close()
    await wait_until(lambda: site.published, what="the reading's publication")


async def test_one_readings_slow_notice_delays_no_other_reading(
    store: StateStore,
) -> None:
    """The rejected reading comes first in the envelope and its notice hangs."""
    site = await NodeSite(store).start()
    site.sink.answer = asyncio.Event()
    rejected = site.envelope(("ch0", -1.0), ("ch1", 230.0))
    site.send(signed(rejected))
    await wait_until(lambda: site.published, what="the other channel's publication")
    assert [sensor for sensor, _, _ in site.published] == [f"{NODE}:ch1"]
    # Nor does it hold the next envelope from the same channel.
    site.send(signed(site.envelope(("ch0", OVER))))
    await wait_until(
        lambda: site.commander.outcome_calls == OPENED, what="the trip command"
    )
    site.sink.answer.set()
    await wait_until(
        lambda: site.subscriber._jobs.taken == 0, what="every payload's job to end"
    )


async def test_a_failed_evaluation_stops_no_other_reading(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    site = await NodeSite(store).start()
    evaluate = site.subscriber._evaluate_safety

    async def broken(reading: SensorReading) -> None:
        if reading.sensor_id.endswith(":ch1"):
            raise RuntimeError("evaluator defect")
        await evaluate(reading)

    monkeypatch.setattr(site.subscriber, "_evaluate_safety", broken)
    await site.read(("ch1", 230.0), ("ch0", OVER))
    assert site.commander.outcome_calls == OPENED
    assert len(site.published) == 2
    assert "evaluating a firmware reading" in caplog.text


async def test_a_node_reading_licenses_no_close(store: StateStore) -> None:
    """Its age is unknown here, so it never energises a load, and never lifts a
    refusal; a trip it causes still refuses the close."""
    site = await NodeSite(store, terminal="closed").start()
    machine = site.registry._machines[next(iter(site.registry._machines))]
    machine.confirm_safety_path()
    await site.read(("ch0", SAFE))
    assert site.commander.startup_calls == []
    assert machine.arm().refusal == "no_credible_reading"
    await site.read(("ch0", OVER))
    assert machine.reset().refusal == "no_credible_reading"
    # Local readings license a close; the node's later ones only refuse it.
    await site.registry.observe_reading(f"{NODE}:ch0", OVER, "ampere", 1.0)
    await site.read(("ch0", SAFE))
    assert machine.reset().refusal == "condition_active"
    await site.registry.observe_reading(f"{NODE}:ch0", SAFE, "ampere", 1.0)
    await site.read(("ch0", OVER))
    assert machine.reset().refusal == "condition_active"
    assert site.commander.startup_calls == []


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
