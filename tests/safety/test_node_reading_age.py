# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""What a node reading's age decides, and that it never decides a trip.

safety-profile/v2 *Reading age*, driven from signed envelopes that name liveness
messages this runtime signed. Arming and a reset have no caller in the runtime,
so those two are asked of the pair's machine after ingest has fed it.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from ori.safety.trip_state import ZoneTripState
from ori.state.store import StateStore
from tests.safety.node_site import NODE, OVER, PAIR, SAFE, ZONE, NodeSite
from tests.safety.test_registry import zone

OPENED = [(ZONE, "open_protected_circuit")]
#: The measurement-loss bound of a channel with no declared poll interval.
BOUND_MS = 60_000


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def machine_of(site: NodeSite) -> ZoneTripState:
    machine = site.registry._machines[PAIR]
    machine.confirm_safety_path()
    return machine


def reset_refusal(site: NodeSite) -> str | None:
    return machine_of(site).reset(now_ns=site.signing_clock()).refusal


async def lost(site: NodeSite) -> bool:
    """Whether the loss watch, run now, holds the pair unmeasured."""
    await site.registry.watch_measurement_loss()
    return bool(site.entry["measurement_degraded"])


@pytest.mark.parametrize("age_ms", [0, BOUND_MS + 1, 3_600_000, 3_600_001, None])
async def test_age_never_stops_a_trip(store: StateStore, age_ms: int | None) -> None:
    site = await NodeSite(store).start()
    nonce = None if age_ms is None else site.nonce()
    site.clock.now += age_ms or 0
    await site.read_under(nonce, OVER)
    assert site.commander.outcome_calls == OPENED


async def test_a_reading_trips_when_the_signing_clock_cannot_be_read(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = await NodeSite(store, terminal="closed").start()
    nonce = site.nonce()
    monkeypatch.setattr(site.registry, "_signing_clock", lambda: None)
    await site.read_under(nonce, SAFE)
    assert site.commander.startup_calls == []
    await site.read_under(nonce, OVER)
    assert site.commander.outcome_calls == OPENED


async def test_an_old_reading_does_not_end_measurement_loss(store: StateStore) -> None:
    site = await NodeSite(store).start()
    nonce = site.nonce()
    await site.read_under(nonce, SAFE)
    assert await lost(site) is False
    # Exactly at the bound the reading still counts as measurement.
    site.clock.now += BOUND_MS
    await site.read_under(nonce, SAFE)
    site.clock.now += BOUND_MS
    assert await lost(site) is False
    # Past it, one neither postpones the loss nor ends it once declared.
    await site.read_under(nonce, SAFE)
    site.clock.now += 1
    assert await lost(site) is True
    await site.read_under(nonce, SAFE)
    assert await lost(site) is True
    await site.read_under(site.nonce(), SAFE)
    assert await lost(site) is False


async def test_an_old_reading_leaves_rejected_input_as_it_was(
    store: StateStore,
) -> None:
    site = await NodeSite(store).start()
    nonce = site.nonce()
    site.clock.now += BOUND_MS + 1
    await site.read_under(site.nonce(), -1.0)
    before = site.entry
    assert before["rejected_input_active"] is True
    assert before["last_rejected_reason"]
    await site.read_under(nonce, SAFE)
    assert site.entry == before
    await site.read_under(site.nonce(), SAFE)
    assert site.entry["rejected_input_active"] is False
    assert site.entry["last_rejected_reason"] == ""


async def test_an_old_reading_never_makes_a_pair_measured(store: StateStore) -> None:
    site = await NodeSite(store).start()
    nonce = site.nonce()
    site.clock.now += BOUND_MS + 1
    await site.read_under(nonce, SAFE)
    assert site.entry["measurement_degraded"] is True
    assert site.pair["last_credible_at_ms"] is None


@pytest.mark.parametrize("name", [None, "ab" * 16], ids=["null", "unknown_nonce"])
async def test_a_reading_with_no_bound_is_measurement_and_closes_nothing(
    store: StateStore, name: str | None
) -> None:
    site = await NodeSite(store, terminal="closed").start()
    site.clock.now += BOUND_MS + 1
    assert await lost(site) is True
    await site.read_under(name, SAFE)
    assert await lost(site) is False
    assert site.commander.startup_calls == []
    assert machine_of(site).arm(now_ns=site.signing_clock()).refusal == (
        "no_credible_reading"
    )


@pytest.mark.parametrize(
    ("age_ms", "commanded"), [(0, True), (BOUND_MS, True), (BOUND_MS + 1, False)]
)
async def test_the_deferred_startup_command_needs_a_recent_bound(
    store: StateStore, age_ms: int, commanded: bool
) -> None:
    site = await NodeSite(store, terminal="closed").start()
    nonce = site.nonce()
    site.clock.now += age_ms
    await site.read_under(nonce, SAFE)
    assert site.commander.startup_calls == ([ZONE] if commanded else [])
    # A refusal defers the command; it does not spend it.
    await site.read_under(site.nonce(), SAFE)
    assert site.commander.startup_calls == [ZONE]


async def test_a_reading_that_ages_out_before_the_close_is_decided_gives_none(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another zone's trip on the same channel is answered between them."""
    small = replace(zone("small", terminal="open"), rated_capacity_value=1.0)
    site = await NodeSite(store, zones=(zone(ZONE, terminal="closed"), small)).start()
    nonce = site.nonce()
    site.clock.now += BOUND_MS
    command = site.commander.command_outcome

    async def slow(zone_id: str, outcome: str) -> bool:
        site.clock.now += 1
        return await command(zone_id, outcome)

    monkeypatch.setattr(site.commander, "command_outcome", slow)
    await site.read_under(nonce, SAFE)
    assert site.commander.outcome_calls == [("small", "open_protected_circuit")]
    assert ZONE not in site.commander.startup_calls
    await site.read_under(site.nonce(), SAFE)
    assert ZONE in site.commander.startup_calls


async def test_arming_is_judged_when_it_is_decided(store: StateStore) -> None:
    site = await NodeSite(store).start()
    await site.read_under(site.nonce(), SAFE)
    machine = machine_of(site)
    site.clock.now += BOUND_MS + 1
    assert machine.arm(now_ns=site.signing_clock()).refusal == "no_credible_reading"
    # A caller with no clock cannot show the reading still counts.
    assert machine.arm().refusal == "no_credible_reading"
    site.clock.now -= 1
    assert machine.arm(now_ns=site.signing_clock()).refusal is None


async def test_a_reset_is_judged_when_it_is_decided(store: StateStore) -> None:
    site = await NodeSite(store).start()
    await site.read_under(site.nonce(), OVER)
    await site.read_under(site.nonce(), SAFE)
    site.clock.now += BOUND_MS + 1
    assert reset_refusal(site) == "no_credible_reading"
    assert machine_of(site).reset().refusal == "no_credible_reading"
    await site.read_under(site.nonce(), SAFE)
    assert reset_refusal(site) is None


async def test_a_reading_that_does_not_count_only_ever_refuses(
    store: StateStore,
) -> None:
    site = await NodeSite(store).start()
    old = site.nonce()
    site.clock.now += BOUND_MS + 1
    await site.read_under(old, OVER)
    assert reset_refusal(site) == "no_credible_reading"
    for late in (old, None):
        await site.read_under(site.nonce(), SAFE)
        await site.read_under(late, OVER)
        assert reset_refusal(site) == "condition_active"
        await site.read_under(old, SAFE)
        await site.read_under(None, SAFE)
        assert reset_refusal(site) == "condition_active"
    await site.read_under(site.nonce(), SAFE)
    assert reset_refusal(site) is None


async def test_a_reading_signed_before_the_binding_was_in_force_closes_nothing(
    store: StateStore,
) -> None:
    site = NodeSite(store, terminal="closed")
    await site.enroll()
    site.clock.now -= 1
    before = site.nonce()
    site.clock.now += 1
    at = site.nonce()
    await site.run()
    await site.read_under(before, SAFE)
    assert site.commander.startup_calls == []
    assert machine_of(site).arm(now_ns=site.signing_clock()).refusal == (
        "no_credible_reading"
    )
    # Not old: it still ends measurement loss.
    assert site.entry["measurement_degraded"] is False
    await site.read_under(at, SAFE)
    assert site.commander.startup_calls == [ZONE]


async def test_a_reading_signed_before_the_pair_adopted_the_binding_resets_nothing(
    store: StateStore,
) -> None:
    first = await NodeSite(store).start()
    await first.read_under(first.nonce(), OVER)

    site = NodeSite(store, binding_seq=5)
    site.capability_hash, site.seq = first.capability_hash, first.seq
    before = site.nonce()
    site.clock.now += 1
    await site.run()
    assert site.pair["orphaned"] is False
    assert site.registry._machines[PAIR].adopted is True
    await site.read_under(before, SAFE)
    assert reset_refusal(site) == "no_credible_reading"
    await site.read_under(before, OVER)
    await site.read_under(site.nonce(), SAFE)
    assert reset_refusal(site) is None


async def test_a_local_reading_carries_no_age(store: StateStore) -> None:
    """A polled sensor closes and measures as it did, with no clock given."""
    site = await NodeSite(store, terminal="closed").start()
    await site.registry.observe_reading(f"{NODE}:ch0", SAFE, "ampere", 1.0)
    assert site.commander.startup_calls == [ZONE]
    site.clock.now += 3_600_001
    assert machine_of(site).arm().refusal is None
