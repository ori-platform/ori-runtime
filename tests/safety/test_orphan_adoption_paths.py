# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Adoption through the registry's real start, and the attacks on it.

A revision that keeps the `zone_id` and changes any one actuation-path field
must leave the pair orphaned; a crash before the adoption record commits must
leave it orphaned and actuate nothing; and the journal refuses an adoption
entry that does not follow the trip it names.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, replace
from pathlib import Path
from typing import AsyncIterator

import pytest

from ori.safety.adoption import actuation_path_change
from ori.safety.registry import SafetyRegistry
from ori.safety.trip_state import CommandSequenceError, DurableStateError, ZoneTripState
from ori.security.commissioning.binding import AcceptedZone
from ori.security.commissioning.loader import retained_zone
from ori.security.commissioning.profiles import load_profile_set
from ori.state.store import StateStore, TripJournal

PROFILE = "fixture.overcurrent.v1"
ZONE = "protected-zone"
PAIR = (ZONE, PROFILE)
DEVICE = "device-1"
RATIFIED = load_profile_set(
    [
        {
            "v": 1,
            "id": PROFILE,
            "status": "ratified",
            "observes": {"quantity": "current", "unit": "ampere"},
            "condition": {
                "kind": "upper_capacity_multiplier",
                "capacity_parameter": "rated_capacity_amps",
                "multiplier": 2.0,
            },
            "outcome": "open_protected_circuit",
        }
    ]
)
BASE = AcceptedZone(
    zone_id=ZONE,
    sensor_id=f"{ZONE}-current",
    quantity="current",
    unit="ampere",
    direction="positive_is_load_draw",
    range_min=0.0,
    range_max=30.0,
    noise_floor=0.05,
    calibration_ref="cal-2026-08",
    rated_capacity_parameter="rated_capacity_amps",
    rated_capacity_value=10.0,
    kind="local_gpio",
    identity={"gpio_pin": 26, "active_high": False},
    mapping={
        "open_protected_circuit": "de_energised",
        "close_protected_circuit": "energised",
        "de_energised_terminal_state": "open",
    },
    proof_method="actuate_and_observe",
    proof_performed_at_ms=1756684800000,
    control_proof_method="commanded_and_observed",
    control_proof_performed_at_ms=1756684900000,
)


class FakeCommander:
    def __init__(self) -> None:
        self.outcome_calls: list[tuple[str, str]] = []
        self.startup_calls: list[str] = []

    async def command_outcome(self, zone_id: str, outcome: str) -> bool:
        self.outcome_calls.append((zone_id, outcome))
        return True

    async def command_startup_de_energised(self, zone_id: str) -> bool:
        self.startup_calls.append(zone_id)
        return True


class DyingJournal(TripJournal):
    async def append_adoption(self, *args: object, **kwargs: object) -> None:
        raise RuntimeError("process died before the adoption record committed")


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[StateStore]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def retain(store: StateStore, binding_seq: int, zone: AcceptedZone) -> None:
    await store.retain_commissioned_binding(
        binding_seq=binding_seq,
        canonical_hash=f"sha256:{binding_seq:064d}",
        device_id=DEVICE,
        inventory_generation=1,
        signer_id="commissioning-key",
        supersedes=None,
        canonical_json="{}",
        signature="[]",
        zones_json=json.dumps([asdict(zone)], sort_keys=True),
    )


async def crashed_trip(store: StateStore, binding_seq: int = 3) -> None:
    """The intent a crash between command and record leaves behind."""
    await TripJournal(store).append_intent(
        *PAIR,
        attempt_id="a-1",
        binding_seq=binding_seq,
        outcome="open_protected_circuit",
        created_at_ms=1756684800000,
    )


def build(
    store: StateStore,
    zone: AcceptedZone,
    *,
    binding_seq: int = 5,
    journal: TripJournal | None = None,
) -> tuple[SafetyRegistry, FakeCommander]:
    commander = FakeCommander()

    async def lookup(seq: int, zone_id: str) -> AcceptedZone | None:
        return await retained_zone(store, DEVICE, seq, zone_id)

    registry = SafetyRegistry(
        RATIFIED,
        [zone],
        journal if journal is not None else TripJournal(store),
        commander,
        binding_seq=binding_seq,
        retained_zone=lookup,
    )
    return registry, commander


def pair_view(registry: SafetyRegistry) -> dict:
    return registry.health_snapshot()["pairs"][f"{ZONE}/{PROFILE}"]


async def entry_kinds(store: StateStore) -> list[str]:
    return [next(iter(e)) for e in (await TripJournal(store).load(*PAIR))[1]]


async def test_start_adopts_before_any_retry_and_the_open_is_fresh(
    store: StateStore,
) -> None:
    await crashed_trip(store)
    await retain(store, 3, BASE)
    await retain(store, 5, BASE)
    registry, commander = build(store, BASE)
    await registry.start()
    view = pair_view(registry)
    assert view["orphaned"] is False and view["binding_mismatch"] is False
    assert commander.outcome_calls == []
    assert await registry.retry_pending_once() == 1
    assert commander.outcome_calls == [(ZONE, "open_protected_circuit")]
    _, entries = await TripJournal(store).load(*PAIR)
    assert [next(iter(e)) for e in entries] == [
        "intent",
        "adoption",
        "intent",
        "record",
    ]
    assert entries[1]["adoption"] == {
        "trip_binding_seq": 3,
        "trip_attempt_id": "a-1",
        "binding_seq": 5,
    }
    assert entries[2]["intent"]["binding_seq"] == 5
    assert entries[2]["intent"]["attempt_id"] != "a-1"
    assert entries[3]["record"] == {
        "command_status": "command_issued",
        "binding_seq": 5,
    }
    view = pair_view(registry)
    assert view["accepted_open_under_binding_in_force"] is True


async def test_a_crash_during_adoption_actuates_nothing_and_a_restart_adopts(
    store: StateStore,
) -> None:
    await crashed_trip(store)
    await retain(store, 3, BASE)
    await retain(store, 5, BASE)
    dying, commander = build(store, BASE, journal=DyingJournal(store))
    await dying.start()
    assert pair_view(dying)["orphaned"] is True
    assert await dying.retry_pending_once() == 0
    assert dying._machines[PAIR].reset().refusal == "orphaned"
    assert commander.outcome_calls == []
    assert await entry_kinds(store) == ["intent"]

    registry, commander = build(store, BASE)
    await registry.start()
    assert pair_view(registry)["orphaned"] is False
    assert await registry.retry_pending_once() == 1
    assert commander.outcome_calls == [(ZONE, "open_protected_circuit")]


async def test_a_committed_adoption_survives_a_crash_before_it_was_applied(
    store: StateStore,
) -> None:
    """Durable is effective: the next start reads the record and resumes."""
    await crashed_trip(store)
    await TripJournal(store).append_adoption(
        *PAIR, trip_binding_seq=3, trip_attempt_id="a-1", binding_seq=5, created_at_ms=2
    )
    registry, commander = build(store, BASE)
    await registry.restore()
    assert pair_view(registry)["orphaned"] is False
    assert await registry.retry_pending_once() == 1


async def test_a_record_written_without_an_intent_still_names_its_binding(
    store: StateStore,
) -> None:
    """The residual path: the intent append failed, the record landed. A
    restart under another binding must find the pair orphaned, never
    retried through a binding it was not commanded under."""
    journal = TripJournal(store)
    await journal.append_record(
        *PAIR, command_status="driver_refused", binding_seq=3, created_at_ms=1
    )
    changed = replace(BASE, identity={"gpio_pin": 27, "active_high": False})
    await retain(store, 3, BASE)
    await retain(store, 5, changed)
    registry, commander = build(store, changed)
    await registry.start()
    assert pair_view(registry)["orphaned"] is True
    assert await registry.retry_pending_once() == 0
    assert commander.outcome_calls == []


async def test_a_trip_record_carries_the_binding_it_was_commanded_under(
    store: StateStore,
) -> None:
    registry, _ = build(store, BASE, binding_seq=4)
    await registry.start()
    await registry.observe_reading(f"{ZONE}-current", 25.0, "ampere", 1.0)
    _, entries = await TripJournal(store).load(*PAIR)
    assert entries[-1]["record"]["binding_seq"] == 4

    changed = replace(BASE, identity={"gpio_pin": 26, "active_high": True})
    await retain(store, 4, BASE)
    await retain(store, 5, changed)
    restarted, commander = build(store, changed)
    await restarted.start()
    assert pair_view(restarted)["orphaned"] is True
    assert commander.outcome_calls == []


def _single_field_revisions() -> list[tuple[str, AcceptedZone]]:
    identity = dict(BASE.identity)
    mapping = dict(BASE.mapping)
    flipped = {"energised": "de_energised", "de_energised": "energised"}
    revisions: list[tuple[str, AcceptedZone]] = [
        ("gpio_pin", replace(BASE, identity={**identity, "gpio_pin": 27})),
        ("active_high", replace(BASE, identity={**identity, "active_high": True})),
        ("active_high_as_int", replace(BASE, identity={**identity, "active_high": 0})),
        ("gpio_pin_as_float", replace(BASE, identity={**identity, "gpio_pin": 26.0})),
        (
            "identity_field_added",
            replace(BASE, identity={**identity, "chip": "gpiochip1"}),
        ),
        ("identity_field_removed", replace(BASE, identity={"gpio_pin": 26})),
        (
            "kind",
            replace(BASE, kind="firmware_channel"),
        ),
        (
            "terminal_state",
            replace(BASE, mapping={**mapping, "de_energised_terminal_state": "closed"}),
        ),
    ]
    for outcome in ("open_protected_circuit", "close_protected_circuit"):
        revisions.append(
            (
                outcome,
                replace(BASE, mapping={**mapping, outcome: flipped[mapping[outcome]]}),
            )
        )
    return revisions


@pytest.mark.parametrize("revision", _single_field_revisions(), ids=lambda r: r[0])
async def test_one_changed_actuation_field_under_the_same_zone_never_adopts(
    store: StateStore, revision: tuple[str, AcceptedZone]
) -> None:
    _, changed = revision
    assert changed.zone_id == BASE.zone_id
    await crashed_trip(store)
    # Only the held binding is read back; the one in force is the registry's.
    await retain(store, 3, BASE)
    registry, commander = build(store, changed)
    await registry.start()
    assert pair_view(registry)["orphaned"] is True
    assert await registry.retry_pending_once() == 0
    assert registry._machines[PAIR].reset().refusal == "orphaned"
    assert commander.outcome_calls == []
    assert await entry_kinds(store) == ["intent"]
    expected = _DECLINED_BY[revision[0]]
    assert (await registry.adopt_orphans())[PAIR] == expected
    assert actuation_path_change(BASE, changed) == expected


#: Each single-field revision's decline, named by the field it changed.
_DECLINED_BY = {
    "gpio_pin": "actuator.identity.gpio_pin",
    "active_high": "actuator.identity.active_high",
    "active_high_as_int": "actuator.identity.active_high",
    "gpio_pin_as_float": "actuator.identity.gpio_pin",
    "identity_field_added": "actuator.identity.chip",
    "identity_field_removed": "actuator.identity.active_high",
    "kind": "actuator.kind",
    "terminal_state": "actuator.commissioned_mapping",
    "open_protected_circuit": "actuator.commissioned_mapping",
    "close_protected_circuit": "actuator.commissioned_mapping",
}


async def test_an_unchanged_actuator_alone_never_adopts_an_inactive_profile(
    store: StateStore,
) -> None:
    raised = replace(BASE, rated_capacity_value=20.0)
    await crashed_trip(store)
    await retain(store, 3, BASE)
    await retain(store, 5, raised)
    registry, commander = build(store, raised)
    await registry.restore()
    assert await registry.adopt_orphans() == {PAIR: "profile_inactive"}
    assert pair_view(registry)["orphaned"] is True
    assert commander.outcome_calls == []


async def test_a_held_binding_the_device_cannot_read_never_adopts(
    store: StateStore,
) -> None:
    await crashed_trip(store)
    await retain(store, 3, BASE)
    store._conn.execute(  # type: ignore[union-attr]
        "UPDATE commissioned_binding SET zones_json = '[{' WHERE binding_seq = 3"
    )
    store._conn.commit()  # type: ignore[union-attr]
    registry, commander = build(store, BASE)
    await registry.restore()
    assert await registry.adopt_orphans() == {PAIR: "not_retained"}
    assert commander.outcome_calls == []


async def test_a_binding_retained_for_another_device_is_no_record(
    store: StateStore,
) -> None:
    await store.retain_commissioned_binding(
        binding_seq=3,
        canonical_hash="sha256:" + "3" * 64,
        device_id="another-device",
        inventory_generation=1,
        signer_id="commissioning-key",
        supersedes=None,
        canonical_json="{}",
        signature="[]",
        zones_json=json.dumps([asdict(BASE)], sort_keys=True),
    )
    assert await retained_zone(store, DEVICE, 3, ZONE) is None
    assert await retained_zone(store, "another-device", 3, ZONE) == BASE
    assert await retained_zone(store, "another-device", 3, "other-zone") is None


async def test_no_retained_lookup_never_adopts(store: StateStore) -> None:
    await crashed_trip(store)
    commander = FakeCommander()
    registry = SafetyRegistry(
        RATIFIED, [BASE], TripJournal(store), commander, binding_seq=5
    )
    await registry.restore()
    assert await registry.adopt_orphans() == {PAIR: "not_retained"}


async def test_an_orphan_never_claims_protection(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        SafetyRegistry,
        "_backend_drivability",
        lambda self, zone, undeclared: "drivable",
    )
    journal = TripJournal(store)
    await crashed_trip(store)
    await journal.append_record(
        *PAIR, command_status="command_issued", binding_seq=3, created_at_ms=2
    )
    await journal.mark_resolved(*PAIR)
    registry, _ = build(store, BASE, binding_seq=3)
    await registry.restore()
    registry._machines[PAIR].effect_report("matched")
    await registry.observe_reading(BASE.sensor_id, 5.0, BASE.unit, 1.0)
    [entry] = registry.safety_zones(undeclared_device_ids=frozenset())
    assert entry["protection_claim"] == "protected"

    orphan, _ = build(store, BASE, binding_seq=5)
    await orphan.restore()
    orphan._machines[PAIR].effect_report("matched")
    await orphan.observe_reading(BASE.sensor_id, 5.0, BASE.unit, 1.0)
    [entry] = orphan.safety_zones(undeclared_device_ids=frozenset())
    assert entry["measurement_degraded"] is False
    assert entry["protection_claim"] == "unprotected"


async def test_a_clear_ends_the_adoption_with_the_trip(store: StateStore) -> None:
    journal = TripJournal(store)
    await crashed_trip(store)
    await journal.append_adoption(
        *PAIR, trip_binding_seq=3, trip_attempt_id="a-1", binding_seq=5, created_at_ms=2
    )
    await journal.append_record(
        *PAIR, command_status="command_issued", binding_seq=5, created_at_ms=3
    )
    await journal.append_clear(*PAIR, created_at_ms=4)
    await journal.mark_resolved(*PAIR)
    durable, entries = await journal.load(*PAIR)
    machine = ZoneTripState(*PAIR)
    machine.startup(durable, entries, binding_seq_in_force=6)
    assert machine.state == "inactive"
    assert machine.orphaned is False and machine.adopted is False


async def test_an_older_journal_gains_the_adoption_column(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE safety_trip_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
        "zone_id TEXT NOT NULL, profile_id TEXT NOT NULL, entry_kind TEXT NOT NULL, "
        "attempt_id TEXT, binding_seq INTEGER, outcome TEXT, command_status TEXT, "
        "resolved INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL)"
    )
    conn.execute(
        "INSERT INTO safety_trip_journal (zone_id, profile_id, entry_kind, "
        "command_status, created_at_ms) VALUES (?, ?, 'record', 'command_issued', 1)",
        PAIR,
    )
    conn.commit()
    conn.close()
    store = StateStore(db_path=str(path))
    await store.open()
    try:
        journal = TripJournal(store)
        durable, entries = await journal.load(*PAIR)
        assert entries == [{"record": {"command_status": "command_issued"}}]
        machine = ZoneTripState(*PAIR)
        machine.startup(durable, entries, binding_seq_in_force=5)
        # A record from before records named their binding proves nothing
        # about one, so it is held as it always was.
        assert machine.state == "tripped" and machine.orphaned is False
        assert machine.accepted_open_under_binding_in_force is False
    finally:
        await store.close()


INTENT = {
    "zone_id": ZONE,
    "profile_id": PROFILE,
    "attempt_id": "a-1",
    "binding_seq": 3,
    "outcome": "open_protected_circuit",
    "created_at_ms": 1756684800000,
    "resolved": False,
}
GOOD_ADOPTION = {"trip_binding_seq": 3, "trip_attempt_id": "a-1", "binding_seq": 5}


def _load(journal: list[dict], in_force: int = 5) -> ZoneTripState:
    machine = ZoneTripState(*PAIR)
    machine.startup(None, journal, binding_seq_in_force=in_force)
    return machine


def test_a_well_formed_adoption_ends_the_orphan() -> None:
    machine = _load([{"intent": INTENT}, {"adoption": GOOD_ADOPTION}])
    assert machine.orphaned is False and machine.adopted is True
    assert (machine.trip_binding_seq, machine.trip_attempt_id) == (3, "a-1")
    assert _load([{"intent": INTENT}, {"adoption": GOOD_ADOPTION}], 6).orphaned


@pytest.mark.parametrize(
    "journal",
    [
        [{"adoption": GOOD_ADOPTION}],
        [{"intent": INTENT}, {"clear": True}, {"adoption": GOOD_ADOPTION}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "trip_binding_seq": 4}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "trip_attempt_id": "a-2"}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "trip_attempt_id": None}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "trip_attempt_id": ""}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "binding_seq": 3}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "binding_seq": True}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "binding_seq": "5"}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "trip_binding_seq": 0}}],
        [{"intent": INTENT}, {"adoption": {**GOOD_ADOPTION, "extra": 1}}],
        [{"intent": INTENT}, {"adoption": {"trip_binding_seq": 3, "binding_seq": 5}}],
        [{"intent": INTENT}, {"adoption": "adopted"}],
        [
            {"intent": {**INTENT, "resolved": True}},
            {"record": {"command_status": "command_issued", "binding_seq": True}},
        ],
        [
            {"intent": {**INTENT, "resolved": True}},
            {"record": {"command_status": "command_issued", "binding_seq": 0}},
        ],
        [
            {"intent": {**INTENT, "resolved": True}},
            {"record": {"command_status": "command_issued", "binding_seq": "3"}},
        ],
    ],
    ids=lambda j: json.dumps(j[-1])[:70],
)
def test_a_journal_entry_the_registry_never_wrote_refuses_to_load(
    journal: list[dict],
) -> None:
    durable = "tripped" if "record" in journal[-1] else None
    with pytest.raises(DurableStateError):
        ZoneTripState(*PAIR).startup(durable, journal, binding_seq_in_force=5)


def test_a_residual_trip_adopts_with_no_attempt_id() -> None:
    record = {"record": {"command_status": "driver_refused", "binding_seq": 3}}
    adoption = {**GOOD_ADOPTION, "trip_attempt_id": None}
    machine = ZoneTripState(*PAIR)
    machine.startup("tripped", [record, {"adoption": adoption}], binding_seq_in_force=5)
    assert machine.orphaned is False and machine.trip_attempt_id is None


def test_only_an_unretired_orphan_adopts_the_binding_in_force() -> None:
    machine = _load([{"intent": INTENT}])
    with pytest.raises(CommandSequenceError):
        machine.adopt(6)
    machine.retire_orphan()
    with pytest.raises(CommandSequenceError):
        machine.adopt(5)
    held = _load([{"intent": INTENT}], 3)
    with pytest.raises(CommandSequenceError):
        held.adopt(3)


def test_an_orphan_is_never_commanded_even_if_asked() -> None:
    machine = _load([{"intent": INTENT}])
    assert machine.outcome_retry().retry == "skipped"
    with pytest.raises(CommandSequenceError):
        machine.begin_driver_attempt()


async def test_a_second_adoption_still_names_the_trip_s_own_binding(
    store: StateStore,
) -> None:
    await crashed_trip(store)
    await TripJournal(store).append_adoption(
        *PAIR, trip_binding_seq=3, trip_attempt_id="a-1", binding_seq=5, created_at_ms=2
    )
    await retain(store, 5, BASE)
    registry, _ = build(store, BASE, binding_seq=6)
    await registry.start()
    assert pair_view(registry)["orphaned"] is False
    _, entries = await TripJournal(store).load(*PAIR)
    assert entries[-1]["adoption"] == {
        "trip_binding_seq": 3,
        "trip_attempt_id": "a-1",
        "binding_seq": 6,
    }


async def test_a_cleared_pair_whose_zone_left_is_no_orphan(store: StateStore) -> None:
    journal = TripJournal(store)
    other = ("decommissioned-zone", PROFILE)
    await journal.append_intent(
        *other,
        attempt_id="a-1",
        binding_seq=3,
        outcome="open_protected_circuit",
        created_at_ms=1,
    )
    await journal.append_record(
        *other, command_status="command_issued", binding_seq=3, created_at_ms=2
    )
    await journal.append_clear(*other, created_at_ms=3)
    await journal.mark_resolved(*other)
    registry, _ = build(store, BASE)
    await registry.start()
    view = registry.health_snapshot()["pairs"]["decommissioned-zone/" + PROFILE]
    assert view["state"] == "inactive" and view["orphaned"] is False


def test_an_open_accepted_after_a_binding_less_record_is_under_the_binding_in_force() -> (
    None
):
    """A record from before records named their binding: the retry it
    resumes is commanded under the binding in force, and so is its
    acceptance."""
    machine = ZoneTripState(*PAIR)
    machine.startup(
        "tripped",
        [{"record": {"command_status": "driver_refused"}}],
        binding_seq_in_force=5,
    )
    assert machine.orphaned is False
    assert machine.outcome_retry().retry == "attempted"
    machine.begin_driver_attempt()
    machine.record_driver_result(accepted=True)
    assert machine.held_binding_seq == 5
    assert machine.accepted_open_under_binding_in_force is True


async def test_a_zone_gone_from_the_binding_in_force_is_a_binding_mismatch(
    store: StateStore,
) -> None:
    """Held under the binding still in force, but its zone is gone from it."""
    await crashed_trip(store, binding_seq=3)
    registry, _ = build(store, replace(BASE, zone_id="other-zone"), binding_seq=3)
    await registry.restore()
    view = pair_view(registry)
    assert view["orphaned"] is True and view["binding_mismatch"] is True


def test_a_re_orphaned_adopted_pair_keeps_the_binding_its_open_was_accepted_under() -> (
    None
):
    """An adoption moves the binding the pair is held under, never the one its
    open was accepted under: re-orphaned, it still names the first."""
    journal = [
        {"intent": {**INTENT, "resolved": True}},
        {"record": {"command_status": "command_issued", "binding_seq": 3}},
        {"adoption": GOOD_ADOPTION},
    ]
    adopted = ZoneTripState(*PAIR)
    adopted.startup("tripped", journal, binding_seq_in_force=5)
    assert adopted.orphaned is False and adopted.held_binding_seq == 5
    assert adopted.accepted_binding_seq == 3
    assert adopted.accepted_open_under_binding_in_force is False
    re_orphaned = ZoneTripState(*PAIR)
    re_orphaned.startup("tripped", journal, binding_seq_in_force=6)
    assert re_orphaned.orphaned is True and re_orphaned.held_binding_seq == 5
    assert re_orphaned.accepted_binding_seq == 3
    assert re_orphaned.command_status == "command_issued"
