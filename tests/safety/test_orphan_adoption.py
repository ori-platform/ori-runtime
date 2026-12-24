# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Orphans and adoption, held to the vendored safety-profile/v2 corpus.

Every case runs twice: through the pure trip-state machine with an in-memory
journal, and through the registry over the real store, journal and retained
bindings. A binding replacement reaches the runtime only at a start, so the
registry drive replaces a binding by restarting under it.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import AsyncIterator

import pytest

from ori.safety.activation import ZoneFacts, activate
from ori.safety.adoption import adoption_decline
from ori.safety.evaluation import evaluate_reading
from ori.safety.registry import SafetyRegistry
from ori.safety.trip_state import ZoneTripState
from ori.security.commissioning.binding import AcceptedZone
from ori.security.commissioning.loader import retained_zone
from ori.security.commissioning.profiles import ProfileSet, load_profile_set
from ori.state.store import StateStore, TripJournal

CORPUS = json.loads(
    (
        Path(__file__).parent.parent / "vectors/safety_profile/orphan-adoption-v2.json"
    ).read_text()
)
PROFILES: ProfileSet = load_profile_set([CORPUS["profile"]])
DEVICE = "device-1"
CASES = CORPUS["cases"]
OPEN = "open_protected_circuit"


def accepted_zone(zone_id: str, zone: dict) -> AcceptedZone:
    actuator = zone["actuator"]
    sensor = zone["sensor"]
    return AcceptedZone(
        zone_id=zone_id,
        sensor_id=f"{zone_id}-current",
        quantity=sensor["quantity"],
        unit=sensor["unit"],
        direction=sensor["direction"],
        range_min=sensor["range_min"],
        range_max=sensor["range_max"],
        noise_floor=0.05,
        calibration_ref="cal-2026-08",
        rated_capacity_parameter=zone["rated_capacity"]["parameter"],
        rated_capacity_value=zone["rated_capacity"]["value"],
        kind=actuator["kind"],
        identity=dict(actuator["identity"]),
        mapping=dict(actuator["commissioned_mapping"]),
        proof_method="actuate_and_observe",
        proof_performed_at_ms=1756684800000,
        control_proof_method="commanded_and_observed",
        control_proof_performed_at_ms=1756684900000,
    )


#: The binding sequence a start hands the registry when the configuration record
#: withholds the binding in force as behind the inventory: none is in force
#: (`withhold_unlicensed`, `_build_safety_registry`).
WITHHELD = 0


def bindings(case: dict) -> dict[int, dict]:
    return {b["binding_seq"]: b for b in case["bindings"]}


def zone_in(case: dict, binding_seq: int | None) -> AcceptedZone | None:
    binding = bindings(case).get(binding_seq) if binding_seq is not None else None
    if binding is None:
        return None
    zone_id = case["trip"]["zone_id"]
    raw = binding["zones"].get(zone_id)
    return accepted_zone(zone_id, raw) if raw is not None else None


def activation_of(case: dict, zone: AcceptedZone) -> tuple[float | None, str | None]:
    """The runtime's activation of the fixture there, held to the case's."""
    result = activate(PROFILES, [ZoneFacts.from_accepted_zone(zone)])
    if result.activated:
        return result.activated[0].trip_point, None
    if result.uncovered_zones:
        return None, "not_eligible"
    return None, result.refused[0].reason


def check_fixture_activation(case: dict) -> None:
    for binding in case["bindings"]:
        for zone_id, raw in binding["zones"].items():
            point, refusal = activation_of(case, accepted_zone(zone_id, raw))
            assert raw["activation"] == (
                {"trip_point": point} if refusal is None else {"refusal": refusal}
            ), (binding["binding_seq"], zone_id)


def seed_journal(case: dict) -> list[dict]:
    trip = case["trip"]
    intent = {
        "zone_id": trip["zone_id"],
        "profile_id": trip["profile_id"],
        "attempt_id": trip["attempt_id"],
        "binding_seq": trip["binding_seq"],
        "outcome": OPEN,
        "created_at_ms": 1756684800000,
        "resolved": False,
    }
    journal: list[dict] = [{"intent": intent}]
    if trip["command_status"] != "command_pending":
        intent["resolved"] = True
        journal.append(
            {
                "record": {
                    "command_status": trip["command_status"],
                    "binding_seq": trip["binding_seq"],
                }
            }
        )
    return journal


def durable_state(journal: list[dict]) -> str | None:
    state = None
    for entry in journal:
        if "record" in entry:
            state = "tripped"
        elif "clear" in entry:
            state = None
    return state


def expected_decline(case: dict, event: dict) -> str:
    declined = event.get("declined_by", "")
    return (
        declined.split(".")[0] if declined.startswith("profile_inactive") else declined
    )


def registry_decline(case: dict, event: dict) -> str:
    """The reason the registry gives. A provisional binding never reaches it:
    the store keeps it out of force, so the registry sees the binding in force
    without the zone (`test_a_provisional_binding_is_never_in_force`)."""
    declined = expected_decline(case, event)
    return "zone_absent" if declined == "not_in_force" else declined


def assert_outcome(event: dict, where: str, **seen: object) -> None:
    for key in ("state", "orphaned", "command_status", "retired"):
        if f"expect_{key}" in event:
            assert seen[key] == event[f"expect_{key}"], f"{where}: {key}"
    if "expect_health" in event:
        assert seen["health"] == event["expect_health"], where


class MachineDrive:
    """The corpus against ZoneTripState, with the journal the registry would
    write kept in memory."""

    def __init__(self, case: dict) -> None:
        self.case = case
        trip = case["trip"]
        self.machine = ZoneTripState(trip["zone_id"], trip["profile_id"])
        self.journal = seed_journal(case)
        self.in_force = case["in_force_at_startup"]
        self.attempt_ids = {trip["attempt_id"]}
        self.counter = 0

    def health(self) -> dict:
        m = self.machine
        return {
            "latched": m.state == "tripped",
            "binding_mismatch": m.orphaned,
            "accepted_open_under_binding_in_force": (
                m.accepted_open_under_binding_in_force
            ),
        }

    def start(self) -> None:
        self.machine.startup(
            durable_state(self.journal),
            [json.loads(json.dumps(e)) for e in self.journal],
            binding_seq_in_force=self.in_force,
        )

    def retry(self, event: dict, where: str) -> None:
        m = self.machine
        retry = m.outcome_retry().retry
        assert retry == event["expect_retry"], where
        if retry != "attempted":
            return
        self.counter += 1
        attempt_id = f"m-{self.counter}"
        assert attempt_id not in self.attempt_ids
        self.attempt_ids.add(attempt_id)
        m.begin_driver_attempt()
        intent = {
            "zone_id": m.zone_id,
            "profile_id": m.profile_id,
            "attempt_id": attempt_id,
            "binding_seq": m.held_binding_seq,
            "outcome": OPEN,
            "created_at_ms": 1756684800000,
            "resolved": False,
        }
        self.journal.append({"intent": intent})
        m.record_driver_result(accepted=event["driver_result"] == "accepted")
        for entry in self.journal:
            if "intent" in entry:
                entry["intent"]["resolved"] = True
        self.journal.append(
            {
                "record": {
                    "command_status": m.command_status,
                    "binding_seq": m.held_binding_seq,
                }
            }
        )
        assert event["expect_outcome"] == OPEN, where
        expected = event.get("expect_intent")
        if expected is not None:
            assert intent["binding_seq"] == expected["binding_seq"], where
            provenance = (
                {"binding_seq": m.trip_binding_seq, "attempt_id": m.trip_attempt_id}
                if m.adopted
                else None
            )
            assert provenance == expected.get("adopted_from"), where

    def adopt(self, event: dict, where: str) -> None:
        m = self.machine
        seq = event["binding_seq"]
        target = bindings(self.case)[seq]
        decline: str | None
        if seq != self.in_force or target["provisional"]:
            decline = "not_in_force"
        else:
            in_force_zone = zone_in(self.case, seq)
            refusal = (
                activation_of(self.case, in_force_zone)[1]
                if in_force_zone is not None
                else None
            )
            decline = adoption_decline(
                retired=m.retired,
                in_force_zone=in_force_zone,
                held_zone=zone_in(self.case, m.held_binding_seq),
                activates=in_force_zone is not None and refusal is None,
            )
        adopted = decline is None and event["commit"] == "committed"
        assert adopted == event["expect_adopted"], where
        if decline is not None:
            assert decline == expected_decline(self.case, event), where
        if adopted:
            assert m.trip_binding_seq is not None
            self.journal.append(
                {
                    "adoption": {
                        "trip_binding_seq": m.trip_binding_seq,
                        "trip_attempt_id": m.trip_attempt_id,
                        "binding_seq": seq,
                    }
                }
            )
            m.adopt(seq)

    def reading(self, event: dict, where: str) -> None:
        zone = zone_in(self.case, self.in_force)
        if zone is None:
            # No binding in force carries the zone: the reading reaches no
            # evaluation, as the registry delivers it to no zone.
            assert self.in_force == WITHHELD, where
            return
        point, refusal = activation_of(self.case, zone)
        assert refusal is None and point is not None, where
        verdict = evaluate_reading(
            event["value"],
            zone.unit,
            1.0,
            expected_unit=zone.unit,
            trip_point=point,
            range_min=zone.range_min,
            range_max=zone.range_max,
        )
        assert self.machine.observe(verdict).outcome is None, where

    def run(self) -> None:
        m = self.machine
        for index, event in enumerate(self.case["events"]):
            kind = event["event"]
            where = f"{self.case['name']} event {index} ({kind})"
            if kind in ("startup", "restart"):
                self.start()
            elif kind == "restart_inventory_advanced":
                self.in_force = WITHHELD
                self.start()
            elif kind == "retry_tick":
                self.retry(event, where)
            elif kind == "adoption_attempt":
                self.adopt(event, where)
            elif kind == "binding_replaced":
                self.in_force = event["binding_seq"]
                m.binding_replaced(self.in_force)
            elif kind == "reading":
                self.reading(event, where)
            elif kind == "reset_attempt":
                transition = m.reset()
                assert transition.refusal == event.get("expect_refusal"), where
                assert transition.outcome == event.get("expect_outcome"), where
                if transition.outcome is not None:
                    self.journal.append({"clear": True})
            elif kind == "orphan_retirement":
                transition = m.retire_orphan()
                assert transition.refusal == event.get("expect_refusal"), where
                assert transition.outcome is None, where
            else:
                raise AssertionError(f"unknown corpus event {kind}")
            assert_outcome(
                event,
                where,
                state=m.state,
                orphaned=m.orphaned,
                command_status=m.command_status,
                retired=m.retired,
                health=self.health(),
            )


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_case_through_the_machine(case: dict) -> None:
    check_fixture_activation(case)
    MachineDrive(case).run()


class FakeCommander:
    def __init__(self) -> None:
        self.outcome_calls: list[tuple[str, str]] = []
        self.startup_calls: list[str] = []
        self.accept = True

    async def command_outcome(self, zone_id: str, outcome: str) -> bool:
        self.outcome_calls.append((zone_id, outcome))
        return self.accept

    async def command_startup_de_energised(self, zone_id: str) -> bool:
        self.startup_calls.append(zone_id)
        return True


class CrashingJournal(TripJournal):
    """A journal whose adoption append dies before it commits."""

    crash = False

    async def append_adoption(self, *args: object, **kwargs: object) -> None:
        if self.crash:
            raise RuntimeError("process died before the adoption record committed")
        await super().append_adoption(*args, **kwargs)  # type: ignore[arg-type]


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[StateStore]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def zones_json(zones: list[AcceptedZone]) -> str:
    return json.dumps([asdict(z) for z in zones], sort_keys=True)


async def retain_bindings(store: StateStore, case: dict) -> None:
    """Every accepted binding the case retains, as the loader retains it. A
    provisional one goes to the provisional slot, never the retained set."""
    for binding in sorted(case["bindings"], key=lambda b: b["binding_seq"]):
        zones = [accepted_zone(zid, raw) for zid, raw in binding["zones"].items()]
        if not zones:
            continue
        fields = {
            "binding_seq": binding["binding_seq"],
            "canonical_hash": f"sha256:{binding['binding_seq']:064d}",
            "device_id": DEVICE,
            "inventory_generation": 1,
            "signer_id": "commissioning-key",
            "supersedes": None,
            "canonical_json": "{}",
            "signature": "[]",
            "zones_json": zones_json(zones),
        }
        if binding["provisional"]:
            await store.retain_provisional_binding(**fields)
        else:
            await store.retain_commissioned_binding(**fields)


async def seed_store_journal(journal: TripJournal, case: dict) -> None:
    trip = case["trip"]
    pair = (trip["zone_id"], trip["profile_id"])
    await journal.append_intent(
        *pair,
        attempt_id=trip["attempt_id"],
        binding_seq=trip["binding_seq"],
        outcome=OPEN,
        created_at_ms=1756684800000,
    )
    if trip["command_status"] != "command_pending":
        await journal.append_record(
            *pair,
            command_status=trip["command_status"],
            binding_seq=trip["binding_seq"],
            created_at_ms=1756684800001,
        )
        await journal.mark_resolved(*pair)


def registry_for(
    store: StateStore,
    case: dict,
    in_force: int,
    journal: TripJournal,
    commander: FakeCommander,
) -> SafetyRegistry:
    zone = zone_in(case, in_force)

    async def lookup(binding_seq: int, zone_id: str) -> AcceptedZone | None:
        return await retained_zone(store, DEVICE, binding_seq, zone_id)

    return SafetyRegistry(
        PROFILES,
        [zone] if zone is not None else [],
        journal,
        commander,
        binding_seq=in_force,
        retained_zone=lookup,
    )


class RegistryDrive:
    def __init__(self, case: dict, store: StateStore) -> None:
        self.case = case
        self.store = store
        self.pair = (case["trip"]["zone_id"], case["trip"]["profile_id"])
        self.journal = CrashingJournal(store)
        self.commander = FakeCommander()
        self.in_force = case["in_force_at_startup"]
        self.registry: SafetyRegistry | None = None
        self.attempt_ids = {case["trip"]["attempt_id"]}

    @property
    def live(self) -> SafetyRegistry:
        assert self.registry is not None
        return self.registry

    async def start(self) -> None:
        self.journal.crash = False
        self.registry = registry_for(
            self.store, self.case, self.in_force, self.journal, self.commander
        )
        await self.registry.restore()

    def view(self) -> dict:
        return self.live.health_snapshot()["pairs"]["/".join(self.pair)]

    async def entries(self) -> list[dict]:
        return (await self.journal.load(*self.pair))[1]

    async def retry(self, event: dict, where: str) -> None:
        self.commander.accept = event["driver_result"] == "accepted"
        calls = len(self.commander.outcome_calls)
        attempted = await self.live.retry_pending_once()
        assert attempted == (1 if event["expect_retry"] == "attempted" else 0), where
        if not attempted:
            assert len(self.commander.outcome_calls) == calls, where
            return
        assert self.commander.outcome_calls[calls:] == [(self.pair[0], OPEN)], where
        entries = await self.entries()
        intents = [e["intent"] for e in entries if "intent" in e]
        latest = intents[-1]
        assert latest["attempt_id"] not in self.attempt_ids, where
        self.attempt_ids.add(latest["attempt_id"])
        expected = event.get("expect_intent")
        if expected is None:
            return
        assert latest["binding_seq"] == expected["binding_seq"], where
        adoptions = [e["adoption"] for e in entries if "adoption" in e]
        provenance = (
            {
                "binding_seq": adoptions[-1]["trip_binding_seq"],
                "attempt_id": adoptions[-1]["trip_attempt_id"],
            }
            if adoptions
            else None
        )
        assert provenance == expected.get("adopted_from"), where
        records = [e["record"] for e in entries if "record" in e]
        assert records[-1]["binding_seq"] == expected["binding_seq"], where

    async def adopt(self, event: dict, where: str) -> None:
        self.journal.crash = event["commit"] == "crash_before_commit"
        calls = list(self.commander.outcome_calls)
        before = await self.entries()
        decisions = await self.live.adopt_orphans()
        adopted = self.pair in decisions and decisions[self.pair] is None
        assert adopted == event["expect_adopted"], where
        if not adopted and "declined_by" in event:
            assert decisions.get(self.pair) == registry_decline(self.case, event), where
        assert self.commander.outcome_calls == calls, where
        after = await self.entries()
        assert len(after) == len(before) + (1 if adopted else 0), where

    async def run(self) -> None:
        for index, event in enumerate(self.case["events"]):
            kind = event["event"]
            where = f"{self.case['name']} event {index} ({kind})"
            if kind in ("startup", "restart"):
                await self.start()
            elif kind == "restart_inventory_advanced":
                self.in_force = WITHHELD
                await self.start()
            elif kind == "binding_replaced":
                self.in_force = event["binding_seq"]
                await self.start()
            elif kind == "retry_tick":
                await self.retry(event, where)
            elif kind == "adoption_attempt":
                await self.adopt(event, where)
            elif kind == "reading":
                await self.live.observe_reading(
                    f"{self.pair[0]}-current", event["value"], "ampere", 1.0
                )
            elif kind in ("reset_attempt", "orphan_retirement"):
                # No production path resets or retires yet; the registry's
                # own machine is what such a path would move.
                machine = self.live._machines[self.pair]
                transition = (
                    machine.reset()
                    if kind == "reset_attempt"
                    else machine.retire_orphan()
                )
                assert transition.refusal == event.get("expect_refusal"), where
                assert transition.outcome == event.get("expect_outcome"), where
            else:
                raise AssertionError(f"unknown corpus event {kind}")
            view = self.view()
            assert_outcome(
                event,
                where,
                state=view["state"],
                orphaned=view["orphaned"],
                command_status=view["command_status"],
                retired=self.live._machines[self.pair].retired,
                health={
                    "latched": view["state"] == "tripped",
                    "binding_mismatch": view["binding_mismatch"],
                    "accepted_open_under_binding_in_force": view[
                        "accepted_open_under_binding_in_force"
                    ],
                },
            )
        assert all(outcome == OPEN for _, outcome in self.commander.outcome_calls)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
async def test_case_through_the_registry(case: dict, store: StateStore) -> None:
    await retain_bindings(store, case)
    await seed_store_journal(TripJournal(store), case)
    await RegistryDrive(case, store).run()


def test_the_corpus_covers_every_decline_the_contract_names() -> None:
    declined = {
        e["declined_by"]
        for c in CASES
        for e in c["events"]
        if e["event"] == "adoption_attempt"
        and not e["expect_adopted"]
        and "declined_by" in e
    }
    assert declined == {
        "actuator.identity.gpio_pin",
        "actuator.identity.active_high",
        "actuator.commissioned_mapping",
        "profile_inactive.not_eligible",
        "profile_inactive.unit_mismatch",
        "profile_inactive.parameter_mismatch",
        "profile_inactive.trip_point_unobservable",
        "zone_absent",
        "not_in_force",
        "not_retained",
        "retired",
    }


async def test_a_provisional_binding_is_never_in_force(store: StateStore) -> None:
    """provisional_binding_never_adopted: binding 5 carries the zone with an
    identical actuator but is provisional, so it is neither in force nor a
    retained binding adoption can read, and the orphan declines."""
    [case] = [c for c in CASES if c["name"] == "provisional_binding_never_adopted"]
    await retain_bindings(store, case)
    provisional = [b["binding_seq"] for b in case["bindings"] if b["provisional"]]
    assert provisional == [5]
    in_force = await store.get_commissioned_binding_in_force()
    assert in_force is not None and in_force["binding_seq"] not in provisional
    zone_id = case["trip"]["zone_id"]
    assert await retained_zone(store, DEVICE, 5, zone_id) is None
    assert await retained_zone(store, DEVICE, 3, zone_id) is not None
