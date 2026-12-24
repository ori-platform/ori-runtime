# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""commissioned-safety-binding/v3: a circuit leg records the sensor's response.

The proof corpus runs here through the real loader, each binding re-signed in
v3's form with a key the test controls. The hand-built cases hold the rule's
boundaries the corpus does not enumerate: the floor itself, the sign judged
for `positive_is_load_draw` alone, and the control path judged only where it
records readings.
"""

from __future__ import annotations

import copy
import json
import math
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Callable

import pytest

from ori.security.commissioning.anchors import CommissioningAnchors
from ori.security.commissioning.binding import (
    AcceptedBinding,
    AcceptedZone,
    BindingRefusedError,
    actuator_identity,
)
from ori.security.commissioning.loader import (
    BINDING_RELATIVE_PATH,
    CommissioningState,
    DeclaredInventory,
    _zones_json,
    load_commissioning_state,
)
from ori.security.commissioning.profiles import load_shipped_profile_set
from ori.state.store import StateStore
from tests.commissioning.signing import (
    EPHEMERAL_SEED,
    EPHEMERAL_SEED_OTHER,
    anchor_slot,
    fixture_sensor_sources,
    fixture_source_sha256,
    restated_in_v3,
    retained_as_v2,
)
from tests.golden.verify_commissioned_binding_vectors import run

VECTOR_DIR = Path(__file__).parent.parent / "vectors" / "commissioned_safety_binding"
V2 = json.loads((VECTOR_DIR / "binding-vectors-v2.json").read_text())
PROOFS = json.loads((VECTOR_DIR / "proof-vectors-v3.json").read_text())
ALL_CASES = PROOFS["cases"] + PROOFS["reject_cases"]
BASE = next(
    c
    for c in PROOFS["cases"]
    if c["name"] == "control_path_observation_without_readings_accepted"
)
FLOOR = BASE["binding"]["zones"][0]["sensor"]["noise_floor"]


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


_SENSOR_FIELDS = (
    "sensor_id",
    "quantity",
    "unit",
    "direction",
    "range_min",
    "range_max",
    "noise_floor",
    "calibration_ref",
)


def _declared_zones(retained: AcceptedBinding, ctx: dict[str, Any]) -> AcceptedBinding:
    """The retained binding holding the zones `accepted_zone_state` declares.

    A derived case may declare a retained state other than that of the binding
    its hash names; the corpus is decided under the declared context, so the
    loader is too. A zone the binding lacks takes its other fields from the first.
    """
    template = asdict(retained.zones[0])
    zones = []
    for zone_id, was in ctx["accepted_zone_state"].items():
        own = next(
            (asdict(z) for z in retained.zones if z.zone_id == zone_id), template
        )
        control_at = was.get("control_proof_at_ms")
        zones.append(
            AcceptedZone(
                **{
                    **own,
                    **{k: was["sensor"][k] for k in _SENSOR_FIELDS},
                    "zone_id": zone_id,
                    "identity": was["identity"],
                    "mapping": was["mapping"],
                    "proof_method": was.get("proof_method", own["proof_method"]),
                    "proof_performed_at_ms": was["proof_at_ms"],
                    "control_proof_method": was.get(
                        "control_proof_method",
                        None if control_at is None else "commanded_and_observed",
                    ),
                    "control_proof_performed_at_ms": control_at,
                    "source_sha256": fixture_source_sha256(was["sensor"]["sensor_id"]),
                }
            )
        )
    return replace(retained, zones=tuple(zones))


async def _retain_v2_in_force(store: StateStore, ctx: dict[str, Any]) -> None:
    """The v2 binding a revision case supersedes, retained as a v2 runtime kept it,
    with the zone state the case declares."""
    base = next(
        c for c in V2["cases"] if c["canonical_sha256"] == ctx["accepted_binding_hash"]
    )
    retained = _declared_zones(
        retained_as_v2(base["binding"], base["signature_b64"]), ctx
    )
    assert retained.binding_seq == ctx["accepted_binding_seq"]
    if all(zone.in_force_eligible for zone in retained.zones):
        await store.retain_commissioned_binding(
            binding_seq=retained.binding_seq,
            canonical_hash=retained.canonical_hash,
            device_id=retained.device_id,
            inventory_generation=retained.inventory_generation,
            signer_id=retained.signer_id,
            supersedes=retained.supersedes,
            canonical_json=retained.canonical_bytes.decode("utf-8"),
            signature=retained.signature,
            zones_json=_zones_json(retained),
        )
        return
    await _seed_retired_legacy_row(store, retained)


async def _seed_retired_legacy_row(
    store: StateStore, retained: AcceptedBinding
) -> None:
    """A zone retained with no control leg exists only as a legacy row, retired
    at startup as ineligible and still read as the newest binding."""
    conn = store._conn
    assert conn is not None
    sql = (
        "INSERT INTO commissioned_binding (binding_seq, canonical_hash, device_id, "
        "inventory_generation, signer_id, supersedes, canonical_json, signature, "
        "zones_json, accepted_at_ms, retired_at_ms) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1000, 1000)"
    )
    params = (
        retained.binding_seq,
        retained.canonical_hash,
        retained.device_id,
        retained.inventory_generation,
        retained.signer_id,
        retained.supersedes,
        retained.canonical_bytes.decode("utf-8"),
        retained.signature,
        _zones_json(retained),
    )
    await store._run_write(lambda: (conn.execute(sql, params), conn.commit()))


async def _load_case(
    case: dict, tmp_path: Path, store: StateStore
) -> CommissioningState:
    ctx = case["verifier_context"]
    if ctx["accepted_binding_seq"]:
        await _retain_v2_in_force(store, ctx)
    target = tmp_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(restated_in_v3(case["binding"], EPHEMERAL_SEED)))
    declared = ctx["declared_inventory"]
    return await load_commissioning_state(
        data_path=tmp_path,
        device_id=ctx["device_id"],
        anchors=CommissioningAnchors(
            current=anchor_slot(EPHEMERAL_SEED),
            previous=anchor_slot(EPHEMERAL_SEED_OTHER),
        ),
        provisioning_anchor={"ed25519": bytes.fromhex(ctx["provisioning_anchor_hex"])},
        inventory=DeclaredInventory(
            sensor_sources=fixture_sensor_sources(declared["sensor_ids"]),
            actuators=tuple(
                actuator_identity(a["kind"], a["identity"])
                for a in declared["actuators"]
            ),
        ),
        posture=ctx["deployment_posture"],
        profiles=load_shipped_profile_set(),
        store=store,
    )


@pytest.mark.parametrize("case", ALL_CASES, ids=lambda c: c["name"])
async def test_the_proof_corpus_through_the_loader(
    case: dict, tmp_path: Path, store: StateStore
) -> None:
    state = await _load_case(case, tmp_path, store)
    verdict = state.last_verdict
    assert verdict is not None
    if "reason" in case:
        assert (verdict.stage, verdict.reason) == (case["stage"], case["reason"])
        return
    assert (verdict.stage, verdict.reason) == ("accepted", "accepted")
    if case["expected_state"] == "in_force":
        assert state.in_force is not None
        assert state.in_force.binding_seq == case["binding"]["binding_seq"]
    else:
        assert state.provisional is not None and state.in_force is None


def _verdict(edit: Callable[[dict[str, Any]], None]) -> str:
    """The base case, edited, through the stages after `authority`."""
    b = copy.deepcopy(BASE["binding"])
    edit(b["zones"][0])
    try:
        run(b, BASE["verifier_context"])
    except BindingRefusedError as refusal:
        assert refusal.stage == "proof_consistency"
        return refusal.reason
    return "accepted"


def _readings(leg: str, pairs: list[tuple[float, float]] | None) -> Any:
    """Set (or, given None, remove) each observation's readings on one leg."""

    def edit(zone: dict[str, Any]) -> None:
        proof = zone["proof"]
        observations = (
            proof["observations"]
            if leg == "circuit"
            else proof["control_path"]["observations"]
        )
        for index, ob in enumerate(observations):
            ob.pop("sensor_before", None)
            ob.pop("sensor_after", None)
            if pairs is not None:
                ob["sensor_before"], ob["sensor_after"] = pairs[index]

    return edit


def _with_direction(direction: str, *edits: Any) -> Any:
    def edit(zone: dict[str, Any]) -> None:
        zone["sensor"]["direction"] = direction
        for each in edits:
            each(zone)

    return edit


ABOVE = math.nextafter(FLOOR, math.inf)
#: Open then close, each moving with the load.
WITH_LOAD = [(6.4, 0.02), (0.02, 6.4)]
AGAINST_LOAD = [(0.02, 6.4), (6.4, 0.02)]


@pytest.mark.parametrize("leg_name", ["circuit", "control"])
async def test_an_undemonstrated_retained_leg_holds_the_revision_to_no_time(
    leg_name: str, tmp_path: Path, store: StateStore
) -> None:
    """Nothing is retained for an undemonstrated leg, so an unchanged zone's
    leg dated before its recorded time is not stale (v3 *Change Lifecycle*)."""
    case = copy.deepcopy(
        next(
            c
            for c in PROOFS["cases"]
            if c["name"] == "unchanged_zone_legs_equal_to_retained_accepted"
        )
    )
    (was,) = case["verifier_context"]["accepted_zone_state"].values()
    proof = case["binding"]["zones"][0]["proof"]
    if leg_name == "circuit":
        was["proof_method"] = "undemonstrated"
        was["proof_at_ms"] = proof["performed_at_ms"] + 1
    else:
        was["control_proof_method"] = "undemonstrated"
        was["control_proof_at_ms"] = proof["control_path"]["performed_at_ms"] + 1
    state = await _load_case(case, tmp_path, store)
    assert state.last_verdict is not None
    verdict = (state.last_verdict.stage, state.last_verdict.reason)
    assert verdict == ("accepted", "accepted")


def test_the_base_case_is_accepted() -> None:
    assert _verdict(lambda zone: None) == "accepted"


def test_a_change_just_above_the_floor_is_accepted_and_at_it_refused() -> None:
    assert _verdict(_readings("circuit", [(ABOVE, 0.0), (0.0, ABOVE)])) == "accepted"
    assert (
        _verdict(_readings("circuit", [(ABOVE, 0.0), (0.0, FLOOR)]))
        == "proof_contradiction"
    )


def test_a_circuit_leg_without_readings_on_its_second_observation_is_refused() -> None:
    def edit(zone: dict[str, Any]) -> None:
        del zone["proof"]["observations"][1]["sensor_before"]
        del zone["proof"]["observations"][1]["sensor_after"]

    assert _verdict(edit) == "proof_contradiction"


def test_the_sign_is_judged_for_positive_is_load_draw() -> None:
    assert _verdict(_readings("circuit", AGAINST_LOAD)) == "proof_contradiction"


@pytest.mark.parametrize("direction", ["negative_is_load_draw", "bidirectional"])
def test_another_direction_is_judged_by_size_alone(direction: str) -> None:
    assert (
        _verdict(_with_direction(direction, _readings("circuit", AGAINST_LOAD)))
        == "accepted"
    )
    assert (
        _verdict(_with_direction(direction, _readings("control", AGAINST_LOAD)))
        == "accepted"
    )
    assert (
        _verdict(
            _with_direction(direction, _readings("circuit", [(FLOOR, 0.0), (0.0, 6.4)]))
        )
        == "proof_contradiction"
    )


def test_control_path_readings_are_judged_where_recorded() -> None:
    assert _verdict(_readings("control", None)) == "accepted"
    assert _verdict(_readings("control", WITH_LOAD)) == "accepted"
    assert _verdict(_readings("control", AGAINST_LOAD)) == "proof_contradiction"
    assert (
        _verdict(_readings("control", [(FLOOR, 0.0), (0.0, 6.4)]))
        == "proof_contradiction"
    )
