# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The binding loader: file beside the config in, binding in force out, retained."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from ori.security.commissioning import loader as loader_module
from ori.security.commissioning.anchors import CommissioningAnchors
from ori.security.commissioning.binding import (
    BINDING_POLICY,
    AcceptedBinding,
    actuator_identity,
    canonical_bytes,
    canonical_hash,
    declared_sensor_sources,
)
from ori.security.commissioning.loader import (
    BINDING_READ_LIMIT,
    BINDING_RELATIVE_PATH,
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
    restated_in_v3,
    retained_as_v2,
)

CORPUS = json.loads(
    (
        Path(__file__).parent.parent
        / "vectors"
        / "commissioned_safety_binding"
        / "binding-vectors-v2.json"
    ).read_text()
)


SEEDED_HASH = "sha256:" + "e" * 64


def _successor_of_seeded() -> dict[str, Any]:
    """Binding 4, superseding the seeded binding 3 with both legs taken after it
    (its sensor differs from the seeded zone's)."""
    binding = copy.deepcopy(ACCEPT["binding"])
    binding["binding_seq"], binding["supersedes"] = 4, SEEDED_HASH
    for zone in binding["zones"]:
        zone["proof"]["performed_at_ms"] += 3_600_000
        zone["proof"]["control_path"]["performed_at_ms"] += 3_600_000
    return restated_in_v3(binding, EPHEMERAL_SEED)


def _case(name: str) -> dict[str, Any]:
    return next(c for c in CORPUS["cases"] if c["name"] == name)


# Both legs proven on a single local-GPIO zone: the only published shape that
# reaches in force, and therefore the only one that licenses actuation.
ACCEPT = _case("local_gpio_control_path_proven_is_in_force")
CTX = ACCEPT["verifier_context"]
# Verified, retained, reported, never in force: no zone carries a control leg.
PROVISIONAL = _case("two_zone_site_correctly_bound")
PROVISIONAL_CTX = PROVISIONAL["verifier_context"]
ENVELOPE = restated_in_v3(ACCEPT["binding"], EPHEMERAL_SEED)
ACCEPT_HASH = canonical_hash(ENVELOPE["binding"])


def _anchors() -> CommissioningAnchors:
    return CommissioningAnchors(
        current=anchor_slot(EPHEMERAL_SEED), previous=anchor_slot(EPHEMERAL_SEED_OTHER)
    )


def _inventory() -> DeclaredInventory:
    declared = CTX["declared_inventory"]
    return DeclaredInventory(
        sensor_sources=fixture_sensor_sources(declared["sensor_ids"]),
        actuators=tuple(
            actuator_identity(a["kind"], a["identity"]) for a in declared["actuators"]
        ),
    )


def _envelope() -> dict[str, Any]:
    return copy.deepcopy(ENVELOPE)


def _write(data_path: Path, envelope: dict[str, Any]) -> Path:
    target = data_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(envelope))
    return target


async def _load(data_path: Path, store: StateStore, **overrides: Any):
    kwargs: dict[str, Any] = dict(
        data_path=data_path,
        device_id=CTX["device_id"],
        anchors=_anchors(),
        provisioning_anchor={"ed25519": bytes.fromhex(CTX["provisioning_anchor_hex"])},
        inventory=_inventory(),
        posture="production",
        profiles=load_shipped_profile_set(),
        store=store,
    )
    kwargs.update(overrides)
    return await load_commissioning_state(**kwargs)


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def test_a_valid_binding_is_accepted_retained_and_licenses_actuation(
    tmp_path: Path, store: StateStore
) -> None:
    _write(tmp_path, _envelope())
    state = await _load(tmp_path, store)
    assert state.in_force is not None
    assert state.in_force.binding_seq == 1
    assert state.in_force.canonical_hash == ACCEPT_HASH
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "accepted",
        "accepted",
    )
    assert state.actuation_licensed
    zone = state.zone_for_local_gpio(26)
    assert zone is not None and zone.identity["active_high"] is False
    assert zone.mapping["open_protected_circuit"] == "de_energised"
    retained = await store.get_commissioned_binding_in_force()
    assert retained is not None and retained["canonical_hash"] == ACCEPT_HASH
    health = state.health()
    assert health["binding_seq"] == 1 and health["actuation_licensed"] is True
    assert {z["zone_id"] for z in health["zones"]} == {
        z["zone_id"] for z in ACCEPT["binding"]["zones"]
    }


async def test_a_restart_reloads_the_binding_in_force_from_the_store(
    tmp_path: Path, store: StateStore
) -> None:
    path = _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    path.unlink()
    state = await _load(tmp_path, store)
    assert state.in_force is not None and state.in_force.binding_seq == 1
    assert state.last_verdict is None
    assert state.actuation_licensed
    assert state.problems == []


async def test_the_file_already_in_force_is_not_re_decided(
    tmp_path: Path, store: StateStore
) -> None:
    _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None and state.last_verdict.reason == "accepted"
    assert state.last_verdict.binding_seq == 1
    history = await store.commissioned_binding_history()
    assert [h["binding_seq"] for h in history] == [1]


async def test_a_refused_document_leaves_the_binding_in_force_unchanged(
    tmp_path: Path, store: StateStore
) -> None:
    _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    tampered = _envelope()
    tampered["binding"]["binding_seq"] = 2
    tampered["binding"]["supersedes"] = ACCEPT_HASH
    tampered["binding"]["zones"][0]["actuator"]["identity"]["active_high"] = True
    _write(tmp_path, tampered)
    state = await _load(tmp_path, store)
    assert state.in_force is not None and state.in_force.binding_seq == 1
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "signature",
        "bad_signature",
    )
    assert state.last_verdict.binding_seq == 2
    assert state.actuation_licensed


async def test_a_different_body_under_the_retained_signature_is_verified_not_shortcut(
    tmp_path: Path, store: StateStore
) -> None:
    """The in-force shortcut compares signed bytes, never the signature alone."""
    _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    other = _envelope()
    other["binding"]["reason"] = "re-signed elsewhere"
    _write(tmp_path, other)
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "signature",
        "bad_signature",
    )
    assert state.in_force is not None and state.in_force.binding_seq == 1


async def test_no_binding_with_declared_actuators_is_unlicensed_and_reported(
    tmp_path: Path, store: StateStore
) -> None:
    state = await _load(tmp_path, store)
    assert state.in_force is None
    assert not state.actuation_licensed
    assert "binding_missing" in state.problems
    assert state.health()["binding_seq"] == 0
    assert state.health()["last_verdict"] is None


async def test_no_binding_and_no_actuators_licenses_nothing_and_needs_nothing(
    tmp_path: Path, store: StateStore
) -> None:
    state = await _load(
        tmp_path,
        store,
        inventory=DeclaredInventory(
            sensor_sources=fixture_sensor_sources(["x"]), actuators=()
        ),
    )
    assert state.actuation_licensed
    assert state.problems == []


async def test_an_unreadable_file_is_a_parse_refusal_not_a_crash(
    tmp_path: Path, store: StateStore
) -> None:
    target = tmp_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True)
    target.write_text("{not json")
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "parses",
        "malformed",
    )
    assert state.in_force is None


async def test_a_retained_binding_for_another_device_is_not_in_force(
    tmp_path: Path, store: StateStore
) -> None:
    _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    state = await _load(tmp_path, store, device_id="some-other-device")
    assert state.in_force is None
    assert "retained_binding_for_another_device" in state.problems


async def test_undemonstrated_zones_are_refused_under_hardened_posture_only(
    tmp_path: Path, store: StateStore
) -> None:
    case = next(
        c
        for c in CORPUS["cases"]
        if c["name"] == "undemonstrated_zone_accepted_in_development"
    )
    ctx = case["verifier_context"]
    _write(tmp_path, restated_in_v3(case["binding"], EPHEMERAL_SEED))
    common: dict[str, Any] = dict(
        device_id=ctx["device_id"],
        anchors=CommissioningAnchors(
            current=anchor_slot(EPHEMERAL_SEED), previous=None
        ),
        provisioning_anchor={"ed25519": bytes.fromhex(ctx["provisioning_anchor_hex"])},
        inventory=DeclaredInventory(
            sensor_sources=fixture_sensor_sources(
                ctx["declared_inventory"]["sensor_ids"]
            ),
            actuators=tuple(
                actuator_identity(a["kind"], a["identity"])
                for a in ctx["declared_inventory"]["actuators"]
            ),
        ),
    )
    hardened = await _load(tmp_path, store, posture="production", **common)
    assert hardened.in_force is None
    assert hardened.last_verdict is not None
    assert hardened.last_verdict.reason == "undemonstrated_binding"
    development = await _load(tmp_path, store, posture="development", **common)
    assert development.last_verdict is not None
    assert development.last_verdict.reason == "accepted"
    assert development.in_force is None
    assert development.provisional is not None
    assert not development.actuation_licensed
    assert all(
        z["availability"] == "unavailable" and z["state"] == "provisional"
        for z in development.health()["zones"]
    )


def _write_text(data_path: Path, text: str) -> Path:
    target = data_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return target


@pytest.mark.parametrize(
    "duplicate",
    [
        ('"binding_seq": 1', '"binding_seq": 5, "binding_seq": 1'),
        ('"v": 1', '"v": 1, "v": 1'),
        ('"gpio_pin": 26', '"gpio_pin": 27, "gpio_pin": 26'),
        ('"signatures": [', '"signatures": ["x"], "signatures": ['),
    ],
    ids=["different_values", "equal_values", "nested", "envelope"],
)
async def test_a_duplicate_key_is_refused_before_anything_is_read(
    tmp_path: Path, store: StateStore, duplicate: tuple[str, str]
) -> None:
    """A last-wins decoder would verify the signature over the surviving value.

    The file with `"binding_seq": 5, "binding_seq": 1` decodes to the accepted
    document and verifies against its signature; a first-wins parser on a
    device reads 5 from the same bytes. So the wire form is refused during
    parsing, whichever value survives and even when both are equal.
    """
    _write(tmp_path, _envelope())
    accepted = await _load(tmp_path, store)
    assert accepted.in_force is not None
    text = json.dumps(_envelope(), indent=1)
    old, new = duplicate
    assert old in text
    _write_text(tmp_path, text.replace(old, new, 1))
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "parses",
        "malformed",
    )
    assert state.in_force is not None
    assert state.in_force.canonical_hash == accepted.in_force.canonical_hash


async def test_a_file_nested_past_the_recursion_limit_is_a_parse_refusal(
    tmp_path: Path, store: StateStore
) -> None:
    """json.loads raises RecursionError here, and that is not a ValueError."""
    _write(tmp_path, _envelope())
    accepted = await _load(tmp_path, store)
    _write_text(tmp_path, "[" * 200_000)
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "parses",
        "malformed",
    )
    assert state.in_force is not None and accepted.in_force is not None
    assert state.in_force.canonical_hash == accepted.in_force.canonical_hash


async def test_a_verifier_error_leaves_the_binding_in_force_and_is_reported(
    tmp_path: Path, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verifier defect degrades one document, never the runtime.

    The contract's verdict for input that breaks the verifier is malformed and
    the binding in force is unchanged; the problem marker keeps it visible that
    no grammar check decided this.
    """
    _write(tmp_path, _envelope())
    accepted = await _load(tmp_path, store)
    revised = _envelope()
    revised["binding"]["binding_seq"] = 2
    _write(tmp_path, revised)

    def _broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("verifier defect")

    monkeypatch.setattr(
        "ori.security.commissioning.loader.verify_binding_envelope", _broken
    )
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "parses",
        "malformed",
    )
    assert state.last_verdict.binding_seq == 2
    assert "binding_verifier_error" in state.problems
    assert state.in_force is not None and accepted.in_force is not None
    assert state.in_force.canonical_hash == accepted.in_force.canonical_hash


async def _seed_row(store: StateStore, table: str, zones_json: str) -> None:
    if table == "commissioned_binding":
        sql = (
            "INSERT INTO commissioned_binding (binding_seq, canonical_hash, "
            "device_id, inventory_generation, signer_id, supersedes, "
            "canonical_json, signature, zones_json, accepted_at_ms, retired_at_ms) "
            "VALUES (3, ?, ?, 1, 's', NULL, '{}', 'ed25519:x', ?, 1000, NULL)"
        )
    else:
        sql = (
            "INSERT INTO commissioned_binding_provisional (id, binding_seq, "
            "canonical_hash, device_id, inventory_generation, signer_id, "
            "supersedes, canonical_json, signature, zones_json, verified_at_ms) "
            "VALUES (1, 3, ?, ?, 1, 's', NULL, '{}', 'ed25519:x', ?, 1000)"
        )
    conn = store._conn
    assert conn is not None
    await store._run_write(
        lambda: (
            conn.execute(sql, (SEEDED_HASH, CTX["device_id"], zones_json)),
            conn.commit(),
        )
    )


@pytest.mark.parametrize(
    "table", ["commissioned_binding", "commissioned_binding_provisional"]
)
@pytest.mark.parametrize(
    "zones_json",
    ["not json", "null", "7", "[null]", '[{"kind": "local_gpio"}]'],
    ids=["not_json", "null", "a_number", "a_null_zone", "a_zone_missing_fields"],
)
async def test_an_unreadable_retained_row_does_not_stop_the_load(
    tmp_path: Path, store: StateStore, table: str, zones_json: str
) -> None:
    """Aborting over a stored record would take Tier D protection with it."""
    await _seed_row(store, table, zones_json)
    state = await _load(tmp_path, store)
    assert state.in_force is None and state.provisional is None
    assert not state.actuation_licensed
    assert "retained_binding_unreadable" in state.problems


async def test_a_zone_whose_identity_cannot_be_formed_is_unreadable(
    tmp_path: Path, store: StateStore
) -> None:
    """It constructs and then raises where identity is compared, not before."""
    zone = {
        "zone_id": "bench",
        "sensor_id": "s",
        "quantity": "current",
        "unit": "ampere",
        "direction": "positive_is_load_draw",
        "range_min": 0.0,
        "range_max": 100.0,
        "noise_floor": 0.05,
        "calibration_ref": "b",
        "rated_capacity_parameter": "rated_capacity_amps",
        "rated_capacity_value": 10.0,
        "kind": "local_gpio",
        "identity": None,
        "mapping": {},
        "proof_method": "actuate_and_observe",
        "proof_performed_at_ms": 1,
    }
    await _seed_row(store, "commissioned_binding", json.dumps([zone]))
    state = await _load(tmp_path, store)
    assert state.in_force is None
    assert "retained_binding_unreadable" in state.problems


async def test_a_proven_zone_in_the_provisional_record_is_still_unavailable(
    tmp_path: Path, store: StateStore
) -> None:
    """Availability is whether the mapping may be commanded, not how well it proved."""
    _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    proven = await store.get_commissioned_binding_in_force()
    assert proven is not None
    await store.retire_commissioned_binding_in_force()
    await _seed_row(store, "commissioned_binding_provisional", proven["zones_json"])
    (tmp_path / BINDING_RELATIVE_PATH).unlink()
    state = await _load(tmp_path, store)
    assert state.in_force is None and state.provisional is not None
    assert not state.actuation_licensed
    assert state.zone_for_local_gpio(26) is None
    (zone,) = state.health()["zones"]
    assert zone["state"] == "provisional"
    assert zone["availability"] == "unavailable"


def _legacy_zone() -> dict[str, Any]:
    """The retained shape before the control leg existed: no leg fields at all."""
    return {
        "zone_id": "bench",
        "sensor_id": "load-current-main",
        "quantity": "current",
        "unit": "ampere",
        "direction": "positive_is_load_draw",
        "range_min": 0.0,
        "range_max": 100.0,
        "noise_floor": 0.05,
        "calibration_ref": "bench",
        "rated_capacity_parameter": "rated_capacity_amps",
        "rated_capacity_value": 10.0,
        "kind": "local_gpio",
        "identity": {"gpio_pin": 26, "active_high": False},
        "mapping": {
            "open_protected_circuit": "de_energised",
            "close_protected_circuit": "energised",
            "de_energised_terminal_state": "open",
        },
        "proof_method": "actuate_and_observe",
        "proof_performed_at_ms": 1800000000000,
    }


async def test_a_legacy_in_force_row_becomes_provisional_with_no_file_present(
    tmp_path: Path, store: StateStore
) -> None:
    """The upgrade path, which is the only way this row exists.

    Retiring it alone would leave the device holding nothing: no per-zone
    unavailable record to report, and no document for the proof operation that
    closes the leg to act on. It is migrated, then retired.
    """
    await _seed_row(store, "commissioned_binding", json.dumps([_legacy_zone()]))
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()

    state = await _load(tmp_path, store)

    assert state.in_force is None
    assert state.provisional is not None and state.provisional.binding_seq == 3
    assert not state.actuation_licensed
    assert state.zone_for_local_gpio(26) is None
    assert "retained_binding_not_in_force" in state.problems
    assert await store.get_commissioned_binding_in_force() is None
    held = await store.get_provisional_binding()
    assert held is not None and held["binding_seq"] == 3
    (zone,) = state.health()["zones"]
    assert zone["state"] == "provisional"
    assert zone["availability"] == "unavailable"
    assert zone["control_path_proof"] is None
    assert state.health()["binding_seq"] == 0

    # Idempotent: the second start reads the provisional record and nothing else.
    again = await _load(tmp_path, store)
    assert again.in_force is None
    assert again.provisional is not None and again.provisional.binding_seq == 3
    assert "retained_binding_not_in_force" not in again.problems
    history = await store.commissioned_binding_history()
    assert [(h["binding_seq"], h["retired_at_ms"] is not None) for h in history] == [
        (3, True)
    ]


async def test_a_migrated_row_is_replaced_when_a_proven_document_arrives(
    tmp_path: Path, store: StateStore
) -> None:
    """Proving the leg is a new document, and it supersedes the provisional record.

    The retired row stays the predecessor: the successor's `binding_seq`
    exceeds it and its `supersedes` names it.
    """
    await _seed_row(store, "commissioned_binding", json.dumps([_legacy_zone()]))
    migrated = await _load(tmp_path, store)
    assert migrated.provisional is not None

    _write(tmp_path, _successor_of_seeded())
    state = await _load(tmp_path, store)

    assert state.in_force is not None and state.provisional is None
    assert state.actuation_licensed
    assert await store.get_provisional_binding() is None
    (zone,) = state.health()["zones"]
    assert zone["state"] == "in_force" and zone["availability"] == "available"


@pytest.mark.parametrize("table_state", ["retired_ineligible", "retired_superseded"])
async def test_a_binding_no_fresher_than_a_retired_one_is_stale(
    tmp_path: Path, store: StateStore, table_state: str
) -> None:
    """Freshness reads the newest retained binding, retired or not, so retiring
    the binding in force never lets an older document come into force after it."""
    await _seed_row(store, "commissioned_binding", json.dumps([_legacy_zone()]))
    if table_state == "retired_superseded":
        await store.retire_commissioned_binding_in_force()
    await _load(tmp_path, store)
    assert await store.get_commissioned_binding_in_force() is None

    _write(tmp_path, _envelope())  # binding_seq 1, naming no predecessor
    state = await _load(tmp_path, store)

    assert state.in_force is None
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "freshness",
        "stale",
    )
    assert await store.get_commissioned_binding_in_force() is None


async def test_a_newer_binding_for_another_device_does_not_reset_freshness(
    tmp_path: Path, store: StateStore
) -> None:
    """Freshness is per device: another device's newer row is not this device's
    predecessor, so this device's successor to its retired binding applies."""
    await _seed_row(store, "commissioned_binding", json.dumps([_legacy_zone()]))
    await _load(tmp_path, store)  # retires this device's legacy binding 3
    await store.retain_commissioned_binding(
        binding_seq=10,
        canonical_hash="sha256:" + "f" * 64,
        device_id="some-other-device",
        inventory_generation=1,
        signer_id="commissioning-test",
        supersedes=None,
        canonical_json="{}",
        signature="ed25519:x",
        zones_json=json.dumps(
            [
                {
                    "kind": "local_gpio",
                    "proof_method": "actuate_and_observe",
                    "control_proof_method": "commanded_and_observed",
                }
            ]
        ),
    )

    _write(tmp_path, _successor_of_seeded())
    state = await _load(tmp_path, store)

    assert state.in_force is not None and state.in_force.binding_seq == 4


async def test_an_unreadable_newest_binding_refuses_the_presented_one(
    tmp_path: Path, store: StateStore
) -> None:
    """Freshness cannot be shown against a row that cannot be read, so the
    presented document is refused rather than judged against no predecessor."""
    await _seed_row(store, "commissioned_binding", "not json")

    _write(tmp_path, _envelope())
    state = await _load(tmp_path, store)

    assert state.in_force is None
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "freshness",
        "stale",
    )
    assert "retained_binding_unreadable" in state.problems


async def test_a_legacy_row_does_not_overwrite_an_existing_provisional_record(
    tmp_path: Path, store: StateStore
) -> None:
    """The provisional slot holds one record, so migration must not clobber it.

    A record already there was verified under the current rules, both legs
    assessed. A legacy in-force row was accepted under rules that no longer
    suffice and survives as a retired audit row either way, so the existing
    record wins and the legacy one is retired without being migrated.
    """
    # A provisional record already held, with its own distinguishable identity.
    kept_hash = "sha256:" + "b" * 64
    await store.retain_provisional_binding(
        binding_seq=9,
        canonical_hash=kept_hash,
        device_id=CTX["device_id"],
        inventory_generation=1,
        signer_id="commissioning-test",
        supersedes=None,
        canonical_json="{}",
        signature="ed25519:x",
        zones_json=json.dumps([_legacy_zone()]),
    )
    held_before = await store.get_provisional_binding()
    assert held_before is not None and held_before["canonical_hash"] == kept_hash

    # Now a legacy in-force row appears alongside it, with a different identity.
    await _seed_row(store, "commissioned_binding", json.dumps([_legacy_zone()]))
    legacy = await store.get_commissioned_binding_in_force()
    assert legacy is not None and legacy["canonical_hash"] != kept_hash

    state = await _load(tmp_path, store)

    held_after = await store.get_provisional_binding()
    assert held_after is not None
    assert held_after["canonical_hash"] == kept_hash, (
        "the existing provisional record was overwritten by the legacy row"
    )
    assert held_after["binding_seq"] == 9
    assert state.provisional is not None
    assert state.provisional.canonical_hash == kept_hash
    assert state.in_force is None
    assert not state.actuation_licensed
    assert "retained_binding_not_in_force" in state.problems
    # The legacy row is still retired, and kept for audit.
    assert await store.get_commissioned_binding_in_force() is None
    history = await store.commissioned_binding_history()
    assert 3 in [h["binding_seq"] for h in history]


async def test_a_foreign_provisional_record_is_not_overwritten_by_migration(
    tmp_path: Path, store: StateStore
) -> None:
    """Unusable here is not the same as absent.

    A provisional record for another device cannot be adopted, but it is still
    a record. Treating the slot as free on an identity mismatch would destroy it
    at exactly the moment its provenance is in question.
    """
    foreign_hash = "sha256:" + "c" * 64
    await store.retain_provisional_binding(
        binding_seq=11,
        canonical_hash=foreign_hash,
        device_id="some-other-device",
        inventory_generation=1,
        signer_id="commissioning-test",
        supersedes=None,
        canonical_json="{}",
        signature="ed25519:x",
        zones_json=json.dumps([_legacy_zone()]),
    )
    await _seed_row(store, "commissioned_binding", json.dumps([_legacy_zone()]))
    legacy = await store.get_commissioned_binding_in_force()
    assert legacy is not None and legacy["canonical_hash"] != foreign_hash

    state = await _load(tmp_path, store)

    held = await store.get_provisional_binding()
    assert held is not None
    assert held["canonical_hash"] == foreign_hash, (
        "a provisional record for another device was destroyed by migration"
    )
    assert held["binding_seq"] == 11
    # Unusable here, so it is reported and never adopted.
    assert state.provisional is None
    assert "retained_binding_for_another_device" in state.problems
    # The local legacy row still leaves force, and stays for audit.
    assert state.in_force is None
    assert not state.actuation_licensed
    assert "retained_binding_not_in_force" in state.problems
    assert await store.get_commissioned_binding_in_force() is None
    assert 3 in [h["binding_seq"] for h in await store.commissioned_binding_history()]


async def test_a_refused_bindings_path_is_escaped_in_the_warning(
    tmp_path: Path, store: StateStore, caplog: Any
) -> None:
    """A refusal is read at the moment an operator distrusts least.

    The path in it is the configuration directory's, which is built from
    values the configuration signature does not cover, so it is rendered
    rather than handed to the terminal to act on.
    """
    data_path = tmp_path / "site\x1b[2K"
    data_path.mkdir()
    target = data_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{ not a document")

    with caplog.at_level("WARNING"):
        state = await _load(data_path, store)

    assert state.last_verdict is not None
    assert state.last_verdict.reason == "malformed"
    emitted = "\n".join(record.getMessage() for record in caplog.records)
    assert "\x1b" not in emitted
    assert "\\x1b[2K" in emitted


V3_CORPUS = json.loads(
    (
        Path(__file__).parent.parent
        / "vectors"
        / "commissioned_safety_binding"
        / "signature-set-vectors-v3.json"
    ).read_text()
)


async def _retain_as_v2(store: StateStore, *, sources: bool = True) -> AcceptedBinding:
    """The v2 corpus binding retained in force the way a v2 runtime retained it;
    without `sources`, as a row retained before a sensor bound its source."""
    retained = retained_as_v2(ACCEPT["binding"], ACCEPT["signature_b64"])
    if not sources:
        retained = replace(
            retained,
            zones=tuple(replace(z, source_sha256=None) for z in retained.zones),
        )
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
    return retained


async def test_a_v2_binding_in_force_stays_in_force_beside_its_own_v2_file(
    tmp_path: Path, store: StateStore
) -> None:
    """The file in v2's form is refused at parses, the binding in force kept whole."""
    retained = await _retain_as_v2(store)
    assert retained.canonical_hash == ACCEPT["canonical_sha256"]
    _write(
        tmp_path,
        {
            "binding": ACCEPT["binding"],
            "signature": "ed25519:" + ACCEPT["signature_b64"],
        },
    )
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "parses",
        "malformed",
    )
    assert state.in_force is not None
    assert state.in_force.canonical_hash == ACCEPT["canonical_sha256"]
    assert state.actuation_licensed
    assert [h["binding_seq"] for h in await store.commissioned_binding_history()] == [1]


async def test_a_revision_carrying_legs_over_a_row_with_no_source_is_stale(
    tmp_path: Path, store: StateStore
) -> None:
    """A retained sensor with no source is not the revision's sensor: its legs
    cannot be carried."""
    await _retain_as_v2(store, sources=False)
    revision = copy.deepcopy(ACCEPT["binding"])
    revision["binding_seq"] = 2
    revision["supersedes"] = ACCEPT["canonical_sha256"]
    _write(tmp_path, restated_in_v3(revision, EPHEMERAL_SEED))
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "proof_consistency",
        "stale_proof",
    )


async def test_a_revision_carrying_legs_over_the_same_source_is_accepted(
    tmp_path: Path, store: StateStore
) -> None:
    await _retain_as_v2(store)
    revision = copy.deepcopy(ACCEPT["binding"])
    revision["binding_seq"] = 2
    revision["supersedes"] = ACCEPT["canonical_sha256"]
    _write(tmp_path, restated_in_v3(revision, EPHEMERAL_SEED))
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert state.last_verdict.reason == "accepted", state.last_verdict


async def test_a_v3_revision_supersedes_a_v2_binding_in_force(
    tmp_path: Path, store: StateStore
) -> None:
    await _retain_as_v2(store, sources=False)
    revision = copy.deepcopy(ACCEPT["binding"])
    revision["binding_seq"] = 2
    revision["supersedes"] = ACCEPT["canonical_sha256"]
    revision["zones"][0]["proof"]["performed_at_ms"] += 1
    revision["zones"][0]["proof"]["control_path"]["performed_at_ms"] += 1
    _write(tmp_path, restated_in_v3(revision, EPHEMERAL_SEED))
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    assert state.last_verdict.reason == "accepted", state.last_verdict
    assert state.in_force is not None and state.in_force.binding_seq == 2
    assert state.in_force.signature.startswith('["ed25519:')


async def test_the_loader_verifies_under_the_policy_the_release_builds_in(
    tmp_path: Path, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Any] = []
    real = loader_module.verify_binding_envelope

    def _spy(document: Any, context: Any) -> Any:
        seen.append(context.policy)
        return real(document, context)

    monkeypatch.setattr(loader_module, "verify_binding_envelope", _spy)
    _write(tmp_path, _envelope())
    await _load(tmp_path, store)
    assert seen == [BINDING_POLICY]


async def test_the_largest_corpus_binding_loads_intact(
    tmp_path: Path, store: StateStore
) -> None:
    """The file loader's measurement: a 9,687-byte binding, verified and retained whole."""
    case = next(c for c in V3_CORPUS["cases"] if c["name"] == "binding_s1_dual_signed")
    data = case["message"].encode("utf-8")
    assert len(data) == case["size"] >= 9_687
    target = tmp_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    ctx = case["context"]
    anchors = ctx["anchors"]
    state = await _load(
        tmp_path,
        store,
        device_id=ctx["device_id"],
        anchors=CommissioningAnchors(
            current=_slot(anchors["commissioning_anchor_current"]),
            previous=_slot(anchors["commissioning_anchor_previous"]),
        ),
        provisioning_anchor=_slot(anchors["provisioning_anchor"]),
        inventory=DeclaredInventory(
            sensor_sources=declared_sensor_sources(
                ctx["declared_inventory"]["sensor_ids"],
                ctx["declared_inventory"]["sensor_sources"],
            ),
            actuators=tuple(
                actuator_identity(a["kind"], a["identity"])
                for a in ctx["declared_inventory"]["actuators"]
            ),
        ),
    )
    assert state.last_verdict is not None
    assert state.last_verdict.reason == "accepted", state.last_verdict
    assert state.provisional is not None
    assert state.provisional.canonical_bytes.hex() == case["canonical_hex"]
    retained = await store.get_provisional_binding()
    assert retained is not None
    assert retained["signature"] == canonical_bytes(
        json.loads(case["message"])["signatures"]
    ).decode("utf-8")


def _slot(value: dict[str, str]) -> dict[str, bytes]:
    return {name: base64.b64decode(text) for name, text in value.items()}


@pytest.mark.parametrize("over", [0, 1], ids=["at-the-limit", "one-over"])
async def test_the_read_limit_admits_exactly_its_size(
    tmp_path: Path, store: StateStore, over: int
) -> None:
    text = json.dumps(_envelope())
    padded = text[:-1] + " " * (BINDING_READ_LIMIT - len(text) + over) + "}"
    assert len(padded.encode("utf-8")) == BINDING_READ_LIMIT + over
    _write_text(tmp_path, padded)
    state = await _load(tmp_path, store)
    assert state.last_verdict is not None
    if over:
        assert (state.last_verdict.stage, state.last_verdict.reason) == (
            "parses",
            "malformed",
        )
        assert state.in_force is None
    else:
        assert state.last_verdict.reason == "accepted"
        assert state.in_force is not None


async def test_an_oversized_or_undecodable_file_leaves_the_binding_in_force(
    tmp_path: Path, store: StateStore
) -> None:
    _write(tmp_path, _envelope())
    accepted = await _load(tmp_path, store)
    assert accepted.in_force is not None
    target = tmp_path / BINDING_RELATIVE_PATH
    for data in (b" " * (BINDING_READ_LIMIT + 1), b'{"binding":"\xff"}'):
        target.write_bytes(data)
        state = await _load(tmp_path, store)
        assert state.last_verdict is not None
        assert (state.last_verdict.stage, state.last_verdict.reason) == (
            "parses",
            "malformed",
        )
        assert state.in_force is not None
        assert state.in_force.canonical_hash == accepted.in_force.canonical_hash
        assert state.actuation_licensed


@pytest.mark.parametrize(
    ("verdict", "stage"), [("inventory_ahead", "composition"), ("stale", "freshness")]
)
async def test_a_binding_the_set_does_not_accept_is_not_put_in_force(
    tmp_path: Path, store: StateStore, verdict: str, stage: str
) -> None:
    """Verified, and held pending or refused by the configuration set: the
    binding in force stays as it was, and the store retains nothing."""
    retained: list[int] = []

    async def commit(
        binding: AcceptedBinding, retain: Callable[[], Awaitable[None]]
    ) -> str:
        retained.append(binding.binding_seq)
        return verdict

    _write(tmp_path, _envelope())
    state = await _load(tmp_path, store, commit=commit)
    assert retained == [1]
    assert state.in_force is None and not state.actuation_licensed
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (stage, verdict)
    assert await store.get_commissioned_binding_in_force() is None
