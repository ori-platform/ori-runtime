# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Reconstruct every `ori-specs/evidence/v2` vector from its documented inputs.

These are the runtime's conformance fixtures. The runtime is
a second producer of the evidence chain format, and the contract's
vectors are what "producing it correctly" means, byte for byte.

Nothing here imports whatever generated the vectors. Every value is rebuilt
from the inputs each vector publishes — the genesis preimage, the namespace
URI, the per-event name format, the canonical rules, the seeds — so a vector
that documents one derivation and was produced by another fails.

What this does *not* establish: cross-language agreement. These vectors were
generated in Python and this reconstruction is also Python, so passing proves
the derivations are self-consistent and reproducible, not that a Rust or C
implementation reaches the same bytes. That remains open under
the verifier's own tracking issue, and `evidence/v2` stays a design target until it
lands.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import pathlib
import re
import unicodedata
import uuid
from collections.abc import Callable

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

VECTORS = pathlib.Path(__file__).parent.parent / "vectors" / "evidence"

# From ori-specs evidence/v2.md. Restated rather than imported: a conformance
# test that reads its expectations from the thing under test proves nothing.
SCHEMA_VERSION = "ori.evidence.v2"
GENESIS_PREIMAGE = "ori.evidence.genesis.v2"
ROTATION_CONTEXT = "ori.evidence.rotation.v2"
NAMESPACE_URI = "https://oriplatform.dev/specs/evidence/v2/event-id"
INTEGER_MAX = 9007199254740991
ENVELOPE_FIELDS = frozenset(
    {
        "device_id",
        "emitted_at_ms",
        "event_id",
        "event_type",
        "payload",
        "prev_event_hash",
        "schema_version",
        "sequence_num",
    }
)


def load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text())


def canonical(value) -> bytes:
    """The contract's canonical form. Sorting is recursive; `sort_keys` does that."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def in_number_zone(value) -> bool:
    """The D-011 agreement zone, where CPython and serde_json emit identical bytes."""
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return abs(value) <= INTEGER_MAX
    if isinstance(value, float):
        if not math.isfinite(value):
            return False
        magnitude = abs(value)
        return magnitude == 0.0 or 1e-4 <= magnitude < 1e16
    if isinstance(value, dict):
        return all(isinstance(k, str) and in_number_zone(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return all(in_number_zone(v) for v in value)
    return True


# --------------------------------------------------------------------------
# The vendored copy is intact
# --------------------------------------------------------------------------


def test_vendored_vectors_match_their_manifest():
    """A locally edited vector would make every test below pass vacuously."""
    manifest = load("MANIFEST.json")
    assert manifest["files"], "manifest lists no vectors"
    for name, digest in manifest["files"].items():
        actual = sha256_hex((VECTORS / name).read_bytes())
        assert actual == digest, f"{name} differs from the vendored manifest"


def test_every_vector_is_covered_by_the_manifest():
    present = {p.name for p in VECTORS.glob("*.json")} - {"MANIFEST.json"}
    assert present == set(load("MANIFEST.json")["files"]), (
        "a vector file is present that the manifest does not record, or vice versa"
    )


# --------------------------------------------------------------------------
# Genesis
# --------------------------------------------------------------------------


def test_genesis_derives_from_its_published_preimage():
    vector = load("genesis.json")
    assert vector["preimage"] == GENESIS_PREIMAGE
    assert vector["preimage"].encode().hex() == vector["preimage_utf8_hex"]
    assert (
        sha256_hex(vector["preimage"].encode()) == vector["genesis_prev_event_hash"]
    ), "the genesis value is not the SHA-256 of its own published preimage"


def test_genesis_carries_no_branded_preimage():
    """The whole point of v2's vocabulary. A regression here is the old value."""
    assert "verity" not in load("genesis.json")["preimage"].lower()


# --------------------------------------------------------------------------
# Canonical form
# --------------------------------------------------------------------------


def test_canonical_accept_cases_reproduce_their_bytes():
    vector = load("canonical-form.json")
    assert vector["integer_max"] == INTEGER_MAX
    for case in vector["accept_cases"]:
        rebuilt = canonical(case["value"])
        assert rebuilt.hex() == case["canonical_hex"], f"bytes differ: {case['name']}"
        assert rebuilt.decode() == case["canonical_utf8"], (
            f"text differs: {case['name']}"
        )
        assert in_number_zone(case["value"]), (
            f"accepted case is outside the zone: {case['name']}"
        )


def test_negative_zero_survives_canonicalisation():
    """Distinct from positive zero in the bytes, which is why the rule names it."""
    vector = load("canonical-form.json")
    negative = [c for c in vector["accept_cases"] if "negative zero" in c["name"]]
    assert negative, "no negative-zero case to check"
    assert "-0.0" in negative[0]["canonical_utf8"]


def test_refused_forms_are_enumerated_with_reasons():
    vector = load("canonical-form.json")
    assert len(vector["reject_cases"]) >= 8
    for case in vector["reject_cases"]:
        assert case.get("why"), f"refusal without a reason: {case['name']}"


def _refuse_reason(input_json: str) -> str | None:
    """Parse an input the way a conforming producer must, and name why it is refused.

    A default loader is not enough. `json.loads` accepts NaN and Infinity, and
    silently keeps the last of a duplicated key, so both defects would vanish
    before anything could inspect them.
    """
    seen_duplicate = False

    def pairs_hook(pairs):
        nonlocal seen_duplicate
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            seen_duplicate = True
        return dict(pairs)

    def constant_hook(name):
        raise ValueError(f"non-finite constant: {name}")

    try:
        value = json.loads(
            input_json, object_pairs_hook=pairs_hook, parse_constant=constant_hook
        )
    except ValueError as exc:
        return "non_finite" if "non-finite" in str(exc) else "unparseable"
    if seen_duplicate:
        return "duplicate_key"
    return _first_structural_refusal(value)


def _first_structural_refusal(value) -> str | None:
    """Walk the whole value. Canonicalisation is recursive, so this must be.

    A top-level-only check would accept `{"a": [1e-5]}` and then emit bytes no
    other implementation reproduces, which is the failure the zone exists to
    prevent.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return "integer_range" if abs(value) > INTEGER_MAX else None
    if isinstance(value, float):
        return None if in_number_zone(value) else "number_zone"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            return "non_string_key"
        for nested in value.values():
            found = _first_structural_refusal(nested)
            if found:
                return found
        return None
    if isinstance(value, list):
        for nested in value:
            found = _first_structural_refusal(nested)
            if found:
                return found
    return None


def test_every_published_refusal_is_actually_refused():
    """Drive the vector's own inputs rather than a hand-written list beside it.

    The earlier version checked six numbers chosen here, which meant the
    duplicate-key and non-string-key refusals in the contract were never
    executed by anything.
    """
    vector = load("canonical-form.json")
    for case in vector["reject_cases"]:
        kind = case["input_kind"]
        if kind == "json_text":
            reason = _refuse_reason(case["input_json"])
        elif kind == "native_pairs":
            # JSON text cannot carry a non-string key, so the vector describes
            # the native object instead and it is built here. An earlier version
            # fed the malformed string `{1:2}`, which was refused as unparseable
            # without the key's type ever being examined — and the mismatch was
            # then hidden behind an exemption, which is how a gap survives a
            # test that appears to cover it.
            reason = _first_structural_refusal(
                {key: value for key, value in case["input_pairs"]}
            )
        else:
            raise AssertionError(f"unknown input_kind {kind!r} in {case['name']}")
        assert reason == case["violates"], (
            f"{case['name']}: refused as {reason!r}, contract declares "
            f"{case['violates']!r}"
        )


def test_accepted_forms_are_not_refused():
    """The refusal path must not reject everything."""
    for case in load("canonical-form.json")["accept_cases"]:
        assert _refuse_reason(canonical(case["value"]).decode()) is None, case["name"]


# --------------------------------------------------------------------------
# Event identifier
# --------------------------------------------------------------------------


def test_namespace_derives_from_the_published_uri():
    vector = load("event-id.json")
    assert vector["namespace_name_uri"] == NAMESPACE_URI
    assert (
        vector["namespace_name_uri"].encode().hex() == vector["namespace_name_utf8_hex"]
    )
    derived = uuid.uuid5(
        uuid.UUID(vector["root_namespace_uuid"]), vector["namespace_name_uri"]
    )
    assert str(derived) == vector["event_id_namespace"]


def test_namespace_bytes_carry_no_hidden_identifier():
    """The v1 namespace decoded to ASCII. This asserts v2's does not."""
    raw = uuid.UUID(load("event-id.json")["event_id_namespace"]).bytes
    assert "verity" not in raw.decode("ascii", "replace").lower()


def test_event_ids_derive_from_the_published_name_format():
    vector = load("event-id.json")
    namespace = uuid.UUID(vector["event_id_namespace"])
    for case in vector["cases"]:
        name = vector["per_event_name_format"].format(**case)
        assert name == case["uuid5_name"]
        assert str(uuid.uuid5(namespace, name)) == case["event_id"]


# --------------------------------------------------------------------------
# Chain rows
# --------------------------------------------------------------------------


def test_rows_chain_hash_and_verify():
    vector = load("chain-row-v3.json")
    public = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(vector["device_seed_hex"])
    ).public_key()
    assert public.public_bytes_raw().hex() == vector["device_public_key_hex"]

    previous = vector["genesis_prev_event_hash"]
    for index, row in enumerate(vector["rows"], start=1):
        envelope = row["envelope"]
        assert set(envelope) == ENVELOPE_FIELDS, f"row {index}: envelope field set"
        assert envelope["schema_version"] == SCHEMA_VERSION, (
            f"row {index}: schema version"
        )
        rebuilt = canonical(envelope)
        assert rebuilt.hex() == row["canonical_hex"], f"row {index}: canonical bytes"
        assert sha256_hex(rebuilt) == row["event_hash"], f"row {index}: event hash"
        assert envelope["prev_event_hash"] == previous, (
            f"row {index}: chains to previous"
        )
        public.verify(base64.b64decode(row["signature"].split("ed25519:")[1]), rebuilt)
        previous = row["event_hash"]


ENVELOPE_TO_COLUMN = {
    5: ("sequence_num", "seq"),
    6: ("prev_event_hash", "prev_event_hash"),
    7: ("event_id", "event_id"),
    8: ("event_type", "event_type"),
    9: ("device_id", "device_id"),
    10: ("emitted_at_ms", "emitted_at_ms"),
}


def _rules_violated(case: dict, public_key) -> set[int]:
    """Independently derive which of the rules this artifact breaks.

    Written from the contract, not from the case's own claim about itself. A
    check that trusted `case["rule"]` would confirm the label rather than the
    artifact, which is what the previous version of this test did.
    """
    row = case["row"]
    # `canonical_json` is what was signed and hashed, so it is the authority on
    # what the envelope says. The convenience `envelope` object is checked
    # against it separately: a vector whose two copies disagreed would otherwise
    # satisfy every rule below while describing bytes nobody signed.
    signed_bytes = row["canonical_json"].encode()
    envelope = json.loads(signed_bytes)
    columns = row["row_columns"]
    context = case["chain_context"]
    broken: set[int] = set()

    if columns.get("seq") != context["expected_sequence_num"]:
        broken.add(1)
    if columns.get("prev_event_hash") != context["expected_prev_event_hash"]:
        broken.add(2)

    if sha256_hex(signed_bytes) != row["event_hash"]:
        broken.add(3)
    try:
        public_key.verify(
            base64.b64decode(row["signature"].split("ed25519:")[1]), signed_bytes
        )
    except Exception:
        broken.add(4)

    for rule, (envelope_field, column) in ENVELOPE_TO_COLUMN.items():
        if columns.get(column) != envelope.get(envelope_field):
            broken.add(rule)

    if envelope.get("schema_version") != SCHEMA_VERSION:
        broken.add(11)
    if json.loads(row["payload_json"]) != envelope.get("payload"):
        broken.add(12)
    if set(envelope) - ENVELOPE_FIELDS:
        broken.add(13)
    authority_rule = _authority_rule_violated(envelope.get("payload"))
    if authority_rule is not None:
        broken.add(authority_rule)
    declined_rule = _declined_rule_violated(
        envelope.get("event_type"), envelope.get("payload")
    )
    if declined_rule is not None:
        broken.add(declined_rule)
    supervision_rule = _supervision_rule_violated(
        envelope.get("event_type"), envelope.get("payload")
    )
    if supervision_rule is not None:
        broken.add(supervision_rule)
    action_rule = _runtime_action_rule_violated(
        envelope.get("event_type"),
        envelope.get("payload"),
        authority_clean=authority_rule is None,
    )
    if action_rule is not None:
        broken.add(action_rule)
    refusals_rule = _refusals_rule_violated(
        envelope.get("event_type"), envelope.get("payload")
    )
    if refusals_rule is not None:
        broken.add(refusals_rule)
    return broken


#: Exact field sets per authority kind, restated from the contract in the same
#: spirit as everything else here: importing the producer's own grammar would
#: check it against itself, and the question is whether it agrees with these
#: bytes.
_SKILL_FIELDS = {"skill_name", "skill_version", "trigger_name"}
AUTHORITY_KINDS = {
    "tier_a_skill": _SKILL_FIELDS,
    "tier_b_skill": _SKILL_FIELDS,
    "tier_b_approval": {"proposal_id"},
    "tier_c_approval": {"proposal_id"},
    "tier_d_profile": {"profile_id", "zone_id", "binding_seq"},
    "tier_d_qualification": {"profile_id", "zone_id", "binding_seq", "fixture_hash"},
    "tier_d_legacy_skill": _SKILL_FIELDS,
}


def _authority_field_ok(field: str, value: object) -> bool:
    if field == "binding_seq":
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and 1 <= value <= 9007199254740991
        )
    if not isinstance(value, str):
        return False
    if field == "proposal_id":
        return re.fullmatch(r"[A-Z0-9]{8}", value) is not None
    if field == "profile_id":
        return (
            re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\.v[1-9][0-9]*", value)
            is not None
        )
    if field == "fixture_hash":
        return re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None
    if field == "zone_id":
        return bool(value.strip())
    if field == "skill_name":
        return (
            len(value) <= 64
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value) is not None
        )
    if field == "skill_version":
        return bool(value.strip()) and len(value) <= 32 and _identity_clean(value)
    if field == "trigger_name":
        return bool(value.strip()) and _identity_clean(value)
    return True


def _identity_clean(value: str) -> bool:
    return all(
        unicodedata.category(ch) not in {"Cc", "Cf", "Zl", "Zp", "Cs"} and ch != "\x7f"
        for ch in value
    )


def _authority_rule_violated(payload: object) -> int | None:
    """The first of rules 15 to 19 this payload breaks, in the contract's order.

    Rule 14 is retired: whether `authority` must be present is the
    compatibility rule's question (rule 37), not a grammar one.
    """
    if not isinstance(payload, dict) or payload.get("kind") != "runtime_action":
        return None
    if "authority" not in payload:
        return None
    authority = payload["authority"]
    if not isinstance(authority, dict):
        return 15
    kind = authority.get("kind")
    if not isinstance(kind, str) or kind not in AUTHORITY_KINDS:
        return 16
    required = AUTHORITY_KINDS[kind]
    present = set(authority) - {"kind"}
    if required - present:
        return 17
    for field in sorted(required):
        if not _authority_field_ok(field, authority[field]):
            return 18
    if present - required:
        return 19
    return None


#: evidence/v3, *Declined Tier C proposals*, restated from the contract.
DECLINED_EVENT_TYPE = "TIER_C_DECLINED"
DECLINED_TOP = frozenset(
    {"kind", "attestation", "proposal_id", "decision", "proposed", "safe_default"}
)
DECLINED_PROPOSED = frozenset({"action", "outcome", "zone_id"})
DECLINED_SAFE_DEFAULT = frozenset({"action", "executed"})
REPLIED_BY_KINDS = {
    "registry_credential": frozenset(
        {"credential_id", "identity_epoch", "registry_revision", "channel"}
    ),
    "offline_token": frozenset(),
}
#: Per decision: the replied_by kinds it admits, or None where it is forbidden.
DECLINED_DECISIONS: dict[str, frozenset[str] | None] = {
    "rejected": frozenset({"registry_credential"}),
    "proposal_expired": None,
    "proposal_aborted_restart": None,
    "approval_binding_changed": frozenset(REPLIED_BY_KINDS),
    "proposal_blocked_uncertain_outcome": frozenset(REPLIED_BY_KINDS),
}


def _action_name_ok(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and _identity_clean(value)


def _replied_by_field_ok(field: str, value: object) -> bool:
    if field == "registry_revision":
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and 1 <= value <= INTEGER_MAX
        )
    if not isinstance(value, str):
        return False
    if field == "credential_id":
        return re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value) is not None
    if field == "identity_epoch":
        return re.fullmatch(r"[A-Za-z0-9+/]{21}[AQgw]==", value) is not None
    return value in {"sms", "whatsapp", "lan_ed25519"}


def _declined_rule_violated(event_type: object, payload: object) -> int | None:
    """The first of rules 20 to 24 this row breaks, in the contract's order."""
    declared = isinstance(payload, dict) and payload.get("kind") == "tier_c_declined"
    if (event_type == DECLINED_EVENT_TYPE) != declared:
        return 20
    if not declared:
        return None
    assert isinstance(payload, dict)
    proposed = payload.get("proposed")
    safe_default = payload.get("safe_default")
    replied_by = payload.get("replied_by")
    replied_kind = replied_by.get("kind") if isinstance(replied_by, dict) else None

    # Rule 21 reads a nested object only once it is an object.
    if DECLINED_TOP - set(payload):
        return 21
    if isinstance(proposed, dict) and DECLINED_PROPOSED - set(proposed):
        return 21
    if isinstance(safe_default, dict) and DECLINED_SAFE_DEFAULT - set(safe_default):
        return 21
    if isinstance(replied_by, dict):
        if "kind" not in replied_by:
            return 21
        if isinstance(replied_kind, str) and replied_kind in REPLIED_BY_KINDS:
            if REPLIED_BY_KINDS[replied_kind] - set(replied_by):
                return 21

    if payload["attestation"] not in ("at_emission", "reconciled_late"):
        return 22
    proposal_id = payload["proposal_id"]
    if not (
        isinstance(proposal_id, str)
        and re.fullmatch(r"[A-Z0-9]{8}", proposal_id) is not None
    ):
        return 22
    decision = payload["decision"]
    if not isinstance(decision, str) or decision not in DECLINED_DECISIONS:
        return 22
    if not isinstance(proposed, dict) or not isinstance(safe_default, dict):
        return 22
    if not (
        _action_name_ok(proposed["action"]) and _action_name_ok(proposed["outcome"])
    ):
        return 22
    zone_id = proposed["zone_id"]
    if not (isinstance(zone_id, str) and zone_id.strip()):
        return 22
    if not _action_name_ok(safe_default["action"]):
        return 22
    if not isinstance(safe_default["executed"], bool):
        return 22
    if "replied_by" in payload:
        if not isinstance(replied_by, dict):
            return 22
        if not isinstance(replied_kind, str) or replied_kind not in REPLIED_BY_KINDS:
            return 22
        for field in sorted(REPLIED_BY_KINDS[replied_kind]):
            if not _replied_by_field_ok(field, replied_by[field]):
                return 22

    admitted = DECLINED_DECISIONS[decision]
    if admitted is None:
        if "replied_by" in payload:
            return 23
    elif "replied_by" not in payload or replied_kind not in admitted:
        return 23

    if set(payload) - DECLINED_TOP - {"replied_by"}:
        return 24
    if set(proposed) - DECLINED_PROPOSED or set(safe_default) - DECLINED_SAFE_DEFAULT:
        return 24
    if isinstance(replied_by, dict):
        assert isinstance(replied_kind, str)
        if set(replied_by) - {"kind"} - REPLIED_BY_KINDS[replied_kind]:
            return 24
    return None


#: The supervision event types, and each one's payload `kind`: the event type
#: in lower case (evidence/v3, Process supervision).
SUPERVISION_KINDS = {
    "PROCESS_SUPERVISION_GAINED": "process_supervision_gained",
    "PROCESS_SUPERVISION_LOST": "process_supervision_lost",
}
SUPERVISION_COUNTS = ("covered_lines", "covered_leases")
GAINED_FIELDS = {"kind", "late", "observed_at_ms", *SUPERVISION_COUNTS}
LOST_FIELDS = {"kind", "late", "supervised_since_ms", *SUPERVISION_COUNTS}


def _supervision_fields(payload: dict) -> set[str]:
    """The fields a supervision payload requires: a lost one's by `late`, once
    `late` is a boolean, and only the fields every lost payload has until then."""
    if payload["kind"] == "process_supervision_gained":
        return GAINED_FIELDS
    late = payload.get("late")
    if late is True:
        return LOST_FIELDS | {"lost_by_ms"}
    if late is False:
        return LOST_FIELDS | {"observed_at_ms"}
    return LOST_FIELDS


def _wire_integer(value: object) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= 2**53 - 1
    )


def _supervision_rule_violated(event_type: object, payload: object) -> int | None:
    """The first of rules 25 to 28 this row breaks, in the contract's order."""
    kind = payload.get("kind") if isinstance(payload, dict) else None
    typed = isinstance(event_type, str) and event_type in SUPERVISION_KINDS
    kinded = isinstance(kind, str) and kind in SUPERVISION_KINDS.values()
    if typed and kind != SUPERVISION_KINDS[event_type]:  # type: ignore[index]
        return 25
    if kinded and not typed:
        return 25
    if not typed:
        return None
    assert isinstance(payload, dict)

    required = _supervision_fields(payload)
    if required - set(payload):
        return 26

    late = payload["late"]
    if not isinstance(late, bool):
        return 27
    if kind == "process_supervision_gained" and late:
        return 27
    for field in sorted(required - {"kind", "late"}):
        if not _wire_integer(payload[field]):
            return 27
    # A late lost row attests no coverage from before the restart.
    lost = kind == "process_supervision_lost"
    if lost and late and any(payload[count] != 0 for count in SUPERVISION_COUNTS):
        return 27

    if set(payload) - required:
        return 28
    return None


REFUSALS_EVENT = "REFUSALS_COUNTED"
REFUSALS_KIND = "refusals_counted"
REFUSAL_CLASSES = {
    "tier_c_reply_refused",
    "action_below_floor",
    "remote_command_rejected",
    "skill_refused_at_load",
}
REFUSALS_FIELDS = {"kind", "late", "interval_start_ms", "interval_end_ms", "counts"}


def _refusals_rule_violated(event_type: object, payload: object) -> int | None:
    """The first of rules 29 to 32 this row breaks, in the contract's order."""
    kind = payload.get("kind") if isinstance(payload, dict) else None
    typed = event_type == REFUSALS_EVENT
    if typed != (kind == REFUSALS_KIND):
        return 29
    if not typed:
        return None
    assert isinstance(payload, dict)

    counts = payload.get("counts")
    # Rule 30 reads inside `counts` only once it is an object.
    absent = REFUSALS_FIELDS - set(payload)
    if isinstance(counts, dict):
        absent |= REFUSAL_CLASSES - set(counts)
    if absent:
        return 30

    late = payload["late"]
    if not isinstance(late, bool) or not isinstance(counts, dict):
        return 31
    for field in ("interval_start_ms", "interval_end_ms"):
        if not _wire_integer(payload[field]):
            return 31
    if not all(_wire_integer(counts[name]) for name in REFUSAL_CLASSES):
        return 31
    if late and any(counts[name] != 0 for name in REFUSAL_CLASSES):
        return 31

    if set(payload) - REFUSALS_FIELDS or set(counts) - REFUSAL_CLASSES:
        return 32
    return None


#: evidence/v3, *Runtime action attestation*, restated from the contract.
ACTION_TYPES = {
    "ACTION_RECORDED": {"A", "B", "unknown"},
    "SAFETY_ACTION_EXECUTED": {"C", "D"},
}
#: Kinds that rules 20, 25 and 29 pair with a type of their own; under
#: SAFETY_ACTION_EXECUTED those rules, not rule 33, refuse them.
PAIRED_ELSEWHERE = {
    "tier_c_declined",
    "process_supervision_gained",
    "process_supervision_lost",
    "refusals_counted",
}
ACTION_REQUIRED = frozenset(
    {
        "kind",
        "attestation",
        "action_log_id",
        "tier",
        "action",
        "result",
        "input_attestation_grade",
        "input_posture",
    }
)
FIRMWARE_MEMBERS = frozenset(
    {"input_firmware_device_id", "input_firmware_boot_id", "input_firmware_seq"}
)
ACTION_OPTIONAL = (
    frozenset({"refusal_reason", "proposal", "safe_default", "authority"})
    | FIRMWARE_MEMBERS
)
PROPOSAL_MEMBERS = frozenset({"proposal_id", "state"})
SAFE_DEFAULT_MEMBERS = frozenset({"action", "result"})
ATTEMPT_RESULTS = frozenset(
    {
        "reported_performed",
        "reported_failed",
        "reported_not_performed",
        "unconfirmed",
        "no_executor",
        "suppressed_by_preference",
        "withheld_by_cap",
    }
)
RESULTS = ATTEMPT_RESULTS | {"suppressed_by_policy", "refused", "not_dispatched"}
REFUSAL_REASONS = frozenset(
    {
        # The resource gate's.
        "opposing_equal_tier",
        "opposing_higher_tier_holds",
        "opposing_act_running",
        "opposing_command_uncertain",
        "conflict_resolved_by_timing",
        "foreclosed_by_completed_act",
        "proposal_invalidated",
        "proposal_no_longer_held",
        "unresolved_safety_conflict",
        # The dispatcher's.
        "unknown_tier",
        "unresolved_resource",
        "uncommissioned",
        "recovery_incomplete",
        "policy",
        "outcome_uncertain",
        "tier_d_without_provenance",
        "below_minimum_tier",
        "late_approval",
        "proposal_not_committed",
    }
)
DECLINED_STATES = frozenset(
    {
        "rejected",
        "proposal_expired",
        "proposal_aborted_restart",
        "approval_binding_changed",
        "proposal_blocked_uncertain_outcome",
        "approval_workflow_failed",
    }
)
UNDISPATCHED_ADMITTED_STATES = frozenset(
    {
        "approval_expired_undispatched",
        "approval_aborted_undispatched",
        "dispatch_refused_contention",
    }
)
ADMITTED_STATES = UNDISPATCHED_ADMITTED_STATES | {"approved"}
GRADE_POSTURES = {
    "attested": {"sealed_flash", "hardware_key"},
    "attested_dev": {"development"},
    "unattested": {""},
}


def _positive_wire_integer(value: object) -> bool:
    return _wire_integer(value) and value >= 1  # type: ignore[operator]


def _firmware_device_id_ok(value: object) -> bool:
    return (
        isinstance(value, str)
        and value not in {".", ".."}
        and re.fullmatch(r"[A-Za-z0-9._-]{1,48}", value) is not None
    )


def _action_grammar_ok(payload: dict) -> bool:
    """Rule 35: every member present has its type, grammar and vocabulary."""
    proposal = payload.get("proposal", {})
    safe_default = payload.get("safe_default", {})
    if not isinstance(proposal, dict) or not isinstance(safe_default, dict):
        return False
    grade = payload["input_attestation_grade"]
    checks = [
        payload["kind"] == "runtime_action",
        payload["attestation"] in ("at_emission", "reconciled_late"),
        _positive_wire_integer(payload["action_log_id"]),
        payload["tier"] in ("A", "B", "C", "D", "unknown"),
        _action_name_ok(payload["action"]),
        payload["result"] in RESULTS,
        isinstance(grade, str) and grade in GRADE_POSTURES,
        isinstance(grade, str)
        and payload["input_posture"] in GRADE_POSTURES.get(grade, ()),
    ]
    if "refusal_reason" in payload:
        checks.append(payload["refusal_reason"] in REFUSAL_REASONS)
    if "proposal_id" in proposal:
        pid = proposal["proposal_id"]
        checks.append(
            isinstance(pid, str) and re.fullmatch(r"[A-Z0-9]{8}", pid) is not None
        )
    if "state" in proposal:
        checks.append(proposal["state"] in DECLINED_STATES | ADMITTED_STATES)
    if "action" in safe_default:
        checks.append(_action_name_ok(safe_default["action"]))
    if "result" in safe_default:
        checks.append(safe_default["result"] in ATTEMPT_RESULTS)
    if "input_firmware_device_id" in payload:
        checks.append(_firmware_device_id_ok(payload["input_firmware_device_id"]))
    for name in ("input_firmware_boot_id", "input_firmware_seq"):
        if name in payload:
            checks.append(_wire_integer(payload[name]))
    # `in` on a frozenset hashes its operand; an unhashable value is simply wrong.
    return all(checks)


def _tier_lines(payload: dict) -> list[bool]:
    """The compatibility rule's lines that depend on `tier`."""
    tier = payload["tier"]
    result = payload["result"]
    reason = payload.get("refusal_reason")
    proposal = payload.get("proposal")
    admitted = proposal is not None and proposal["state"] in ADMITTED_STATES
    authority = payload.get("authority")
    kind = authority["kind"] if authority is not None else None
    if tier == "A":
        return [proposal is None, kind in (None, "tier_a_skill")]
    if tier == "B":
        if proposal is None:
            return [kind in (None, "tier_b_skill")]
        return [kind == "tier_b_approval" if admitted else kind is None]
    if tier == "C":
        lines = [kind == "tier_c_approval" if admitted else kind is None]
        if result not in ("refused", "suppressed_by_policy"):
            lines.append(proposal is not None)
        return lines
    if tier == "D":
        unlicensed = result == "refused" and reason == "tier_d_without_provenance"
        licensed = isinstance(kind, str) and kind.startswith("tier_d_")
        return [kind is None if unlicensed else licensed, proposal is None]
    return [
        result == "refused",
        reason == "unknown_tier",
        authority is None,
        proposal is None,
    ]


def _cross_lines(payload: dict) -> list[bool]:
    """The compatibility rule's lines that hold whatever the `tier`."""
    tier = payload["tier"]
    result = payload["result"]
    reason = payload.get("refusal_reason")
    proposal = payload.get("proposal")
    state = proposal["state"] if proposal is not None else None
    authority = payload.get("authority") or {}
    lines = [
        (result == "refused") == (reason is not None),
        FIRMWARE_MEMBERS & set(payload) in (frozenset(), FIRMWARE_MEMBERS),
    ]
    if authority.get("kind") in ("tier_b_approval", "tier_c_approval"):
        lines.append(
            proposal is not None and authority["proposal_id"] == proposal["proposal_id"]
        )
    if state in DECLINED_STATES | UNDISPATCHED_ADMITTED_STATES:
        lines.append(result == "not_dispatched")
    if state == "approved":
        lines.append(result in ATTEMPT_RESULTS or result == "refused")
    if result == "not_dispatched":
        lines.append(proposal is not None)
    if reason == "unknown_tier":
        lines.append(tier == "unknown")
    if reason == "proposal_not_committed":
        lines.append(proposal is None)
    if "safe_default" in payload:
        lines.append(result in ("not_dispatched", "refused"))
    return lines


def _grammar_holds(payload: dict) -> bool:
    try:
        return _action_grammar_ok(payload)
    except TypeError:  # an unhashable value where a vocabulary is read
        return False


def _compatible(event_type: str, payload: dict) -> bool:
    """Rule 37, the compatibility rule: every line of its table holds."""
    return (
        payload["tier"] in ACTION_TYPES[event_type]
        and all(_tier_lines(payload))
        and all(_cross_lines(payload))
    )


def _misfiled(event_type: object, kind: object) -> bool:
    """Rule 33: a runtime action under neither action type, or either action
    type carrying another payload that no other pairing rule claims."""
    declared = kind == "runtime_action"
    if declared:
        return not (isinstance(event_type, str) and event_type in ACTION_TYPES)
    if event_type == "ACTION_RECORDED":
        return True
    paired = isinstance(kind, str) and kind in PAIRED_ELSEWHERE
    return event_type == "SAFETY_ACTION_EXECUTED" and not paired


def _runtime_action_rule_violated(
    event_type: object, payload: object, *, authority_clean: bool
) -> int | None:
    """The first of rules 33 to 37 this row breaks, in the contract's order.

    Rule 37 is reached only on a payload that breaks none of 15 to 19 and 33
    to 36, which *authority_clean* reports for 15 to 19.
    """
    kind = payload.get("kind") if isinstance(payload, dict) else None
    if _misfiled(event_type, kind):
        return 33
    if kind != "runtime_action":
        return None
    assert isinstance(payload, dict) and isinstance(event_type, str)

    proposal = payload.get("proposal")
    safe_default = payload.get("safe_default")
    absent = ACTION_REQUIRED - set(payload)
    extra = set(payload) - ACTION_REQUIRED - ACTION_OPTIONAL
    # Rules 34 and 36 read inside `proposal` and `safe_default` only once each
    # is an object.
    if isinstance(proposal, dict):
        absent |= PROPOSAL_MEMBERS - set(proposal)
        extra |= set(proposal) - PROPOSAL_MEMBERS
    if isinstance(safe_default, dict):
        absent |= SAFE_DEFAULT_MEMBERS - set(safe_default)
        extra |= set(safe_default) - SAFE_DEFAULT_MEMBERS
    order: list[tuple[int, Callable[[], bool]]] = [
        (34, lambda: bool(absent)),
        (35, lambda: not _grammar_holds(payload)),
        (36, lambda: bool(extra)),
        (37, lambda: authority_clean and not _compatible(event_type, payload)),
    ]
    # Each rule is read only once every earlier one holds.
    return next((rule for rule, broken in order if broken()), None)


#: Rule 14 is retired into rule 37, and its number is not reused.
LIVE_RULES = set(range(1, 38)) - {14}


def test_every_rejection_rule_has_a_case():
    """Each live rule has a concrete row, and the retired one has none."""
    covered = {case["rule"] for case in load("chain-row-v3.json")["rejection_cases"]}
    assert covered == LIVE_RULES, (
        f"rules without a case: {LIVE_RULES - covered}; "
        f"cases for no live rule: {covered - LIVE_RULES}"
    )


def test_each_rejection_case_violates_exactly_the_rule_it_names():
    """The artifact must break its own rule and nothing else.

    Purity is the property under test, not merely presence of a defect. A case
    that violates a second rule is rejected for the wrong reason and never
    exercises the rule it was written for, so a suite of impure cases reports
    coverage it does not have. Two cases in the contract's first draft did
    exactly that, and this assertion is what found them.
    """
    vector = load("chain-row-v3.json")
    public = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(vector["device_seed_hex"])
    ).public_key()
    for case in vector["rejection_cases"]:
        row = case["row"]
        signed_bytes = row["canonical_json"].encode()
        assert canonical(row["envelope"]) == signed_bytes, (
            f"rule {case['rule']}: the published envelope does not re-canonicalise "
            "to the bytes that were signed"
        )
        assert bytes.fromhex(row["canonical_hex"]) == signed_bytes, (
            f"rule {case['rule']}: canonical_hex is not the signed bytes"
        )
        broken = _rules_violated(case, public)
        assert broken == {case["rule"]}, (
            f"case for rule {case['rule']} ({case['name']}) violates {sorted(broken)}; "
            "it must break exactly its own rule so that rule is the one reached"
        )


def test_every_valid_row_violates_no_rule():
    """The validator must not reject everything, or the test above proves nothing.

    Every published row, declined ones included, is clean in its chain position.
    """
    vector = load("chain-row-v3.json")
    public = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(vector["device_seed_hex"])
    ).public_key()
    previous = vector["genesis_prev_event_hash"]
    for row in vector["rows"]:
        assert _rules_violated(_clean_case(row, previous), public) == set(), row[
            "envelope"
        ]["event_type"]
        previous = row["event_hash"]
    event_types = {row["envelope"]["event_type"] for row in vector["rows"]}
    assert DECLINED_EVENT_TYPE in event_types


def _clean_case(first: dict, previous: str) -> dict:
    envelope = first["envelope"]
    return {
        "row": {
            **first,
            "row_columns": {
                "seq": envelope["sequence_num"],
                "event_id": envelope["event_id"],
                "event_type": envelope["event_type"],
                "device_id": envelope["device_id"],
                "emitted_at_ms": envelope["emitted_at_ms"],
                "prev_event_hash": envelope["prev_event_hash"],
            },
            "payload_json": json.dumps(
                envelope["payload"], sort_keys=True, separators=(",", ":")
            ),
        },
        "chain_context": {
            "expected_sequence_num": envelope["sequence_num"],
            "expected_prev_event_hash": previous,
        },
    }


def test_a_v1_row_is_rejected_rather_than_reinterpreted():
    """Rule 11 is what makes version confusion impossible rather than merely unlikely."""
    case = next(
        c for c in load("chain-row-v3.json")["rejection_cases"] if c["rule"] == 11
    )
    assert case["row"]["envelope"]["schema_version"] != SCHEMA_VERSION
    assert case["expected"] == "reject"


# --------------------------------------------------------------------------
# Key rotation
# --------------------------------------------------------------------------


def test_rotation_proof_uses_the_neutral_context():
    vector = load("key-rotation.json")
    assert vector["proof_context"] == ROTATION_CONTEXT
    expected = (
        ROTATION_CONTEXT.encode()
        + b"\x00"
        + bytes.fromhex(vector["new_public_key_hex"])
    )
    assert expected.hex() == vector["proof_input_hex"]


def test_rotation_is_dual_signed():
    """The row by the outgoing key, the possession proof by the incoming one."""
    vector = load("key-rotation.json")
    outgoing = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(vector["old_seed_hex"])
    ).public_key()
    incoming_raw = bytes.fromhex(vector["new_public_key_hex"])

    proof = base64.b64decode(
        vector["row"]["envelope"]["payload"]["rotation_sig"].split("ed25519:")[1]
    )
    Ed25519PublicKey.from_public_bytes(incoming_raw).verify(
        proof, bytes.fromhex(vector["proof_input_hex"])
    )

    rebuilt = canonical(vector["row"]["envelope"])
    assert rebuilt.hex() == vector["row"]["canonical_hex"]
    outgoing.verify(
        base64.b64decode(vector["row"]["signature"].split("ed25519:")[1]), rebuilt
    )


#: One-field departures from a valid rejected payload, each from the contract's
#: field table, with the rule it must reach. The published corpus does not
#: reach every branch of the checker above; these hold the ones it misses.
_REJECTED: dict[str, object] = {
    "kind": "tier_c_declined",
    "attestation": "at_emission",
    "proposal_id": "X1K5CT9Z",
    "decision": "rejected",
    "proposed": {
        "action": "trip_relay",
        "outcome": "open_protected_circuit",
        "zone_id": "zone-feeder-a",
    },
    "safe_default": {"action": "log_to_dashboard", "executed": True},
    "replied_by": {
        "kind": "registry_credential",
        "credential_id": "cred-7f3a",
        "identity_epoch": "q83vEjRWeJCrze8SNFZ4kA==",
        "registry_revision": 7,
        "channel": "sms",
    },
}


def _departure(path: tuple[str, ...], value: object) -> dict:
    payload = json.loads(json.dumps(_REJECTED))
    target = payload
    for key in path[:-1]:
        target = target[key]
    if value is _ABSENT:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return payload


_ABSENT = object()


@pytest.mark.parametrize(
    ("path", "value", "rule"),
    [
        (("proposed", "zone_id"), _ABSENT, 21),
        (("replied_by", "channel"), _ABSENT, 21),
        (("replied_by", "kind"), _ABSENT, 21),
        (("proposed", "zone_id"), "   ", 22),
        (("proposed", "outcome"), "open​circuit", 22),
        (("safe_default", "executed"), 1, 22),
        (("replied_by", "identity_epoch"), "q83vEjRWeJCrze8SNFZ4kB==", 22),
        (("replied_by", "credential_id"), "c" * 65, 22),
        (("replied_by", "registry_revision"), True, 22),
        (("replied_by", "registry_revision"), 0, 22),
        (("replied_by", "registry_revision"), INTEGER_MAX + 1, 22),
        (("replied_by", "channel"), "email", 22),
        (("replied_by", "channel"), "SMS", 22),
        (("replied_by", "kind"), "operator", 22),
        (("replied_by",), "cred-7f3a", 22),
        (("replied_by",), {"kind": "offline_token"}, 23),
        (("replied_by",), _ABSENT, 23),
        (("replied_by", "phone"), "+2348000000000", 24),
        (("safe_default", "reason"), "timeout", 24),
        (("note",), "extra", 24),
    ],
)
def test_each_declined_field_rule_is_reached(path, value, rule):
    assert _declined_rule_violated(DECLINED_EVENT_TYPE, _REJECTED) is None
    payload = _departure(path, value)
    assert _declined_rule_violated(DECLINED_EVENT_TYPE, payload) == rule


def test_an_offline_token_carries_no_other_field():
    payload: dict[str, object] = {**_REJECTED, "decision": "approval_binding_changed"}
    payload["replied_by"] = {"kind": "offline_token"}
    assert _declined_rule_violated(DECLINED_EVENT_TYPE, payload) is None
    payload["replied_by"] = {"kind": "offline_token", "token_id": "t-1"}
    assert _declined_rule_violated(DECLINED_EVENT_TYPE, payload) == 24
