# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The runtime's mirror of the commissioned-safety-binding corpora.

The verifier under test is the runtime's own, `ori.security.commissioning.binding`.
v2's corpus proves the stages v3 carries unchanged, driven through the stages
after `authority` from the parsed document; its envelopes and signatures are
v2's form and prove nothing about v3, and the three cases v3's circuit-leg
response rule decides differently are not carried. v3's signature-set corpus
proves the stages v3 changes, through the real entry points; its proof corpus
proves the response rule, driven like v2's. The mutation tables below
hold the grammar to the neighbouring shapes neither corpus enumerates, and to
returning a verdict rather than raising on input chosen to break a decoder.

Provenance and drift live where the other vendored sets keep them: the
`MANIFEST.json` beside the corpora pins the ori-specs commit and every file's
digest, and `scripts/refresh-evidence-vectors.sh` compares both against
ori-specs in CI.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable

import pytest

from ori.security.commissioning.binding import (
    BINDING_DOMAIN,
    BINDING_POLICY,
    ORDER,
    PROFILE_DOMAIN,
    PROFILE_POLICY,
    PROFILE_SIZE_LIMIT,
    ProfileContext,
    VerifierContext,
    verify_binding,
    verify_firmware_profile,
    verify_firmware_profile_bytes,
    verify_firmware_profile_envelope,
)
from ori.security.commissioning.loader import decode_binding_bytes
from ori.security.signature_suite import SUITE_DOMAIN
from tests.golden.verify_commissioned_binding_vectors import (
    AFTER_AUTHORITY,
    PROFILE_AFTER_AUTHORITY,
    PROFILE_ORDER,
    V2_NOT_CARRIED,
    V2_REFUSED_HERE,
    RefusedError,
    cbytes,
    run,
    run_profile,
    run_v3,
)

VECTOR_DIR = Path(__file__).parent / "vectors" / "commissioned_safety_binding"
VECTORS = json.loads((VECTOR_DIR / "binding-vectors-v2.json").read_text())
CASES = [
    c
    for c in VECTORS["cases"]
    if c["name"] not in V2_NOT_CARRIED and c["name"] not in V2_REFUSED_HERE
]
REFUSED_HERE = [c for c in VECTORS["cases"] if c["name"] in V2_REFUSED_HERE]
REJECT_CASES = [
    c
    for c in VECTORS["reject_cases"]
    if c["stage"] in AFTER_AUTHORITY and c["name"] not in V2_NOT_CARRIED
]
NOT_CARRIED = [
    c for c in VECTORS["cases"] + VECTORS["reject_cases"] if c["name"] in V2_NOT_CARRIED
]
PROFILE_CASES = VECTORS["firmware_profile_cases"]
PROFILE_REJECT_CASES = [
    c
    for c in VECTORS["firmware_profile_reject_cases"]
    if c["stage"] in PROFILE_AFTER_AUTHORITY
]

V3 = json.loads((VECTOR_DIR / "signature-set-vectors-v3.json").read_text())
V3_CASES = V3["cases"]
V3_REJECT_CASES = V3["reject_cases"]
V3_SIZED = [c for c in V3_REJECT_CASES if "without_size_check" in c]

PROOFS = json.loads((VECTOR_DIR / "proof-vectors-v3.json").read_text())
PROOF_CASES = PROOFS["cases"]
PROOF_REJECT_CASES = PROOFS["reject_cases"]
ADDED = json.loads((VECTOR_DIR / "added-zone-vectors-v3.json").read_text())

#: v3's base document: an S1 binding signed with Ed25519 alone.
BASE_CASE = next(
    c for c in V3_CASES if c["name"] == "binding_s1_ed25519_slot_holds_ed25519_alone"
)
BASE_ENVELOPE = json.loads(BASE_CASE["message"])
BASE_CONTEXT = BASE_CASE["context"]
PROFILE_BASE_CASE = next(
    c for c in V3_CASES if c["name"] == "profile_s1_ed25519_slot_holds_ed25519_alone"
)
PROFILE_BASE_ENVELOPE = json.loads(PROFILE_BASE_CASE["message"])
CURRENT_SEED = V3["key_sets"]["current"]["ed25519"]["seed_hex"]


def test_corpus_is_the_published_artifact_at_the_pinned_revision() -> None:
    """The corpora are the ones the manifest pins, not locally edited copies."""
    manifest = json.loads((VECTOR_DIR / "MANIFEST.json").read_text())
    assert manifest["source_repository"] == "ori-platform/ori-specs"
    assert manifest["source_commit"]
    assert manifest["contract_version"] == "v3"
    assert set(manifest["files"]) == {
        path.name for path in VECTOR_DIR.glob("*.json") if path.name != "MANIFEST.json"
    }
    for name, recorded in manifest["files"].items():
        assert (
            hashlib.sha256((VECTOR_DIR / name).read_bytes()).hexdigest() == recorded
        ), (
            f"the vendored {name} has been edited locally; re-vendor with "
            "scripts/refresh-evidence-vectors.sh rather than editing it here"
        )


# --------------------------------------------------------------------------
# v2's corpus: the stages after `authority`
# --------------------------------------------------------------------------


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_recorded_bytes_reproduce(case: dict) -> None:
    binding = case["binding"]
    assert cbytes(binding).hex() == case["canonical_hex"]
    assert (
        "sha256:" + hashlib.sha256(cbytes(binding)).hexdigest()
        == case["canonical_sha256"]
    )


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_accept_cases_reach_their_declared_state(case: dict) -> None:
    """Passing every stage after `authority` is verification; the state is what it authorises."""
    accepted = run(case["binding"], case["verifier_context"])
    reached = "in_force" if accepted.in_force_eligible else "provisional"
    assert reached == case["expected_state"]


def test_the_corpus_exercises_both_states() -> None:
    states = {case["expected_state"] for case in CASES}
    assert states == {"in_force", "provisional"}


@pytest.mark.parametrize("case", REJECT_CASES, ids=lambda c: c["name"])
def test_reject_cases_refuse_at_their_declared_stage(case: dict) -> None:
    """Right reason at the wrong stage is not evidence the check exists."""
    with pytest.raises(RefusedError) as excinfo:
        run(case["binding"], case["verifier_context"])
    assert (excinfo.value.stage, excinfo.value.reason) == (
        case["stage"],
        case["reason"],
    )


@pytest.mark.parametrize("case", PROFILE_CASES, ids=lambda c: c["name"])
def test_firmware_profile_accept_cases(case: dict) -> None:
    assert cbytes(case["firmware_profile"]).hex() == case["canonical_hex"]
    run_profile(case["firmware_profile"], case["verifier_context"])


@pytest.mark.parametrize("case", PROFILE_REJECT_CASES, ids=lambda c: c["name"])
def test_firmware_profile_reject_cases(case: dict) -> None:
    with pytest.raises(RefusedError) as excinfo:
        run_profile(case["firmware_profile"], case["verifier_context"])
    assert (excinfo.value.stage, excinfo.value.reason) == (
        case["stage"],
        case["reason"],
    )


def test_every_stage_after_authority_is_exercised() -> None:
    """A stage no vector reaches is a rule nothing holds the corpus to."""
    assert {c["stage"] for c in REJECT_CASES} == set(AFTER_AUTHORITY)
    assert {c["stage"] for c in PROFILE_REJECT_CASES} == set(PROFILE_AFTER_AUTHORITY)


# --------------------------------------------------------------------------
# v3's proof corpus: the circuit-leg response rule
# --------------------------------------------------------------------------


def test_the_cases_not_carried_are_the_three_v3_names() -> None:
    assert {c["name"] for c in NOT_CARRIED} == V2_NOT_CARRIED


def test_the_case_carried_with_another_verdict_is_v3_s_one_name() -> None:
    assert {c["name"] for c in REFUSED_HERE} == set(V2_REFUSED_HERE)


@pytest.mark.parametrize("case", REFUSED_HERE, ids=lambda c: c["name"])
def test_a_v2_case_carried_with_another_verdict_is_refused_here(case: dict) -> None:
    """v2 accepts it; v3 holds an unchanged zone's legs to its hardware's retained times."""
    with pytest.raises(RefusedError) as excinfo:
        run(case["binding"], case["verifier_context"])
    assert (excinfo.value.stage, excinfo.value.reason) == V2_REFUSED_HERE[case["name"]]


@pytest.mark.parametrize("case", NOT_CARRIED, ids=lambda c: c["name"])
def test_a_v2_case_not_carried_is_refused_by_the_response_rule(case: dict) -> None:
    """Each has a pre_energisation circuit leg without readings, which v3 refuses."""
    with pytest.raises(RefusedError) as excinfo:
        run(case["binding"], case["verifier_context"])
    assert (excinfo.value.stage, excinfo.value.reason) == (
        "proof_consistency",
        "proof_contradiction",
    )


def _verdict(case: dict) -> tuple:
    """A reject case's stage and reason, or an accept case's state."""
    if "reason" in case:
        return (case["stage"], case["reason"])
    return (case["expected_state"],)


@pytest.mark.parametrize("case", NOT_CARRIED, ids=lambda c: c["name"])
def test_a_v2_case_not_carried_is_restated_under_its_v2_verdict(case: dict) -> None:
    verdict = _verdict(case)
    restated = [
        c
        for c in PROOF_CASES + PROOF_REJECT_CASES
        if c["derived_from"] == case["name"] and _verdict(c) == verdict
    ]
    assert len(restated) == 1


@pytest.mark.parametrize("case", ADDED["cases"], ids=lambda c: c["name"])
def test_added_zone_accept_cases_reach_their_declared_state(case: dict) -> None:
    """An added zone is held to no retained time; the zones beside it to theirs."""
    accepted = run(case["binding"], case["verifier_context"])
    reached = "in_force" if accepted.in_force_eligible else "provisional"
    assert reached == case["expected_state"]


@pytest.mark.parametrize("case", ADDED["reject_cases"], ids=lambda c: c["name"])
def test_added_zone_reject_cases_refuse_at_their_declared_stage(case: dict) -> None:
    with pytest.raises(RefusedError) as excinfo:
        run(case["binding"], case["verifier_context"])
    assert (excinfo.value.stage, excinfo.value.reason) == (
        case["stage"],
        case["reason"],
    )


@pytest.mark.parametrize("case", PROOF_CASES, ids=lambda c: c["name"])
def test_proof_accept_cases_reach_their_declared_state(case: dict) -> None:
    accepted = run(case["binding"], case["verifier_context"])
    reached = "in_force" if accepted.in_force_eligible else "provisional"
    assert reached == case["expected_state"]


@pytest.mark.parametrize("case", PROOF_REJECT_CASES, ids=lambda c: c["name"])
def test_proof_reject_cases_refuse_at_their_declared_stage(case: dict) -> None:
    assert case["signature_valid"] is True
    with pytest.raises(RefusedError) as excinfo:
        run(case["binding"], case["verifier_context"])
    assert (excinfo.value.stage, excinfo.value.reason) == (
        case["stage"],
        case["reason"],
    )


def test_the_proof_corpus_holds_both_verdicts_of_the_rule() -> None:
    assert PROOF_CASES
    assert {c["reason"] for c in PROOF_REJECT_CASES} == {
        "proof_contradiction",
        "stale_proof",
    }


# --------------------------------------------------------------------------
# v3's corpus: the stages v3 changes
# --------------------------------------------------------------------------


def _signing_input(case: dict) -> bytes:
    envelope = json.loads(case["message"])
    member = "binding" if "binding" in envelope else "firmware_profile"
    domain = BINDING_DOMAIN if member == "binding" else PROFILE_DOMAIN
    suite = ",".join(s.split(":", 1)[0] for s in envelope["signatures"])
    return (
        SUITE_DOMAIN
        + b"\0"
        + suite.encode("ascii")
        + b"\0"
        + domain
        + b"\0"
        + cbytes(envelope[member])
    )


def test_the_built_in_policies_are_step_s1() -> None:
    s1 = V3["steps"]["S1"]
    for policy in (BINDING_POLICY, PROFILE_POLICY):
        assert policy.generation == s1["generation"]
        assert policy.accepted == frozenset(s1["accepted"])
        assert policy.required == frozenset(s1["required"])


@pytest.mark.parametrize("case", V3_CASES, ids=lambda c: c["name"])
def test_v3_accepted_cases_reproduce_and_pass(case: dict) -> None:
    assert len(case["message"].encode("utf-8")) == case["size"]
    envelope = json.loads(case["message"])
    member = "binding" if "binding" in envelope else "firmware_profile"
    assert cbytes(envelope[member]).hex() == case["canonical_hex"]
    assert _signing_input(case).hex() == case["signing_input_hex"]
    accepted = run_v3(case)
    if member == "binding":
        reached = "in_force" if accepted.in_force_eligible else "provisional"
        assert reached == case["expected_state"]
        assert accepted.signature == cbytes(envelope["signatures"]).decode("utf-8")


@pytest.mark.parametrize("case", V3_REJECT_CASES, ids=lambda c: c["name"])
def test_v3_reject_cases_refuse_at_their_declared_stage(case: dict) -> None:
    with pytest.raises(RefusedError) as excinfo:
        run_v3(case)
    assert (excinfo.value.stage, excinfo.value.reason) == (
        case["stage"],
        case["reason"],
    )
    order = ORDER if case["purpose"] == "commissioned_safety_binding" else PROFILE_ORDER
    if case["signature_valid"]:
        assert case["stage"] != "signature"
    else:
        assert order.index(case["stage"]) <= order.index("signature")


@pytest.mark.parametrize("case", V3_SIZED, ids=lambda c: c["name"])
def test_an_oversized_profile_is_refused_before_it_is_parsed(case: dict) -> None:
    """Without the bound, the case reaches the verdict the corpus records for it."""
    assert case["size"] > PROFILE_SIZE_LIMIT
    without = case["without_size_check"]
    with pytest.raises(RefusedError) as excinfo:
        run_v3(case, size_check=False)
    assert (excinfo.value.stage, excinfo.value.reason) == (
        without["stage"],
        without["reason"],
    )


@pytest.mark.parametrize("padding", [0, 1], ids=["at-the-limit", "one-over"])
def test_the_profile_bound_is_exactly_the_limit(padding: int) -> None:
    """Insignificant whitespace makes an accepted profile exactly the limit, then one over."""
    message = PROFILE_BASE_CASE["message"]
    data = (
        message[:-1] + " " * (PROFILE_SIZE_LIMIT - len(message) + padding) + "}"
    ).encode()
    assert len(data) == PROFILE_SIZE_LIMIT + padding
    ctx = ProfileContext.from_corpus(PROFILE_BASE_CASE["context"])
    if padding:
        with pytest.raises(RefusedError) as excinfo:
            verify_firmware_profile_bytes(data, ctx)
        assert (excinfo.value.stage, excinfo.value.reason) == ("parses", "malformed")
    else:
        verify_firmware_profile_bytes(data, ctx)


def test_the_largest_accepted_profile_is_the_one_recorded() -> None:
    sizes = [
        c["size"] for c in V3_CASES if c["purpose"] == "commissioned_firmware_profile"
    ]
    assert max(sizes) == V3["largest_accepted_profile_size"] <= PROFILE_SIZE_LIMIT


def test_every_stage_v3_changes_is_exercised_for_both_purposes() -> None:
    for purpose, order in (
        ("commissioned_safety_binding", ORDER),
        ("commissioned_firmware_profile", PROFILE_ORDER),
    ):
        reached = {c["stage"] for c in V3_REJECT_CASES if c["purpose"] == purpose}
        assert reached == set(order[: order.index("authority") + 1]), purpose


def _context_with(anchors: dict[str, Any]) -> VerifierContext:
    context = copy.deepcopy(BASE_CONTEXT)
    context["anchors"].update(anchors)
    return VerifierContext.from_corpus(context)


def test_a_current_slot_holding_ml_dsa_alone_is_no_current_anchor() -> None:
    """A slot without its Ed25519 key is not configured, so no key can be selected.

    The document is the previous slot's, valid: read as configured, the
    ML-DSA-only slot would let selection reach `superseded_signer`.
    """
    case = next(
        c for c in V3_REJECT_CASES if c["name"] == "binding_signed_by_the_previous_slot"
    )
    context = copy.deepcopy(case["context"])
    current = context["anchors"]["commissioning_anchor_current"]
    context["anchors"]["commissioning_anchor_current"] = {
        "ml-dsa-65": current["ml-dsa-65"]
    }
    envelope = json.loads(case["message"])
    with pytest.raises(RefusedError) as excinfo:
        verify_binding(
            envelope["binding"],
            VerifierContext.from_corpus(context),
            envelope["signatures"],
        )
    assert (excinfo.value.stage, excinfo.value.reason) == (
        "key_selection",
        "unknown_signer",
    )


# --------------------------------------------------------------------------
# Grammar mutations
# --------------------------------------------------------------------------
#
# The corpus carries a vector per grammar class. These mutations cover the
# neighbouring shapes it does not enumerate, and they exist because the first
# reference verifier passed every published case while accepting an unknown
# sensor key, an unknown proof key and a `gpio_level` on a channel with no pin
# — and *raised* on a `signing_key` that was not base64, which is not a refusal
# at all. A corpus cannot catch that on its own: it only asserts what it lists.

BASE: dict[str, Any] = {
    "binding": BASE_ENVELOPE["binding"],
    "context": BASE_CONTEXT,
    "signatures": BASE_ENVELOPE["signatures"],
}

#: Built rather than written. See `_hostile_shapes`.
LONE_SURROGATE = chr(0xD800)


def _mutated(mutate: Callable[[dict], Any]) -> dict:
    case = copy.deepcopy(BASE)
    mutate(case["binding"])
    return case


def _verify(case: dict) -> Any:
    return verify_binding(
        case["binding"],
        VerifierContext.from_corpus(case["context"]),
        case["signatures"],
    )


def _verify_envelope(envelope: Any) -> Any:
    from ori.security.commissioning.binding import verify_binding_envelope

    return verify_binding_envelope(envelope, VerifierContext.from_corpus(BASE_CONTEXT))


def _verify_profile_envelope(envelope: Any) -> Any:
    return verify_firmware_profile_envelope(
        envelope, ProfileContext.from_corpus(PROFILE_BASE_CASE["context"])
    )


GRAMMAR_MUTATIONS: dict[str, Callable[[dict], Any]] = {
    "unknown_capacity_key": lambda b: b["zones"][0]["rated_capacity"].update(
        {"derived_from": "nameplate photo"}
    ),
    "unknown_identity_key": lambda b: b["zones"][0]["actuator"]["identity"].update(
        {"board": "sainsmart-8ch"}
    ),
    "unknown_zone_key": lambda b: b["zones"][0].update({"notes": "see folder"}),
    "provenance_outside_the_vocabulary": lambda b: b["zones"][0][
        "rated_capacity"
    ].update({"provenance": "assumed"}),
    "gpio_level_outside_the_vocabulary": lambda b: b["zones"][0]["proof"][
        "observations"
    ][0].update({"gpio_level": "floating"}),
    "active_high_as_a_string": lambda b: b["zones"][0]["actuator"]["identity"].update(
        {"active_high": "false"}
    ),
    "load_present_as_a_string": lambda b: b["zones"][0]["proof"]["observations"][
        0
    ].update({"load_present_after": "no"}),
    "noise_floor_of_zero": lambda b: b["zones"][0]["sensor"].update(
        {"noise_floor": 0.0}
    ),
    "inverted_sensor_range": lambda b: b["zones"][0]["sensor"].update(
        {"range_min": 100.0, "range_max": 0.0}
    ),
    "binding_seq_below_one": lambda b: b.update({"binding_seq": 0}),
    "undemonstrated_carrying_observations": lambda b: b["zones"][0]["proof"].update(
        {"method": "undemonstrated"}
    ),
    "empty_observation_list": lambda b: b["zones"][0]["proof"].update(
        {"observations": []}
    ),
    "signing_keys_as_a_prefixed_string": lambda b: b.update(
        {"signing_keys": "ed25519:" + b["signing_keys"]["ed25519"]}
    ),
    "signing_keys_with_non_strict_base64": lambda b: b["signing_keys"].update(
        {"ed25519": b["signing_keys"]["ed25519"] + "\n"}
    ),
    "signing_keys_naming_an_unaccepted_algorithm": lambda b: b["signing_keys"].update(
        {"ml-dsa-87": b["signing_keys"]["ed25519"]}
    ),
    "signing_keys_empty": lambda b: b.update({"signing_keys": {}}),
    "v2s_signing_key_beside_signing_keys": lambda b: b.update(
        {"signing_key": "ed25519:" + b["signing_keys"]["ed25519"]}
    ),
    "v2s_signing_key_in_place_of_signing_keys": lambda b: b.update(
        {"signing_key": "ed25519:" + b.pop("signing_keys")["ed25519"]}
    ),
    "limiting_element_absent": lambda b: b["zones"][0]["rated_capacity"].pop(
        "limiting_element"
    ),
    "limiting_element_outside_the_vocabulary": lambda b: b["zones"][0][
        "rated_capacity"
    ].update({"limiting_element": "busbar"}),
    "limiting_element_as_a_list": lambda b: b["zones"][0]["rated_capacity"].update(
        {"limiting_element": ["conductor"]}
    ),
    "zones_absent": lambda b: b.update({"zones": []}),
    # The field-type table, driven. A key set is not a grammar: two
    # implementations can agree on which keys exist and disagree on what may
    # sit behind them.
    "gpio_pin_as_a_boolean": lambda b: b["zones"][0]["actuator"]["identity"].update(
        {"gpio_pin": True}
    ),
    "capacity_value_as_a_boolean": lambda b: b["zones"][0]["rated_capacity"].update(
        {"value": True}
    ),
    "load_presence_as_an_integer": lambda b: b["zones"][0]["proof"]["observations"][
        0
    ].update({"load_present_after": 0}),
    "performed_at_ms_as_a_float": lambda b: b["zones"][0]["proof"].update(
        {"performed_at_ms": 1800000000000.0}
    ),
    "issued_at_ms_as_a_string": lambda b: b.update({"issued_at_ms": "1800000000000"}),
    "zone_id_empty": lambda b: b["zones"][0].update({"zone_id": ""}),
    "actor_whitespace_only": lambda b: b.update({"actor": "\t "}),
    "instrument_empty": lambda b: b["zones"][0]["proof"]["observations"][0].update(
        {"instrument": ""}
    ),
    "calibration_ref_empty": lambda b: b["zones"][0]["sensor"].update(
        {"calibration_ref": ""}
    ),
    # `v` is an integer, exactly 1. `True == 1` and `1.0 == 1` in Python, so a
    # check written as `!= 1` accepts both; each spells different signing bytes.
    "v_as_a_boolean": lambda b: b.update({"v": True}),
    "v_as_a_float": lambda b: b.update({"v": 1.0}),
    "v_of_another_version": lambda b: b.update({"v": 2}),
}

B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _same_bytes_other_spellings(b64: str) -> list[str]:
    """Every alternative spelling of `b64` that decodes to identical bytes.

    Derived from the corpus key rather than written down, so it cannot go stale
    when the test keys change. Base64 leaves the low bits of the final
    character unused whenever the input is not a multiple of three, and a
    validating decoder ignores them.
    """
    raw = base64.b64decode(b64, validate=True)
    variants = []
    for index, char in enumerate(b64):
        if char == "=":
            continue
        for candidate in B64_ALPHABET:
            if candidate == char:
                continue
            variant = b64[:index] + candidate + b64[index + 1 :]
            try:
                if base64.b64decode(variant, validate=True) == raw:
                    variants.append(variant)
            except Exception:  # noqa: BLE001 - candidate simply does not decode
                continue
    return variants


def test_strict_decoding_alone_would_admit_several_spellings() -> None:
    """The premise of the canonical rule, asserted rather than assumed.

    If this ever finds no alternatives, the rule below is testing nothing and
    the reason for it has changed.
    """
    key = BASE["binding"]["signing_keys"]["ed25519"]
    assert _same_bytes_other_spellings(key), (
        "no alternative spelling decodes to the same key; the canonical "
        "encoding rule no longer has the problem it was written for"
    )


def test_non_canonical_key_spellings_are_malformed() -> None:
    """Same key, different bytes on the wire. Only round-trip equality sees it."""
    key = BASE["binding"]["signing_keys"]["ed25519"]
    for variant in _same_bytes_other_spellings(key):
        case = _mutated(lambda b, v=variant: b["signing_keys"].update({"ed25519": v}))
        with pytest.raises(RefusedError) as excinfo:
            _verify(case)
        assert excinfo.value.reason == "malformed", variant
        assert excinfo.value.stage == "parses", variant


def test_non_canonical_signature_spellings_are_a_malformed_set() -> None:
    """The rule that applies to a key applies to a component, under the suite's verdict."""
    signature = BASE["signatures"][0].removeprefix("ed25519:")
    variants = _same_bytes_other_spellings(signature)
    assert variants, "no alternative spelling of the signature to test"
    for variant in variants:
        envelope = {"binding": BASE["binding"], "signatures": ["ed25519:" + variant]}
        with pytest.raises(RefusedError) as excinfo:
            _verify_envelope(envelope)
        assert excinfo.value.reason == "malformed_signature_set", variant
        assert excinfo.value.stage == "signature_set", variant


def _hostile_shapes() -> list[Callable[[dict], Any]]:
    """Values chosen to break decoders and lookups rather than checks.

    Wrong JSON types where objects are expected; arrays and objects where a
    closed vocabulary is expected, which are unhashable and raise TypeError on
    a membership test written before a type test; and unpaired surrogates,
    which `json.loads` produces from a `\\\\ud800` escape and which survive
    every type check to raise UnicodeEncodeError at canonicalisation.

    The surrogates are built with `chr()` rather than written as literals. A
    literal would put a real lone surrogate into this module's compiled
    constants, and importing it raises on Python 3.13+ -- the defect under
    test, relocated into the test that is supposed to catch it.
    """
    return [
        lambda b: b.update({"zones": "not a list"}),
        lambda b: b["zones"].__setitem__(0, "not an object"),
        lambda b: b["zones"][0].update({"sensor": None}),
        lambda b: b["zones"][0].update({"actuator": []}),
        lambda b: b["zones"][0].update({"proof": 7}),
        lambda b: b["zones"][0].update({"rated_capacity": "10A"}),
        lambda b: b["zones"][0]["actuator"].update({"identity": "gpio26"}),
        lambda b: b["zones"][0]["actuator"].update({"commissioned_mapping": []}),
        lambda b: b["zones"][0]["proof"].update({"observations": "not a list"}),
        lambda b: b["zones"][0]["proof"].update({"observations": [None]}),
        # Unhashable values against every closed vocabulary.
        lambda b: b["zones"][0]["actuator"].update({"kind": []}),
        lambda b: b["zones"][0]["proof"].update({"method": {}}),
        lambda b: b["zones"][0]["rated_capacity"].update({"provenance": []}),
        lambda b: b["zones"][0]["actuator"]["commissioned_mapping"].update(
            {"open_protected_circuit": {}}
        ),
        lambda b: b["zones"][0]["actuator"]["commissioned_mapping"].update(
            {"de_energised_terminal_state": []}
        ),
        lambda b: b["zones"][0]["proof"]["observations"][0].update({"commanded": {}}),
        lambda b: b["zones"][0]["proof"]["observations"][0].update({"coil_state": []}),
        lambda b: b["zones"][0]["proof"]["observations"][0].update(
            {"terminal_state_observed": {}}
        ),
        lambda b: b["zones"][0]["proof"]["observations"][0].update({"gpio_level": []}),
        # Unpaired surrogates, in a value, in a nested value, and in a key.
        lambda b: b.update({"reason": LONE_SURROGATE}),
        lambda b: b["zones"][0].update({"zone_id": "a" + chr(0xDFFF) + "b"}),
        lambda b: b["zones"][0]["sensor"].update({"calibration_ref": chr(0xDC00)}),
        lambda b: b["zones"][0]["sensor"].update({LONE_SURROGATE: "surrogate key"}),
        # Encodings.
        lambda b: b["signing_keys"].update({"ed25519": "!!!!not base64!!!!"}),
        lambda b: b["signing_keys"].update({"ed25519": 42}),
        lambda b: b["signing_keys"].update({"ed25519": []}),
        lambda b: b.update({"signing_keys": 42}),
        lambda b: b.update({"signing_keys": []}),
        lambda b: b["signing_keys"].update({LONE_SURROGATE: "x"}),
        lambda b: b.update({"supersedes": 7}),
        lambda b: b.update({"binding_seq": "one"}),
        lambda b: b.update({"v": "1"}),
    ]


def test_the_verifier_never_raises_anything_but_a_refusal() -> None:
    """A verifier that throws on malformed input has not refused it.

    The caller cannot distinguish a crash from a rejection, so the contract
    requires a verdict. Every shape here reached an exception at some point in
    development rather than a verdict.
    """
    for index, mutate in enumerate(_hostile_shapes()):
        case = _mutated(mutate)
        try:
            _verify(case)
        except RefusedError as refusal:
            assert refusal.reason == "malformed", f"hostile[{index}]: {refusal.reason}"
            assert refusal.stage == "parses", f"hostile[{index}]: {refusal.stage}"
        except Exception as exc:  # noqa: BLE001 - that is the failure under test
            pytest.fail(
                f"hostile[{index}] raised {type(exc).__name__} instead of "
                f"returning a verdict: {exc}"
            )
        else:
            pytest.fail(f"hostile[{index}] was accepted")


def test_neither_envelope_form_raises_on_hostile_input() -> None:
    """Both wire wrappers, not only the one the corpus happens to exercise.

    `signatures` is any JSON value at `parses` and judged at `signature_set`;
    every other corruption is the wrapper's grammar.
    """
    envelopes: list[tuple[str, dict, Callable[[Any], Any]]] = [
        ("binding", BASE_ENVELOPE, _verify_envelope),
        ("firmware_profile", PROFILE_BASE_ENVELOPE, _verify_profile_envelope),
    ]
    set_stage = ("signature_set", "malformed_signature_set")
    corruptions: list[tuple[Callable[[dict, str], Any], tuple[str, str]]] = [
        (lambda e, k: e.update({"signatures": []}), set_stage),
        (lambda e, k: e.update({"signatures": {}}), set_stage),
        (lambda e, k: e.update({"signatures": 64}), set_stage),
        (lambda e, k: e.update({"signatures": None}), set_stage),
        (lambda e, k: e.update({"signatures": [None]}), set_stage),
        (lambda e, k: e.update({"signatures": "ed25519:" + LONE_SURROGATE}), set_stage),
        (
            lambda e, k: e.update({"signatures": ["ed25519:" + LONE_SURROGATE]}),
            set_stage,
        ),
        (
            lambda e, k: e.update({"signatures": [LONE_SURROGATE + ":x"]}),
            ("signature_set", "unknown_algorithm"),
        ),
        (lambda e, k: e.update({k: "not an object"}), ("parses", "malformed")),
        (lambda e, k: e.update({k: []}), ("parses", "malformed")),
        (lambda e, k: e.update({k: None}), ("parses", "malformed")),
        (lambda e, k: e.update({"extra": "unauthenticated"}), ("parses", "malformed")),
        (
            lambda e, k: e.update({"signature": e.pop("signatures")[0]}),
            ("parses", "malformed"),
        ),
        (
            lambda e, k: e.update({"signature": e["signatures"][0]}),
            ("parses", "malformed"),
        ),
        (lambda e, k: e.pop("signatures"), ("parses", "malformed")),
        (lambda e, k: e.pop(k), ("parses", "malformed")),
    ]
    for form, envelope, verify in envelopes:
        for index, (corrupt, expected) in enumerate(corruptions):
            broken = copy.deepcopy(envelope)
            corrupt(broken, form)
            try:
                verify(broken)
            except RefusedError as refusal:
                assert (refusal.stage, refusal.reason) == expected, f"{form}[{index}]"
            except Exception as exc:  # noqa: BLE001 - the property under test
                pytest.fail(
                    f"{form}[{index}] raised {type(exc).__name__} instead of "
                    f"returning a verdict: {exc}"
                )
            else:
                pytest.fail(f"{form}[{index}] was accepted")


@pytest.mark.parametrize("name", sorted(GRAMMAR_MUTATIONS), ids=str)
def test_grammar_mutations_are_malformed(name: str) -> None:
    """Every neighbouring shape the corpus does not enumerate is `malformed`."""
    case = _mutated(GRAMMAR_MUTATIONS[name])
    with pytest.raises(RefusedError) as excinfo:
        _verify(case)
    assert excinfo.value.reason == "malformed", name
    assert excinfo.value.stage == "parses", name


@pytest.mark.parametrize("version", [True, 1.0], ids=["boolean", "float"])
def test_a_signed_non_integer_version_is_refused(version: Any) -> None:
    """Signed by the commissioning key, so only the grammar can refuse it.

    A verifier that compared `v` by value accepted these: the canonical bytes
    carry `true` or `1.0`, the signature covers them, and a byte-strict
    consumer refuses the same document.
    """
    from tests.commissioning.signing import sign_envelope

    binding = copy.deepcopy(BASE["binding"])
    binding["v"] = version
    envelope = sign_envelope(binding, CURRENT_SEED)
    signed = copy.deepcopy(BASE["binding"])
    assert _verify_envelope(sign_envelope(signed, CURRENT_SEED)), (
        "the re-signer is wrong"
    )
    with pytest.raises(RefusedError) as excinfo:
        _verify_envelope(envelope)
    assert (excinfo.value.stage, excinfo.value.reason) == ("parses", "malformed")


@pytest.mark.parametrize(
    "version", [True, 1.0, "1"], ids=["boolean", "float", "string"]
)
def test_a_profile_with_a_non_integer_version_is_refused(version: Any) -> None:
    profile = copy.deepcopy(PROFILE_BASE_ENVELOPE["firmware_profile"])
    profile["v"] = version
    with pytest.raises(RefusedError) as excinfo:
        verify_firmware_profile(
            profile,
            ProfileContext.from_corpus(PROFILE_BASE_CASE["context"]),
            PROFILE_BASE_ENVELOPE["signatures"],
        )
    assert (excinfo.value.stage, excinfo.value.reason) == ("parses", "malformed")


# --------------------------------------------------------------------------
# The wire form
# --------------------------------------------------------------------------
#
# The corpus stores decoded objects, so it cannot carry what only bytes can
# express. A repeated key is the case evidence/v2 names: it collapses before
# any grammar check sees it, and which occurrence survives depends on the
# parser.


def test_a_wire_document_with_a_repeated_key_is_malformed() -> None:
    from ori.security.commissioning.binding import parse_document

    text = json.dumps(BASE_ENVELOPE, indent=1)
    assert parse_document(text) == json.loads(text)
    for old, new in (
        ('"binding_seq": 1', '"binding_seq": 5, "binding_seq": 1'),
        ('"v": 1', '"v": 1, "v": 1'),
        ('"gpio_pin": 26', '"gpio_pin": 27, "gpio_pin": 26'),
        ('"signatures": [', '"signatures": ["x"], "signatures": ['),
        ('"ed25519": "', '"ed25519": "x", "ed25519": "'),
    ):
        assert old in text
        with pytest.raises(RefusedError) as excinfo:
            parse_document(text.replace(old, new, 1))
        assert (excinfo.value.stage, excinfo.value.reason) == ("parses", "malformed")
    with pytest.raises(RefusedError):
        parse_document("{not json")


def _nested(depth: int) -> list:
    """A list nested `depth` deep, built without recursion."""
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


@pytest.mark.parametrize(
    "place",
    [
        lambda b, v: b.update({"supersedes": v}),
        lambda b, v: b["zones"][0].update({"zone_id": v}),
        lambda b, v: b["zones"][0]["actuator"]["identity"].update({"gpio_pin": v}),
        lambda b, v: b["zones"][0]["proof"]["observations"][0].update(
            {"instrument": v}
        ),
        lambda b, v: b["zones"].append(v),
    ],
    ids=["supersedes", "zone_id", "gpio_pin", "instrument", "zone"],
)
def test_nesting_past_the_recursion_limit_is_malformed_not_a_crash(place: Any) -> None:
    """The grammar bounds the document's shape; nothing before it may recurse.

    Built past the interpreter's limit so that any recursive walk over the
    unchecked tree raises instead of refusing. The canonical form is checked
    the same way, because the loader canonicalises an unverified document to
    ask whether it is the one already in force.
    """
    from ori.security.commissioning.binding import canonical_bytes, parse_document

    deep = _nested(sys.getrecursionlimit() * 4)
    case = _mutated(lambda b: place(b, deep))
    with pytest.raises(RefusedError) as excinfo:
        _verify(case)
    assert (excinfo.value.stage, excinfo.value.reason) == ("parses", "malformed")
    with pytest.raises(RefusedError):
        canonical_bytes(case["binding"])
    with pytest.raises(RefusedError) as excinfo:
        parse_document("[" * (sys.getrecursionlimit() * 4))
    assert (excinfo.value.stage, excinfo.value.reason) == ("parses", "malformed")


# --------------------------------------------------------------------------
# v2's raw cases: the byte rules v3 carries
# --------------------------------------------------------------------------
#
# Their envelopes are v2's form, so a v3 verifier refuses each at `parses`
# whatever else it does. Six of them are refused by decoding alone, which is
# the rule they carry into v3; the unpaired surrogate decodes, and its rule is
# held by the hostile shapes above.

RAW_REJECT_CASES = VECTORS["raw_reject_cases"]
DECODE_REFUSED = [
    c for c in RAW_REJECT_CASES if c["name"] != "unpaired_surrogate_in_a_string"
]


@pytest.mark.parametrize("case", DECODE_REFUSED, ids=lambda c: c["name"])
def test_the_loaders_decode_refuses_v2s_raw_byte_cases(case: dict) -> None:
    with pytest.raises(RefusedError) as excinfo:
        decode_binding_bytes(bytes.fromhex(case["envelope_hex"]))
    assert (excinfo.value.stage, excinfo.value.reason) == (
        case["stage"],
        case["reason"],
    )


def test_the_raw_cases_are_the_ones_expected() -> None:
    assert len(DECODE_REFUSED) == len(RAW_REJECT_CASES) - 1


@pytest.mark.parametrize(
    ("generation", "accepted", "required"),
    [
        (1, {"ed25519"}, set()),
        (1, {"ed25519"}, {"ml-dsa-65"}),
        (1, {"ed25519", "rsa"}, {"ed25519"}),
        (1, {"ed25519", "ml-dsa-65", "ml-dsa-87"}, {"ed25519"}),
        (-1, {"ed25519"}, {"ed25519"}),
        (True, {"ed25519"}, {"ed25519"}),
        (2**53 - 1, {"ed25519", "ml-dsa-65"}, {"ed25519"}),
    ],
    ids=[
        "empty-required",
        "required-not-accepted",
        "unknown-identifier",
        "both-ml-dsa-sets",
        "negative-generation",
        "boolean-generation",
        "no-room-for-updates",
    ],
)
def test_an_invalid_policy_is_refused(
    generation: Any, accepted: set[str], required: set[str]
) -> None:
    from ori.security.signature_suite import Policy

    with pytest.raises(ValueError, match="invalid_policy"):
        Policy(generation, frozenset(accepted), frozenset(required))
