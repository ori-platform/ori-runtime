# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-config-signing/v2's envelope corpus, decided by the runtime.

Every case is decided on its named anchor configuration under its step's kept
policy, and must reach the corpus's verdict at the corpus's stage. The keys are
the corpus's disclosed test material, built here directly and never read from
an environment, where the published-key refusal would stop them.
"""

from __future__ import annotations

import base64
import datetime
import json
from pathlib import Path
from typing import Any

import pytest

from ori.security.config_signature_v2 import (
    Anchor,
    Verdict,
    legacy_policy_verdict,
    message,
    verify_envelope,
)
from ori.security.signature_suite import (
    Policy,
    SignatureSetRefusedError,
    parse_signature_set,
    signing_input,
)

CORPUS = json.loads(
    (
        Path(__file__).parent
        / "vectors/runtime_config_signing_v2/signature-set-vectors-v2.json"
    ).read_text()
)

_SLOTS = {
    "provisioning_current": ("provisioning", False),
    "provisioning_previous": ("provisioning", True),
    "commissioning_current": ("commissioning", False),
    "commissioning_previous": ("commissioning", True),
    "commercial": ("entitlement", False),
}


def _anchors(name: str) -> dict[str, Anchor]:
    anchors = {}
    for slot, configured in CORPUS["anchor_configurations"][name].items():
        anchor_class, previous = _SLOTS[slot]
        anchors[slot] = Anchor(
            anchor_class=anchor_class,  # type: ignore[arg-type]
            previous=previous,
            keys={
                algorithm: base64.b64decode(text)
                for algorithm, text in configured["keys"].items()
            },
        )
    return anchors


def _policy(case: dict[str, Any]) -> Policy:
    policy = case["policy"]
    return Policy(
        generation=policy["generation"],
        accepted=frozenset(policy["accepted"]),
        required=frozenset(policy["required"]),
    )


def _verdict(case: dict[str, Any]) -> dict[str, str]:
    if case["legacy"]:
        refused = legacy_policy_verdict(case["config_signature"], _policy(case))
        assert refused is not None, "the corpus's legacy case is a refusal"
        verdict = refused
    else:
        verdict = verify_envelope(
            case["config"],
            case["config_signature"],
            anchors=_anchors(case["anchors"]),
            policy=_policy(case),
            retained=case["retained"],
        )
    if verdict.result == "accepted":
        return {"result": "accepted"}
    return {"result": "refused", "stage": verdict.stage, "reason": verdict.reason}


@pytest.mark.parametrize("case", CORPUS["cases"], ids=lambda c: c["name"])
def test_each_case_reaches_its_verdict(case: dict[str, Any]) -> None:
    assert _verdict(case) == case["expected"], case["note"]


@pytest.mark.parametrize(
    "case",
    [c for c in CORPUS["cases"] if not c["legacy"] and c["message_b64"]],
    ids=lambda c: c["name"],
)
def test_the_signed_bytes_are_the_corpus_s(case: dict[str, Any]) -> None:
    derived = message(case["config"], case["config_signature"])
    assert derived == base64.b64decode(case["message_b64"])
    if case["signing_input_b64"] is None:
        return
    try:
        components = parse_signature_set(case["config_signature"]["signatures"])
    except SignatureSetRefusedError:
        pytest.fail("a case with a signing input has a well-formed set")
    assert signing_input(components, derived) == base64.b64decode(
        case["signing_input_b64"]
    )


def test_the_corpus_covers_every_stage() -> None:
    stages = {c["expected"].get("stage") for c in CORPUS["cases"]}
    assert stages == {None, *CORPUS["verification_order"]}


def _accepted_case() -> dict[str, Any]:
    return next(c for c in CORPUS["cases"] if c["expected"]["result"] == "accepted")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("signed_at_ms", True),
        ("signed_at_ms", 0),
        ("signed_at_ms", 1.0),
        ("signer_id", ""),
        ("signer_id", 7),
        ("schema", "ori.config_signature.v1"),
    ],
)
def test_a_field_of_the_wrong_form_is_malformed(field: str, value: Any) -> None:
    case = _accepted_case()
    envelope = {**case["config_signature"], field: value}
    verdict = verify_envelope(
        case["config"],
        envelope,
        anchors=_anchors(case["anchors"]),
        policy=_policy(case),
        retained=False,
    )
    assert (verdict.stage, verdict.reason) == ("form", "malformed")


def test_an_envelope_that_is_not_a_mapping_is_malformed() -> None:
    case = _accepted_case()
    for envelope in (None, [], "x"):
        verdict = verify_envelope(
            case["config"],
            envelope,
            anchors=_anchors(case["anchors"]),
            policy=_policy(case),
            retained=False,
        )
        assert (verdict.stage, verdict.reason) == ("form", "malformed")


def test_a_legacy_envelope_below_s3_passes_to_v1_verification() -> None:
    s1 = CORPUS["steps"]["S1"]
    policy = Policy(
        s1["generation"], frozenset(s1["accepted"]), frozenset(s1["required"])
    )
    legacy = {"schema": "ori.config_signature.v1", "signature": "ed25519:x"}
    assert legacy_policy_verdict(legacy, policy) is None
    # An absent envelope is require_signed's, and another schema is v1's to refuse.
    assert legacy_policy_verdict(None, policy) is None
    assert legacy_policy_verdict({"schema": "other"}, policy) is None  # S1 passes
    s3 = CORPUS["steps"]["S3"]
    strict = Policy(
        s3["generation"], frozenset(s3["accepted"]), frozenset(s3["required"])
    )
    refused = Verdict("refused", "signature_set", "missing_required_component")
    # At S3 every envelope a legacy document carries is refused, however its
    # schema is spelled: v1 strips the schema it verifies.
    for schema in ("ori.config_signature.v1", " ori.config_signature.v1", "x\n"):
        assert legacy_policy_verdict({**legacy, "schema": schema}, strict) == refused
    assert legacy_policy_verdict({}, strict) == refused
    assert legacy_policy_verdict(None, strict) is None


def test_a_changed_config_fails_the_signature() -> None:
    case = _accepted_case()
    verdict = verify_envelope(
        {**case["config"], "injected": True},
        case["config_signature"],
        anchors=_anchors(case["anchors"]),
        policy=_policy(case),
        retained=False,
    )
    assert (verdict.stage, verdict.reason) == ("signature", "bad_signature")


@pytest.mark.parametrize("second", ["commissioning_current", "provisioning_previous"])
@pytest.mark.parametrize("first", [True, False], ids=["listed-first", "listed-last"])
def test_anchors_sharing_a_key_refuse_whatever_their_order(
    second: str, first: bool
) -> None:
    case = _accepted_case()
    anchors = _anchors(case["anchors"])
    current = anchors["provisioning_current"]
    clone = Anchor(anchors[second].anchor_class, anchors[second].previous, current.keys)
    rest = {k: v for k, v in anchors.items() if k != second}
    ordered = {second: clone, **rest} if first else {**rest, second: clone}
    verdict = verify_envelope(
        case["config"],
        case["config_signature"],
        anchors=ordered,
        policy=_policy(case),
        retained=False,
    )
    reason = "shared_key" if second == "provisioning_previous" else "anchor_collision"
    assert (verdict.stage, verdict.reason) == ("configuration_load", reason)
    for envelope, retained in (
        (case["config_signature"], True),
        ({**case["config_signature"], "extra": 1}, False),
    ):
        verdict = verify_envelope(
            case["config"],
            envelope,
            anchors=ordered,
            policy=_policy(case),
            retained=retained,
        )
        assert (verdict.stage, verdict.reason) == ("configuration_load", reason)


@pytest.mark.parametrize("value", [datetime.date(2026, 1, 1), b"\x00"])
def test_a_config_value_with_no_canonical_spelling_fails_the_signature(
    value: object,
) -> None:
    case = _accepted_case()
    verdict = verify_envelope(
        {**case["config"], "t": value},
        case["config_signature"],
        anchors=_anchors(case["anchors"]),
        policy=_policy(case),
        retained=False,
    )
    assert (verdict.stage, verdict.reason) == ("signature", "bad_signature")


def test_a_config_too_deep_to_spell_fails_the_signature() -> None:
    case = _accepted_case()
    deep: dict[str, Any] = {}
    node = deep
    for _ in range(100_000):  # past the C encoder's recursion limit
        node["a"] = {}
        node = node["a"]
    verdict = verify_envelope(
        {**case["config"], "deep": deep},
        case["config_signature"],
        anchors=_anchors(case["anchors"]),
        policy=_policy(case),
        retained=False,
    )
    assert (verdict.stage, verdict.reason) == ("signature", "bad_signature")
