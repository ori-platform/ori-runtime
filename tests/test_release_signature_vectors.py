# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-release-bundle/v3's corpus, through the installer's decision core.

Every `load`, `install` and `rollback` case reaches its recorded outcome, and
an accepted install records exactly the corpus's `kept_after`.
"""

import base64
import json
import pathlib
from typing import Any

import pytest

from ori.security import release_signature as rs

CORPUS = json.loads(
    (
        pathlib.Path(__file__).resolve().parent
        / "vectors"
        / "runtime_release_bundle"
        / "vectors-v3.json"
    ).read_text()
)
CASES = CORPUS["cases"]


def _of(kind: str) -> list[dict[str, Any]]:
    return [case for case in CASES if case["kind"] == kind]


def _registry(registry_id: str) -> bytes:
    return base64.b64decode(CORPUS["registries"][registry_id])


def _policies(value: dict[str, Any]) -> dict[str, rs.Policy]:
    return {
        purpose: rs.parse_policy(policy, ordered=False, code="test")
        for purpose, policy in value.items()
    }


def _outcome(decide: Any) -> dict[str, Any]:
    try:
        result = decide()
    except rs.ReleaseBundleError as exc:
        return {"result": "refuse", "reason": exc.code}
    return {"result": "accept", **(result or {})}


@pytest.mark.parametrize("case", _of("load"), ids=lambda c: c["id"])
def test_load_cases(case: dict[str, Any]) -> None:
    def decide() -> None:
        rs.load_key_registry(_registry(case["input"]["registry"]))
        rs.load_installer_policy(case["input"]["policy"])

    assert _outcome(decide) == case["expected"]


@pytest.mark.parametrize("case", _of("install"), ids=lambda c: c["id"])
def test_install_cases(case: dict[str, Any]) -> None:
    given = case["input"]

    def decide() -> dict[str, Any]:
        admitted = rs.decide_envelope(
            base64.b64decode(given["envelope_b64"]),
            registry=rs.load_key_registry(_registry(given["registry"])),
            policy=rs.load_installer_policy(given["policy"]),
            kept=lambda: [_policies(given["kept"])],
        )
        return {
            "kept_after": {
                purpose: rs.policy_json(policy)
                for purpose, policy in admitted.policies.items()
            }
        }

    assert _outcome(decide) == case["expected"]


@pytest.mark.parametrize("case", _of("rollback"), ids=lambda c: c["id"])
def test_rollback_cases(case: dict[str, Any]) -> None:
    prior = case["input"]["prior"]
    refusal = rs.rollback_refusal(
        _policies(case["input"]["kept"]),
        _policies(prior["policies"]) if prior["implements_contract"] else None,
    )
    outcome = (
        {"result": "accept"}
        if refusal is None
        else {"result": "refuse", "reason": refusal}
    )
    assert outcome == case["expected"]


def test_every_kind_and_outcome_is_driven() -> None:
    assert {case["kind"] for case in CASES} == {"load", "install", "rollback"}
    assert len(CASES) == len(_of("load")) + len(_of("install")) + len(_of("rollback"))


@pytest.mark.parametrize("value", [True, False, -1, 1.5])
def test_an_artifact_size_that_is_not_a_json_integer_is_a_form_defect(
    value: object,
) -> None:
    """JSON `true` is a Python int; the corpus carries no such case."""
    accepted = next(
        case
        for case in _of("install")
        if case["expected"]["result"] == "accept" and not case["input"]["kept"]
    )
    given = accepted["input"]
    envelope = json.loads(base64.b64decode(given["envelope_b64"]))
    envelope["artifact_size"] = value
    with pytest.raises(rs.ReleaseBundleError) as refused:
        rs.decide_envelope(
            json.dumps(envelope).encode(),
            registry=rs.load_key_registry(_registry(given["registry"])),
            policy=rs.load_installer_policy(given["policy"]),
            kept=lambda: [],
        )
    assert refused.value.code == "invalid_signature_envelope"
