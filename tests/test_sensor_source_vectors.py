# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""commissioned-safety-binding/v3's Sensor Source corpus, at each stage it judges.

The inventory cases run the inventory stage against a declared source mapping;
the grammar cases run the sensor grammar on one `source_sha256` value; the
revision cases run the revision rule on a zone whose only change is its source.
The signed corpus exercises the same member end to end.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from ori.security.commissioning import binding
from ori.security.commissioning.binding import (
    BindingRefusedError,
    VerifierContext,
    ZoneState,
    source_digest,
    st_inventory,
    st_proof_consistency,
)

VECTOR_DIR = Path(__file__).parent / "vectors" / "commissioned_safety_binding"
SOURCES = json.loads((VECTOR_DIR / "sensor-source-vectors-v3.json").read_text())
# A demonstrated in-force binding from the proof corpus, each zone's sensor
# given a declared source, so the revision rule has a proof to carry.
_PROOFS = json.loads((VECTOR_DIR / "proof-vectors-v3.json").read_text())
_BASE = next(
    c
    for c in _PROOFS["cases"]
    if c["expected_state"] == "in_force"
    and c["binding"]["zones"][0]["proof"]["method"] != "undemonstrated"
)


def _base() -> tuple[dict[str, Any], VerifierContext]:
    document = copy.deepcopy(_BASE["binding"])
    ctx = VerifierContext.from_corpus(_BASE["verifier_context"])
    declared: dict[str, str | None] = {}
    for index, zone in enumerate(document["zones"]):
        digest = source_digest({"protocol": "i2c", "address": 72, "channel": index})
        zone["sensor"]["source_sha256"] = digest
        declared[zone["sensor"]["sensor_id"]] = digest
    return document, replace(ctx, declared_sensor_sources=declared)


@pytest.mark.parametrize("case", SOURCES["inventory_cases"], ids=lambda c: c["name"])
def test_inventory_case(case: dict[str, Any]) -> None:
    document, ctx = _base()
    zone = document["zones"][0]
    zone["sensor"]["source_sha256"] = case["zone_source_sha256"]
    declared = dict(ctx.declared_sensor_sources)
    declared[zone["sensor"]["sensor_id"]] = source_digest(case["declared_source"])
    ctx = replace(ctx, declared_sensor_sources=declared)
    if case["expect"] == "accepted":
        st_inventory(document, ctx)
        return
    with pytest.raises(BindingRefusedError) as refused:
        st_inventory(document, ctx)
    assert (refused.value.stage, refused.value.reason) == ("inventory", case["expect"])


def test_the_inventory_cases_hold_both_verdicts() -> None:
    verdicts = {case["expect"] for case in SOURCES["inventory_cases"]}
    assert verdicts == {"accepted", "unknown_hardware"}


@pytest.mark.parametrize("case", SOURCES["grammar_cases"], ids=lambda c: c["name"])
def test_grammar_case(case: dict[str, Any]) -> None:
    document, _ = _base()
    sensor = document["zones"][0]["sensor"]
    sensor.pop("source_sha256")
    if "source_sha256" in case:
        sensor["source_sha256"] = case["source_sha256"]
    if case["expect"] == "valid":
        binding._parse_sensor(sensor)
        return
    with pytest.raises(BindingRefusedError) as refused:
        binding._parse_sensor(sensor)
    assert (refused.value.stage, refused.value.reason) == ("parses", "malformed")


@pytest.mark.parametrize("case", SOURCES["revision_cases"], ids=lambda c: c["name"])
def test_revision_case(case: dict[str, Any]) -> None:
    document, ctx = _base()
    zone = document["zones"][0]
    proof_at = int(zone["proof"]["performed_at_ms"])
    retained = dict(zone["sensor"], source_sha256=case["retained_source_sha256"])
    zone["sensor"]["source_sha256"] = case["revised_source_sha256"]
    # Legs performed again are later than the retained proof; carried legs are not.
    retained_at = proof_at - 1 if case["legs_performed_again"] else proof_at
    ctx = replace(
        ctx,
        accepted_zone_state={
            zone["zone_id"]: ZoneState(
                identity=dict(zone["actuator"]["identity"]),
                mapping=dict(zone["actuator"]["commissioned_mapping"]),
                sensor=retained,
                proof_at_ms=retained_at,
            )
        },
    )
    document["zones"] = [zone]
    if case["expect"] in {"carried", "fresh"}:
        st_proof_consistency(document, ctx)
        return
    with pytest.raises(BindingRefusedError) as refused:
        st_proof_consistency(document, ctx)
    assert (refused.value.stage, refused.value.reason) == (
        "proof_consistency",
        case["expect"],
    )
