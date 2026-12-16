# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""firmware-telemetry/v3 refusal counts, judged against the contract's corpus.

Every accepted count fault is recorded as fault evidence with its signed count,
and every refused one consumes no sequence and records nothing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ori.security.firmware.ingest import FirmwareTelemetryGate
from ori.security.firmware.telemetry import COUNTED_COMMAND_VERDICTS
from ori.state.store import StateStore
from tests.firmware.test_fault_v2 import _rows, gate, message, store
from tests.firmware.test_telemetry import PUBLIC_KEY_B64, SEALED_DEVICE, SEALED_HASH

__all__ = ["gate", "store"]

CORPUS = json.loads(
    (
        Path(__file__).parent.parent
        / "vectors"
        / "firmware_telemetry"
        / "fault-count-vectors-v3.json"
    ).read_text()
)
CASES = {case["name"]: case for case in CORPUS["cases"]}
REJECTS = {case["name"]: case for case in CORPUS["reject_cases"]}

# What each declared reason looks like at this verifier's boundary.
REASON_DETAIL = {
    "unexpected_field": "fault object has unexpected fields",
    "unsupported_version": "unsupported fault version",
    "detail_not_in_closed_set": " detail ",
    "invalid_count": "invalid fault count",
}


def test_the_corpus_is_signed_by_the_shared_test_key_for_the_sealed_device() -> None:
    context = CORPUS["verifier_context"]
    assert CORPUS["public_key_b64"] == context["public_key_b64"] == PUBLIC_KEY_B64
    assert context["device_id"] == SEALED_DEVICE
    assert context["capability_hash"] == SEALED_HASH


def test_every_declared_reason_has_a_boundary_form() -> None:
    assert set(CORPUS["reasons"]) == set(REASON_DETAIL)


def test_the_counted_verdicts_are_the_contracts_ten() -> None:
    assert COUNTED_COMMAND_VERDICTS == {
        "malformed",
        "wrong_device",
        "malformed_signature_set",
        "unknown_algorithm",
        "algorithm_not_accepted",
        "missing_required_component",
        "unknown_signer",
        "bad_signature",
        "replayed",
        "storage_failure",
    }


@pytest.mark.parametrize("name", sorted(CASES))
async def test_every_count_is_accepted_and_recorded_with_its_count(
    gate: FirmwareTelemetryGate, store: StateStore, name: str
) -> None:
    case = CASES[name]
    verification = await gate.ingest_fault(message(case), received_at_ms=1)

    assert verification.accepted, verification.error_detail
    assert (verification.version, verification.code, verification.detail) == (
        3,
        "command_refusals_counted",
        case["input"]["detail"],
    )
    faults = await _rows(store, "firmware_fault_events")
    assert len(faults) == 1
    assert json.loads(faults[0][-1])["count"] == case["input"]["count"]
    row = await store.get_firmware_device(SEALED_DEVICE)
    assert row is not None and row["last_seq"] == case["input"]["seq"]


@pytest.mark.parametrize("name", sorted(REJECTS))
async def test_every_refused_count_is_refused_for_its_reason_and_consumes_nothing(
    gate: FirmwareTelemetryGate, store: StateStore, name: str
) -> None:
    case = REJECTS[name]
    verification = await gate.ingest_fault(message(case), received_at_ms=1)

    assert not verification.accepted
    assert verification.error_code == "invalid_envelope"
    assert REASON_DETAIL[case["reason"]] in verification.error_detail
    assert await _rows(store, "firmware_fault_events") == []
    row = await store.get_firmware_device(SEALED_DEVICE)
    assert row is not None and row["last_seq"] == 0
