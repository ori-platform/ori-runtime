# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The runtime's export sealing against gateway-api/v2's vendored vectors.

The runtime is the producer only: the reader verdicts in the corpus are the
gateway's, so these tests check what a sealer must reproduce byte for byte.
"""

from __future__ import annotations

import json
from base64 import urlsafe_b64decode
from pathlib import Path
from typing import Any

import pytest

from ori.security.gateway_export_encryption import (
    EXPORT_FORMAT,
    ExportSecretError,
    GatewayExportSealer,
    check_export_secret,
    export_key_id,
    export_secret_bytes,
)

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "gateway_api" / "export-encryption-v2.json"
    ).read_text()
)
ACCEPTED = [case for case in CORPUS["cases"] if case["expected"] == "accepted"]


def _unb64(value: str) -> bytes:
    return urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _secret_for(key_id: str) -> str:
    for derived in CORPUS["derived"].values():
        if derived["key_id"] == key_id:
            return str(derived["secret"])
    raise AssertionError(f"no corpus secret derives {key_id}")


def test_the_format_is_the_contracts():
    assert EXPORT_FORMAT == CORPUS["format"]


@pytest.mark.parametrize("which", sorted(CORPUS["derived"]))
def test_each_key_id_is_derived_as_the_contract_states(which):
    derived = CORPUS["derived"][which]
    assert export_key_id(derived["secret"]) == derived["key_id"]


def test_derivation_trims_exactly_the_contracts_white_space():
    case = CORPUS["derivation_strips_white_space"]
    assert export_key_id(case["secret"]) == case["key_id"]


def test_trimming_keeps_the_separators_python_strip_would_remove():
    assert export_secret_bytes("\x1fsecret\x1c") == b"\x1fsecret\x1c"


@pytest.mark.parametrize(
    "case", CORPUS["secret_floor"], ids=[c["name"] for c in CORPUS["secret_floor"]]
)
def test_the_secret_floor_starts_or_refuses_as_the_contract_states(case):
    if case["expected"] == "starts":
        check_export_secret(case["secret"], name="ORI_SECRET")
        GatewayExportSealer(case["secret"])
        return
    assert case["expected"] == "refused"
    with pytest.raises(ExportSecretError):
        check_export_secret(case["secret"], name="ORI_SECRET")
    with pytest.raises(ExportSecretError):
        GatewayExportSealer(case["secret"])


def test_the_known_answer_is_reproduced():
    answer = CORPUS["known_answer"]
    plaintext: dict[str, Any] = json.loads(answer["plaintext"])
    aad = json.loads(answer["aad"])
    sealer = GatewayExportSealer(CORPUS["secrets"]["current"])
    sealed = sealer.seal(
        plaintext,
        request_id=aad["request_id"],
        device_id=aad["device_id"],
        export_type=aad["export_type"],
        nonce=bytes.fromhex(answer["nonce_hex"]),
    )
    assert sealed["encryption"]["key_id"] == aad["key_id"]
    assert _unb64(sealed["encryption"]["ciphertext"]).hex() == answer["ciphertext_hex"]


@pytest.mark.parametrize("case", ACCEPTED, ids=[c["name"] for c in ACCEPTED])
def test_an_accepted_response_is_what_the_runtime_seals(case):
    response = {k: v for k, v in case["response"].items() if k != "auth"}
    envelope = response["encryption"]
    request = case["reader"]["request"]
    sealed = GatewayExportSealer(_secret_for(envelope["key_id"])).seal(
        case["plaintext"],
        request_id=request["request_id"],
        device_id=request["device_id"],
        export_type=request["export_type"],
        nonce=_unb64(envelope["nonce"]),
    )
    assert sealed == response


def test_the_routing_members_come_from_the_request_not_the_payload():
    sealer = GatewayExportSealer(CORPUS["secrets"]["current"])
    payload = {"request_id": "other", "device_id": "other", "export_type": "other"}
    sealed = sealer.seal(
        payload, request_id="r-1", device_id="dev-01", export_type="action_log"
    )
    assert (sealed["request_id"], sealed["device_id"], sealed["export_type"]) == (
        "r-1",
        "dev-01",
        "action_log",
    )


def test_auth_is_not_sealed():
    sealer = GatewayExportSealer(CORPUS["secrets"]["current"])
    nonce = bytes(12)
    with_auth = sealer.seal(
        {"items": [], "auth": {"signature": "x"}},
        request_id="r-1",
        device_id="dev-01",
        export_type="action_log",
        nonce=nonce,
    )
    without = sealer.seal(
        {"items": []},
        request_id="r-1",
        device_id="dev-01",
        export_type="action_log",
        nonce=nonce,
    )
    assert with_auth == without


def test_each_sealing_draws_a_fresh_nonce():
    sealer = GatewayExportSealer(CORPUS["secrets"]["current"])
    nonces = {
        sealer.seal({}, request_id="r-1", device_id="dev-01", export_type="action_log")[
            "encryption"
        ]["nonce"]
        for _ in range(64)
    }
    assert len(nonces) == 64


@pytest.mark.parametrize("length", [11, 13])
def test_a_nonce_of_the_wrong_length_is_refused(length):
    sealer = GatewayExportSealer(CORPUS["secrets"]["current"])
    with pytest.raises(ValueError):
        sealer.seal(
            {},
            request_id="r-1",
            device_id="dev-01",
            export_type="action_log",
            nonce=bytes(length),
        )


_CONTRACT_WHITE_SPACE = [
    *range(0x09, 0x0E),
    0x20,
    0x85,
    0xA0,
    0x1680,
    *range(0x2000, 0x200B),
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
]


@pytest.mark.parametrize("code", _CONTRACT_WHITE_SPACE, ids=lambda c: f"U+{c:04X}")
def test_each_contract_white_space_is_trimmed(code):
    secret = CORPUS["secrets"]["current"]
    padded = chr(code) + secret + chr(code)
    assert export_key_id(padded) == export_key_id(secret)


@pytest.mark.parametrize("code", [0x1B, 0x200B, 0xFEFF], ids=lambda c: f"U+{c:04X}")
def test_other_characters_are_kept(code):
    secret = CORPUS["secrets"]["current"]
    assert export_key_id(chr(code) + secret) != export_key_id(secret)


@pytest.mark.parametrize("code", range(0x1C, 0x20), ids=lambda c: f"U+{c:04X}")
def test_each_separator_refuses_the_secret_wherever_it_sits(code):
    secret = CORPUS["secrets"]["current"]
    for placed in (
        chr(code) + secret,
        secret + chr(code),
        secret[:8] + chr(code) + secret[8:],
    ):
        with pytest.raises(ExportSecretError):
            check_export_secret(placed, name="ORI_SECRET")
