# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-config-signing/v1's float spelling, driven through the canonicaliser.

The signed payload spells a finite float as Python's ``repr`` does and a
non-finite one as ``json.dumps`` does; a producer that spells one otherwise
signs bytes this verifier never reconstructs.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from ori.security.config_signatures import canonical_config_signature_payload

CORPUS = json.loads(
    (
        Path(__file__).parent
        / "vectors"
        / "runtime_config_signing"
        / "float-spelling-v1.json"
    ).read_text(encoding="utf-8")
)
CASES: list[dict[str, Any]] = CORPUS["cases"]


def _value(case: dict[str, Any]) -> float:
    return float.fromhex(case["value_hex"])


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_the_signed_payload_spells_each_float_as_the_contract_does(
    case: dict[str, Any],
) -> None:
    raw = {
        "value": _value(case),
        "config_signature": {
            "schema": "ori.config_signature.v1",
            "signed_at_ms": 1,
            "signer_id": "signer",
        },
    }
    payload = canonical_config_signature_payload(raw).decode("utf-8")
    # Anchored on both sides: a longer spelling of the same prefix is not it.
    assert payload.startswith(f'{{"config":{{"value":{case["canonical"]}}},"schema"')


def test_the_corpus_states_the_canonical_payload_clause() -> None:
    assert CORPUS["contract"] == "runtime-config-signing/v1"
    assert CORPUS["section"] == "Canonical Signed Payload"
    assert len(CASES) == len({c["id"] for c in CASES})
