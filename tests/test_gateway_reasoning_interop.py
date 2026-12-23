# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Gateway-signed reasoning responses verified by this runtime's own verifier.

The fixture is what `ori-gateway`'s dispatcher emitted under gateway-api/v3
for a fixed clock and a published test secret: a reply and an error response,
neither carrying an action, tier or confidence. Verifying each one here proves
the bytes the gateway signs are the bytes this runtime re-serialises.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
    GatewayMessageAuthError,
    GatewayReplayCache,
)

FIXTURE = (
    pathlib.Path(__file__).parent
    / "fixtures"
    / "gateway_signed_reasoning_responses.json"
)


@pytest.fixture(scope="module")
def corpus() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _verifier(corpus: dict) -> GatewayMessageAuthenticator:
    config = GatewayMessageAuthConfig(shared_secret=corpus["secret"])
    return GatewayMessageAuthenticator(
        config,
        replay_cache=GatewayReplayCache(
            ttl_ms=config.replay_ttl_ms, max_skew_ms=config.max_skew_ms, start_ms=0
        ),
    )


def test_every_gateway_signed_response_verifies_here(corpus):
    names = []
    for case in corpus["cases"]:
        verified = _verifier(corpus).verify(
            case["response"],
            message_type="reasoning_response",
            expected_device_id=corpus["device_id"],
            expected_request_id=case["request_id"],
            now_ms_value=corpus["signed_at_ms"] + 1,
        )
        assert verified["device_id"] == corpus["device_id"]
        assert not {"action_tier", "confidence", "proposed_action"} & set(verified)
        if case.get("provider_error"):
            assert verified["error"]
        names.append(case["name"])
    assert set(names) == {"reply", "error_response"}


@pytest.mark.parametrize(
    "field, value, reason",
    [
        ("text", "forged", "invalid_signature"),
        ("action_tier", "D", "invalid_signature"),
        ("device_id", "site-b", "device_mismatch"),
    ],
)
def test_a_forged_field_is_refused(corpus, field, value, reason):
    """A member added or changed after signing breaks the signature, a tier
    claim included."""
    case = corpus["cases"][0]
    forged = dict(case["response"])
    forged[field] = value
    with pytest.raises(GatewayMessageAuthError, match=reason):
        _verifier(corpus).verify(
            forged,
            message_type="reasoning_response",
            expected_device_id=corpus["device_id"],
            expected_request_id=case["request_id"],
            now_ms_value=corpus["signed_at_ms"] + 1,
        )
