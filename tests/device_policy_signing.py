# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Sign device-policy/v4 payloads for tests, independently of the verifier.

The signing input is written out here from the contract, not taken from
`ori.policy.device_policy_v4`, so a verifier that drifts from the contract
fails these tests instead of agreeing with itself.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SITE_ID = "site-test-1"


def public_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def sign_v4(key: Ed25519PrivateKey, payload: dict[str, Any]) -> dict[str, Any]:
    """*payload* with an S1 set: one Ed25519 component over the suite's input."""
    unsigned = {k: v for k, v in payload.items() if k != "signatures"}
    canonical = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    message = b"ori.device_policy.v4\x00" + canonical
    data = b"ori.signature_suite.v1\x00ed25519\x00" + message
    signature = base64.b64encode(key.sign(data)).decode("ascii")
    return {**unsigned, "signatures": [f"ed25519:{signature}"]}


def policy_payload(
    key: Ed25519PrivateKey,
    *,
    device_id: str,
    site_id: str = SITE_ID,
    policy_version: int = 2,
    **overrides: object,
) -> dict[str, Any]:
    """A signed v4 payload for (*site_id*, *device_id*), fresh now."""
    now = int(time.time())
    payload: dict[str, Any] = {
        "site_id": site_id,
        "device_id": device_id,
        "tier": "cloud",
        "relay_b_enabled": True,
        "relay_c_enabled": True,
        "cloud_llm_enabled": True,
        "valid_until": now + 3600,
        "policy_version": policy_version,
        "issued_at": now - 10,
        "timestamp": now,
    }
    payload.update(overrides)
    return sign_v4(key, payload)
