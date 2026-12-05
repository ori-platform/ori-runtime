# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A gateway-side reader of sealed export pages, for tests only.

The runtime seals and never opens, so tests that read a page back open it here,
from gateway-api/v2 *Export Encryption* directly and with none of the runtime's
sealing code.
"""

from __future__ import annotations

import json
from base64 import urlsafe_b64decode
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_WHITE_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0 "
    + "".join(chr(code) for code in range(0x2000, 0x200B))
    + "    　"
)


def _hkdf(secret: str, info: bytes, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"ori-runtime-gateway-mqtt-v1",
        info=info,
    ).derive(secret.strip(_WHITE_SPACE).encode("utf-8"))


def _unb64(value: str) -> bytes:
    return urlsafe_b64decode(value + "=" * (-len(value) % 4))


def open_export_page(
    payload: dict[str, Any],
    *,
    secret: str,
    request_id: str,
    device_id: str,
    export_type: str,
) -> dict[str, Any]:
    """Open *payload*, built for the request named, as a gateway would."""
    envelope = payload["encryption"]
    key_id = "hkdf-sha256:" + _hkdf(secret, b"ori.gateway_export.key_id.v1", 16).hex()
    assert payload["encrypted"] is True
    assert envelope["format"] == "ori.gateway_export.v1"
    assert envelope["key_id"] == key_id
    aad = json.dumps(
        {
            "device_id": device_id,
            "export_type": export_type,
            "format": "ori.gateway_export.v1",
            "key_id": key_id,
            "message_type": "export_response",
            "request_id": request_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    plaintext = AESGCM(
        _hkdf(secret, b"ori.gateway-mqtt.export-encryption.v1", 32)
    ).decrypt(_unb64(envelope["nonce"]), _unb64(envelope["ciphertext"]), aad)
    opened: dict[str, Any] = json.loads(plaintext)
    return opened
