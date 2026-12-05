# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Sealing of sensitive export responses, gateway-api/v2 *Export Encryption*.

The runtime seals under its current shared secret only, in the format
``ori.gateway_export.v1``; the gateway is the only reader. A secret too short,
or holding a character two libraries disagree on as white space, refuses the
start wherever export encryption is enabled.
"""

from __future__ import annotations

import os
from base64 import urlsafe_b64encode
from typing import Any, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ori.security.gateway_messages import AUTH_FIELD, canonical_gateway_json

EXPORT_FORMAT = "ori.gateway_export.v1"
ENCRYPTION_FIELD = "encryption"
_MESSAGE_TYPE = "export_response"
_SALT = b"ori-runtime-gateway-mqtt-v1"
_KEY_INFO = b"ori.gateway-mqtt.export-encryption.v1"
_KEY_ID_INFO = b"ori.gateway_export.key_id.v1"
_NONCE_BYTES = 12
MIN_SECRET_BYTES = 32

# Exactly the contract's set; `str.strip()` would also remove U+001C to U+001F.
_WHITE_SPACE = "".join(
    chr(code)
    for code in (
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
    )
)
_SEPARATORS = frozenset(chr(code) for code in range(0x1C, 0x20))


class ExportSecretError(ValueError):
    """A shared secret export encryption cannot start under."""


def export_secret_bytes(secret: str) -> bytes:
    """The secret as the key derivation reads it: trimmed, then UTF-8."""
    return secret.strip(_WHITE_SPACE).encode("utf-8")


def check_export_secret(secret: str, *, name: str) -> None:
    """Refuse a secret the contract's start-up rule refuses."""
    if any(char in _SEPARATORS for char in secret):
        raise ExportSecretError(
            f"{name} holds a character from U+001C to U+001F, which gateway "
            "export encryption refuses"
        )
    if len(export_secret_bytes(secret)) < MIN_SECRET_BYTES:
        raise ExportSecretError(
            f"{name} holds fewer than {MIN_SECRET_BYTES} bytes once trimmed, "
            "which gateway export encryption refuses"
        )


def _hkdf(secret: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=_SALT, info=info).derive(
        secret
    )


def export_key_id(secret: str) -> str:
    """The `key_id` naming *secret*."""
    return "hkdf-sha256:" + _hkdf(export_secret_bytes(secret), _KEY_ID_INFO, 16).hex()


def _b64(value: bytes) -> str:
    return urlsafe_b64encode(value).decode("ascii").rstrip("=")


class GatewayExportSealer:
    """Seal export responses under one shared secret."""

    def __init__(self, secret: str) -> None:
        check_export_secret(secret, name="the gateway shared secret")
        self._key = _hkdf(export_secret_bytes(secret), _KEY_INFO, 32)
        self.key_id = export_key_id(secret)

    def seal(
        self,
        payload: Mapping[str, Any],
        *,
        request_id: str,
        device_id: str,
        export_type: str,
        nonce: bytes | None = None,
    ) -> dict[str, Any]:
        """Return the encrypted response for *payload*, bound to the request.

        The routing members come from the request answered, never from
        *payload*; the plaintext is the whole payload without `auth`.
        """
        plaintext = {key: value for key, value in payload.items() if key != AUTH_FIELD}
        nonce_bytes = os.urandom(_NONCE_BYTES) if nonce is None else nonce
        if len(nonce_bytes) != _NONCE_BYTES:
            raise ValueError("an export nonce is 12 bytes")
        aad = canonical_gateway_json(
            {
                "device_id": device_id,
                "export_type": export_type,
                "format": EXPORT_FORMAT,
                "key_id": self.key_id,
                "message_type": _MESSAGE_TYPE,
                "request_id": request_id,
            }
        ).encode("utf-8")
        ciphertext = AESGCM(self._key).encrypt(
            nonce_bytes, canonical_gateway_json(plaintext).encode("utf-8"), aad
        )
        return {
            "request_id": request_id,
            "device_id": device_id,
            "export_type": export_type,
            "encrypted": True,
            ENCRYPTION_FIELD: {
                "format": EXPORT_FORMAT,
                "key_id": self.key_id,
                "nonce": _b64(nonce_bytes),
                "ciphertext": _b64(ciphertext),
            },
        }
