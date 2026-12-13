# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Verify signature sets under signature-suite/v1.

A set is decided in the suite's order: its grammar (rules 1 to 6, each across
every string before the next), then the policy's `accepted` and `required`
sets. Signer selection belongs to the citing contract; this module verifies
one component against the one key the caller selected for it.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PublicKey,
    MLDSA87PublicKey,
)

from ori.security.ed25519_keys import admit_public_key

SUITE_DOMAIN = b"ori.signature_suite.v1"

#: The algorithm table in registry order: identifier, key length, signature length.
ALGORITHMS: tuple[tuple[str, int, int], ...] = (
    ("ed25519", 32, 64),
    ("ml-dsa-65", 1952, 3309),
    ("ml-dsa-87", 2592, 4627),
)
REGISTRY_ORDER: tuple[str, ...] = tuple(name for name, _, _ in ALGORITHMS)
KEY_LENGTH: dict[str, int] = {name: key for name, key, _ in ALGORITHMS}
SIGNATURE_LENGTH: dict[str, int] = {name: sig for name, _, sig in ALGORITHMS}


class SignatureSetRefusedError(Exception):
    """A set refused before signer selection, under the suite's verdict name."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class Policy:
    """A verifier's policy for one purpose. Refused at construction if invalid."""

    generation: int
    accepted: frozenset[str]
    required: frozenset[str]

    def __post_init__(self) -> None:
        if (
            isinstance(self.generation, bool)
            or not isinstance(self.generation, int)
            or self.generation < 0
            or self.generation > 2**53 - 1 - len(self.accepted - self.required)
            or not self.required
            or not self.required <= self.accepted
            or not self.accepted <= set(REGISTRY_ORDER)
            or {"ml-dsa-65", "ml-dsa-87"} <= self.accepted
        ):
            raise ValueError(f"invalid_policy: {self!r}")


def canonical_base64(text: str) -> bytes | None:
    """Padded standard base64 that re-encodes to the same text, else None."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == text else None


def parse_signature_set(value: object) -> tuple[tuple[str, bytes], ...]:
    """The components of a well-formed set, in order, or the suite's refusal."""
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) for item in value)
    ):
        raise SignatureSetRefusedError("malformed_signature_set")
    strings: list[str] = value
    if any(":" not in s or s.split(":", 1)[0] not in KEY_LENGTH for s in strings):
        raise SignatureSetRefusedError("unknown_algorithm")
    split = [tuple(s.split(":", 1)) for s in strings]
    decoded = [canonical_base64(text) for _, text in split]
    if any(raw is None for raw in decoded):
        raise SignatureSetRefusedError("malformed_signature_set")
    components = tuple(
        (name, raw) for (name, _), raw in zip(split, decoded) if raw is not None
    )
    if any(len(raw) != SIGNATURE_LENGTH[name] for name, raw in components):
        raise SignatureSetRefusedError("malformed_signature_set")
    names = [name for name, _ in components]
    if len(set(names)) != len(names):
        raise SignatureSetRefusedError("malformed_signature_set")
    if names != sorted(names, key=REGISTRY_ORDER.index):
        raise SignatureSetRefusedError("malformed_signature_set")
    return components


def check_policy(components: tuple[tuple[str, bytes], ...], policy: Policy) -> None:
    """The suite's steps 2 and 3: nothing outside `accepted`, all of `required`."""
    names = {name for name, _ in components}
    if not names <= policy.accepted:
        raise SignatureSetRefusedError("algorithm_not_accepted")
    if not policy.required <= names:
        raise SignatureSetRefusedError("missing_required_component")


def signing_input(components: tuple[tuple[str, bytes], ...], message: bytes) -> bytes:
    """`ori.signature_suite.v1 NUL <suite> NUL <message>` for this set's suite."""
    suite = ",".join(name for name, _ in components).encode("ascii")
    return SUITE_DOMAIN + b"\0" + suite + b"\0" + message


def component_verifies(
    algorithm: str, public_key: bytes, signature: bytes, data: bytes
) -> bool:
    """One component against exactly one key. Any failure, a bad key included, is False."""
    try:
        if algorithm == "ed25519":
            admit_public_key(public_key).verify(signature, data)
        elif algorithm == "ml-dsa-65":
            MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, data)
        elif algorithm == "ml-dsa-87":
            MLDSA87PublicKey.from_public_bytes(public_key).verify(signature, data)
        else:
            return False
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def backend_can_verify(algorithm: str, public_key: bytes) -> bool:
    """False only when the cryptographic backend lacks *algorithm*. A key that
    cannot be loaded for any other reason fails verification instead."""
    try:
        if algorithm == "ed25519":
            admit_public_key(public_key)
        elif algorithm == "ml-dsa-65":
            MLDSA65PublicKey.from_public_bytes(public_key)
        elif algorithm == "ml-dsa-87":
            MLDSA87PublicKey.from_public_bytes(public_key)
    except UnsupportedAlgorithm:
        return False
    except (ValueError, TypeError):
        return True
    return True
