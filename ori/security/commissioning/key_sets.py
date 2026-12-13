# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Signer key sets and key selection, per commissioned-safety-binding/v3.

A key set maps an algorithm identifier to raw public key bytes. Selection
compares raw bytes; recognising a holder (`anchor_collision`, `shared_key`)
compares an Ed25519 key's identity, so a negated key is the same holder, and
an ML-DSA key's encoding. No signature is examined here.
"""

from __future__ import annotations

from collections.abc import Mapping

from ori.security.ed25519_keys import key_identity

KeySet = Mapping[str, bytes]

#: The identifiers a commissioning key set may hold.
SIGNING_KEY_ALGORITHMS: tuple[str, ...] = ("ed25519", "ml-dsa-65")


class KeySelectionRefusedError(Exception):
    """A `key_selection` verdict."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def configured(slot: KeySet | None) -> KeySet | None:
    """A slot without its Ed25519 key is a slot that is not configured."""
    return slot if slot is not None and "ed25519" in slot else None


def _same_holder(algorithm: str, a: bytes, b: bytes) -> bool:
    if algorithm == "ed25519":
        return key_identity(a) == key_identity(b)
    return a == b


def _shares_a_holder(one: KeySet | None, other: KeySet | None) -> bool:
    if one is None or other is None:
        return False
    return any(
        algorithm in other and _same_holder(algorithm, key, other[algorithm])
        for algorithm, key in one.items()
    )


def anchor_collision(
    current: KeySet | None, previous: KeySet | None, provisioning: KeySet | None
) -> bool:
    """Either key of a commissioning slot is the provisioning key of its algorithm."""
    return _shares_a_holder(current, provisioning) or _shares_a_holder(
        previous, provisioning
    )


def shared_key(current: KeySet | None, previous: KeySet | None) -> bool:
    """One key held by both commissioning slots."""
    return _shares_a_holder(current, previous)


def select_signer(
    signing_keys: KeySet,
    component_algorithms: tuple[str, ...],
    *,
    current: KeySet | None,
    previous: KeySet | None,
    provisioning: KeySet | None,
) -> str:
    """The one candidate whose whole key set `signing_keys` is, by name.

    Returns `current`, `previous` or `provisioning`; authority over that name
    is decided by the caller after the signature.
    """
    current, previous = configured(current), configured(previous)
    if anchor_collision(current, previous, provisioning):
        raise KeySelectionRefusedError("anchor_collision")
    if shared_key(current, previous):
        raise KeySelectionRefusedError("shared_key")
    if current is None:
        raise KeySelectionRefusedError("unknown_signer")
    return select_among(
        signing_keys,
        component_algorithms,
        {
            name: slot
            for name, slot in (
                ("current", current),
                ("previous", previous),
                ("provisioning", provisioning),
            )
            if slot is not None
        },
    )


def select_among(
    signing_keys: KeySet,
    component_algorithms: tuple[str, ...],
    anchors: Mapping[str, KeySet],
) -> str:
    """The name of the one anchor whose whole key set `signing_keys` is.

    Compares raw bytes, as signature-suite/v1 and runtime-config-orchestration/v1
    select: keys each held by some anchor but not all by one are
    `mixed_key_set`, decided first; otherwise a key no anchor holds, a set equal
    to no anchor's, or a component with no named key is `unknown_signer`.
    """
    candidates = {name: dict(slot) for name, slot in anchors.items()}
    matches = [
        {name for name, slot in candidates.items() if slot.get(algorithm) == key}
        for algorithm, key in signing_keys.items()
    ]
    if all(matches) and not set.intersection(*matches):
        raise KeySelectionRefusedError("mixed_key_set")
    whole = [name for name, slot in candidates.items() if slot == dict(signing_keys)]
    if not all(matches) or not whole:
        raise KeySelectionRefusedError("unknown_signer")
    if any(algorithm not in signing_keys for algorithm in component_algorithms):
        raise KeySelectionRefusedError("unknown_signer")
    return whole[0]
