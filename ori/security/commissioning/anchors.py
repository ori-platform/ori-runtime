# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Commissioning anchors: delivered out of band, compared as key material.

The locations are constants of commissioned-safety-binding/v3: the installer
writes them into the service environment, and no configuration document names
or overrides them. Each anchor is one slot holding a key set, an Ed25519 key
and optionally an ML-DSA-65 key beside it. `anchor_collision` and `shared_key`
are decided here, at configuration load, before any binding is seen.
"""

from __future__ import annotations

import base64
import binascii
import logging
import os
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from ori.security.commissioning import key_sets
from ori.security.commissioning.key_sets import KeySet
from ori.security.ed25519_keys import refused_public_key_clause
from ori.security.published_test_keys import PUBLISHED_TEST_KEYS
from ori.security.signature_suite import KEY_LENGTH, canonical_base64

logger = logging.getLogger(__name__)

COMMISSIONING_ANCHOR_ENV = "ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64"
COMMISSIONING_ANCHOR_PREVIOUS_ENV = "ORI_COMMISSIONING_ANCHOR_PREVIOUS_PUBLIC_KEY_B64"
COMMISSIONING_ANCHOR_ML_DSA_65_ENV = "ORI_COMMISSIONING_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64"
COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV = (
    "ORI_COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64"
)
#: runtime-config-signing/v2's fixed location; it has no override.
PROVISIONING_ANCHOR_ML_DSA_65_ENV = "ORI_CONFIG_TRUST_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64"


class AnchorError(ValueError):
    """An anchor that cannot be used; the message names which and why."""


@dataclass(frozen=True)
class CommissioningAnchors:
    current: KeySet | None
    previous: KeySet | None

    @property
    def configured(self) -> bool:
        return self.current is not None


def _decode_anchor(name: str, text: str) -> bytes:
    """Exactly one spelling of a 32-byte key, like the key inside a binding."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AnchorError(f"{name} is not base64") from exc
    if len(raw) != 32:
        raise AnchorError(f"{name} does not hold a 32-byte Ed25519 public key")
    if base64.b64encode(raw).decode("ascii") != text:
        raise AnchorError(f"{name} is not canonically encoded")
    if raw in PUBLISHED_TEST_KEYS:
        raise AnchorError(
            f"{name} names a key whose private seed is published test "
            "material in this repository, so anyone holding a clone can forge a "
            "binding this device would accept -- including one claiming both "
            "proof legs, which licenses autonomous actuation. Generate a "
            "commissioning key that has never left the producer and write its "
            "public half here instead. This is refused at every deployment "
            "profile: a development runtime drives the same relay as a "
            "production one."
        )
    clause = refused_public_key_clause(raw)
    if clause is not None:
        raise AnchorError(
            f"{name} is refused ({clause}): it is not an Ed25519 public key a "
            "private key can stand behind, so it can authenticate no binding. "
            "Write the public half of a commissioning key generated from a "
            "private seed."
        )
    return raw


def _decode_ml_dsa_anchor(name: str, text: str) -> bytes:
    """Exactly one spelling of an encoded ML-DSA-65 public key."""
    raw = canonical_base64(text)
    if raw is None:
        raise AnchorError(f"{name} is not canonical base64")
    if len(raw) != KEY_LENGTH["ml-dsa-65"]:
        raise AnchorError(f"{name} does not hold a 1952-byte ML-DSA-65 public key")
    try:
        MLDSA65PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise AnchorError(f"{name} is not an ML-DSA-65 public key") from exc
    return raw


def _slot(env: Mapping[str, str], ed25519_name: str, ml_dsa_name: str) -> KeySet | None:
    """One slot's key set. Its ML-DSA key without its Ed25519 key configures nothing."""
    ed25519_text = (env.get(ed25519_name) or "").strip()
    ml_dsa_text = (env.get(ml_dsa_name) or "").strip()
    ml_dsa = _decode_ml_dsa_anchor(ml_dsa_name, ml_dsa_text) if ml_dsa_text else None
    if not ed25519_text:
        if ml_dsa is not None:
            logger.warning(
                "[commissioning] %s is set without %s; that slot is not configured",
                ml_dsa_name,
                ed25519_name,
            )
        return None
    slot = {"ed25519": _decode_anchor(ed25519_name, ed25519_text)}
    if ml_dsa is not None:
        slot["ml-dsa-65"] = ml_dsa
    return slot


def load_commissioning_anchors(
    environ: Mapping[str, str] | None = None,
) -> CommissioningAnchors:
    """Read both slots from the environment; a previous without a current is an error."""
    env = os.environ if environ is None else environ
    current = _slot(env, COMMISSIONING_ANCHOR_ENV, COMMISSIONING_ANCHOR_ML_DSA_65_ENV)
    previous = _slot(
        env,
        COMMISSIONING_ANCHOR_PREVIOUS_ENV,
        COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV,
    )
    if previous is not None and current is None:
        raise AnchorError(
            f"{COMMISSIONING_ANCHOR_PREVIOUS_ENV} is set without "
            f"{COMMISSIONING_ANCHOR_ENV}; a verify-only generation needs a current one"
        )
    if key_sets.shared_key(current, previous):
        raise AnchorError(
            "shared_key: the previous and current commissioning slots hold the "
            "same key; rotation demotes a key set, it does not duplicate one"
        )
    return CommissioningAnchors(current=current, previous=previous)


def provisioning_anchor(
    security: Mapping[str, Any], environ: Mapping[str, str] | None = None
) -> KeySet | None:
    """The provisioning anchor's key set, as runtime-config-signing/v2 locates it.

    Its Ed25519 key is read from the environment variable the config names, its
    ML-DSA-65 key from that contract's fixed variable; without the Ed25519 key
    the slot is not configured. Material that is missing or not a key reads as
    absent rather than raising: this value exists here only to be compared
    against the commissioning anchors, and something that is not a key cannot
    collide with one. Whether it is itself an error belongs to the
    config-signing path that verifies with it.
    """
    env = os.environ if environ is None else environ
    signature = security.get("config_signature") or {}
    if not isinstance(signature, Mapping):
        return None
    name = str(signature.get("trust_anchor_env") or "").strip()
    ed25519 = _lenient_key(env.get(name) if name else None, 32)
    if (
        ed25519 is None
        or ed25519 in PUBLISHED_TEST_KEYS
        or refused_public_key_clause(ed25519) is not None
    ):
        # A published key is not authority, so it is not a provisioning anchor
        # either. The path that verifies with it refuses loudly; here it reads
        # as absent, because an absent anchor cannot collide with one.
        return None
    slot = {"ed25519": ed25519}
    ml_dsa = _lenient_key(
        env.get(PROVISIONING_ANCHOR_ML_DSA_65_ENV), KEY_LENGTH["ml-dsa-65"]
    )
    if ml_dsa is not None:
        slot["ml-dsa-65"] = ml_dsa
    return slot


def _lenient_key(text: str | None, length: int) -> bytes | None:
    """Decoded key bytes of the given length, or None for anything else."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == length else None


def anchor_collision(
    anchors: CommissioningAnchors, provisioning: KeySet | None
) -> bool:
    """Whether either key of a commissioning slot is the provisioning key of its algorithm.

    Ed25519 is compared by identity, so a negation is the same holder; ML-DSA-65
    by its encoded key.
    """
    return key_sets.anchor_collision(anchors.current, anchors.previous, provisioning)
