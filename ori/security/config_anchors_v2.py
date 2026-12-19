# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The anchor set a runtime-config/v2 envelope is decided against.

The six anchors of runtime-config-orchestration/v1, read from their fixed
locations in the service environment and never from any document. The
offline-token anchor verifies no artifact of the set; it is held so that
`anchor_collision` and key selection compare it too. The host-level
`ORI_CONFIG_TRUST_ANCHOR_ENV` relocates only the current provisioning slot's
Ed25519 variable. The commercial slot is device-policy/v4's key set, its
ML-DSA-65 key optional at step S1. A key refused here is refused at
configuration load, and so are `anchor_collision` and `shared_key` over the
whole set.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Final

from ori.security.commissioning.anchors import (
    BINDING_FORGERY,
    COMMISSIONING_ANCHOR_ENV,
    COMMISSIONING_ANCHOR_ML_DSA_65_ENV,
    COMMISSIONING_ANCHOR_PREVIOUS_ENV,
    COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV,
    PROVISIONING_ANCHOR_ML_DSA_65_ENV,
    AnchorError,
    decode_anchor,
    read_slot,
)
from ori.security.commissioning.key_sets import KeySet
from ori.security.config_signature_v2 import Anchor, AnchorClass, collision
from ori.security.config_signatures import current_provisioning_anchor_env

PROVISIONING_PREVIOUS_ENV: Final = "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_PUBLIC_KEY_B64"
PROVISIONING_PREVIOUS_ML_DSA_65_ENV: Final = (
    "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64"
)
COMMERCIAL_ENV: Final = "ORI_DEVICE_POLICY_PUBLIC_KEY_B64"
COMMERCIAL_ML_DSA_65_ENV: Final = "ORI_DEVICE_POLICY_ML_DSA_65_PUBLIC_KEY_B64"
#: runtime-config/v2's fixed location for the key that verifies offline Tier C
#: approval tokens.
OFFLINE_TOKEN_ENV: Final = "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64"

_PROVISIONING_FORGERY: Final = (
    "a provisioning document this device would accept, and with it every "
    "sensor, threshold and actuator binding it declares"
)
_COMMERCIAL_FORGERY: Final = "an entitlement document this device would accept"
_OFFLINE_TOKEN_FORGERY: Final = "an offline approval of a Tier C action"


def _current_provisioning_env(env: Mapping[str, str]) -> str:
    try:
        return current_provisioning_anchor_env(env)
    except ValueError as exc:
        raise AnchorError(str(exc)) from None


def load_config_anchors(
    environ: Mapping[str, str] | None = None,
) -> dict[str, Anchor]:
    """Every configured slot by its contract name, with its class and generation.

    Raises `AnchorError` for a refused key, `anchor_collision` or `shared_key`.
    """
    env = os.environ if environ is None else environ
    slots: tuple[tuple[str, AnchorClass, bool, str, str | None, str], ...] = (
        (
            "provisioning_current",
            "provisioning",
            False,
            _current_provisioning_env(env),
            PROVISIONING_ANCHOR_ML_DSA_65_ENV,
            _PROVISIONING_FORGERY,
        ),
        (
            "provisioning_previous",
            "provisioning",
            True,
            PROVISIONING_PREVIOUS_ENV,
            PROVISIONING_PREVIOUS_ML_DSA_65_ENV,
            _PROVISIONING_FORGERY,
        ),
        (
            "commercial",
            "entitlement",
            False,
            COMMERCIAL_ENV,
            COMMERCIAL_ML_DSA_65_ENV,
            _COMMERCIAL_FORGERY,
        ),
        (
            "commissioning_current",
            "commissioning",
            False,
            COMMISSIONING_ANCHOR_ENV,
            COMMISSIONING_ANCHOR_ML_DSA_65_ENV,
            BINDING_FORGERY,
        ),
        (
            "commissioning_previous",
            "commissioning",
            True,
            COMMISSIONING_ANCHOR_PREVIOUS_ENV,
            COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV,
            BINDING_FORGERY,
        ),
        (
            "offline_token",
            "offline_approval",
            False,
            OFFLINE_TOKEN_ENV,
            None,
            _OFFLINE_TOKEN_FORGERY,
        ),
    )
    anchors = {
        name: Anchor(anchor_class, previous, keys)
        for name, anchor_class, previous, ed25519, ml_dsa, forges in slots
        if (keys := read_slot(env, ed25519, ml_dsa, forges=forges)) is not None
    }
    collided = collision(anchors.values())
    if collided is not None:
        reason, one, other = collided
        raise AnchorError(
            f"{reason}: the {_label(one)} and {_label(other)} anchors hold "
            "the same key; separate anchors need separate keys"
        )
    return anchors


def _label(anchor: Anchor) -> str:
    generation = "previous" if anchor.previous else "current"
    return f"{anchor.anchor_class.replace('_', ' ')} {generation}"


def commercial_anchor(environ: Mapping[str, str]) -> KeySet | None:
    """The commercial slot's key set, or None when its Ed25519 key is unset.

    Raises `AnchorError` for a key anchor admission refuses, published ones included.
    """
    return read_slot(
        environ, COMMERCIAL_ENV, COMMERCIAL_ML_DSA_65_ENV, forges=_COMMERCIAL_FORGERY
    )


def offline_token_anchor(environ: Mapping[str, str] | None = None) -> str:
    """The admitted offline-token key from its fixed location, or "" when unset.

    Raises `AnchorError` for a key anchor admission refuses, published ones included.
    """
    env = os.environ if environ is None else environ
    text = env.get(OFFLINE_TOKEN_ENV, "").strip()
    if text:
        decode_anchor(OFFLINE_TOKEN_ENV, text, forges=_OFFLINE_TOKEN_FORGERY)
    return text
