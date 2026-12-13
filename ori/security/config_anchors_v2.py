# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The anchor set a runtime-config/v2 envelope is decided against.

Five slots, read from the fixed locations of runtime-config-orchestration/v1
in the service environment and never from any document. The host-level
`ORI_CONFIG_TRUST_ANCHOR_ENV` relocates only the current provisioning slot's
Ed25519 variable. The commercial slot reads its Ed25519 key alone, as a
runtime under device-policy v3 does. A key refused here is refused at
configuration load, and so are `anchor_collision` and `shared_key` over the
whole set.
"""

from __future__ import annotations

import os
import re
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
    read_slot,
)
from ori.security.config_signature_v2 import Anchor, AnchorClass, collision
from ori.security.config_signatures import (
    CONFIG_TRUST_ANCHOR_ENV_OVERRIDE,
    DEFAULT_CONFIG_TRUST_ANCHOR_ENV,
)

PROVISIONING_PREVIOUS_ENV: Final = "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_PUBLIC_KEY_B64"
PROVISIONING_PREVIOUS_ML_DSA_65_ENV: Final = (
    "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64"
)
COMMERCIAL_ENV: Final = "ORI_DEVICE_POLICY_PUBLIC_KEY_B64"

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PROVISIONING_FORGERY: Final = (
    "a provisioning document this device would accept, and with it every "
    "sensor, threshold and actuator binding it declares"
)
_COMMERCIAL_FORGERY: Final = "an entitlement document this device would accept"


def _current_provisioning_env(env: Mapping[str, str]) -> str:
    raw = env.get(CONFIG_TRUST_ANCHOR_ENV_OVERRIDE)
    if not raw:
        return DEFAULT_CONFIG_TRUST_ANCHOR_ENV
    name = raw.strip()
    if not _ENV_NAME.fullmatch(name):
        raise AnchorError(
            f"{CONFIG_TRUST_ANCHOR_ENV_OVERRIDE} must name an environment variable"
        )
    return name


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
        ("commercial", "entitlement", False, COMMERCIAL_ENV, None, _COMMERCIAL_FORGERY),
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
    return f"{anchor.anchor_class} {generation}"
