# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-config-signing/v2's anchor set, read from the service environment."""

from __future__ import annotations

import base64
import json
from functools import cache
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.security.commissioning.anchors import AnchorError
from ori.security.config_anchors_v2 import load_config_anchors
from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

PROV = "ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64"
PROV_ML = "ORI_CONFIG_TRUST_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64"
PREV = "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_PUBLIC_KEY_B64"
PREV_ML = "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64"
COMMERCIAL = "ORI_DEVICE_POLICY_PUBLIC_KEY_B64"
COMMERCIAL_ML = "ORI_DEVICE_POLICY_ML_DSA_65_PUBLIC_KEY_B64"
COMM = "ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64"
COMM_ML = "ORI_COMMISSIONING_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64"
COMM_PREV = "ORI_COMMISSIONING_ANCHOR_PREVIOUS_PUBLIC_KEY_B64"
OFFLINE = "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64"
OVERRIDE = "ORI_CONFIG_TRUST_ANCHOR_ENV"

RAW = Encoding.Raw, PublicFormat.Raw
CORPUS = (
    Path(__file__).parent
    / "vectors/runtime_config_signing_v2/signature-set-vectors-v2.json"
)


@cache
def _ed25519(n: int) -> str:
    raw = Ed25519PrivateKey.generate().public_key().public_bytes(*RAW)
    return base64.b64encode(raw).decode("ascii")


@cache
def _ml_dsa(n: int) -> str:
    raw = MLDSA65PrivateKey.generate().public_key().public_bytes(*RAW)
    return base64.b64encode(raw).decode("ascii")


def _labels(env: dict[str, str]) -> list[tuple[str, bool, tuple[str, ...]]]:
    return [
        (a.anchor_class, a.previous, tuple(sorted(a.keys)))
        for a in load_config_anchors(env).values()
    ]


def test_an_empty_environment_configures_no_anchor() -> None:
    assert load_config_anchors({}) == {}


def test_every_slot_is_read_with_its_class_and_generation() -> None:
    env = {
        PROV: _ed25519(1),
        PROV_ML: _ml_dsa(1),
        PREV: _ed25519(2),
        PREV_ML: _ml_dsa(2),
        COMMERCIAL: _ed25519(3),
        COMM: _ed25519(4),
        COMM_ML: _ml_dsa(4),
        COMM_PREV: _ed25519(5),
        OFFLINE: _ed25519(6),
    }
    assert list(load_config_anchors(env)) == [
        "provisioning_current",
        "provisioning_previous",
        "commercial",
        "commissioning_current",
        "commissioning_previous",
        "offline_token",
    ]
    assert _labels(env) == [
        ("provisioning", False, ("ed25519", "ml-dsa-65")),
        ("provisioning", True, ("ed25519", "ml-dsa-65")),
        ("entitlement", False, ("ed25519",)),
        ("commissioning", False, ("ed25519", "ml-dsa-65")),
        ("commissioning", True, ("ed25519",)),
        ("offline_approval", False, ("ed25519",)),
    ]


def test_the_commercial_slot_is_device_policy_v4s_key_set() -> None:
    env = {COMMERCIAL: _ed25519(3), COMMERCIAL_ML: _ml_dsa(3)}
    assert _labels(env) == [("entitlement", False, ("ed25519", "ml-dsa-65"))]
    assert _labels({COMMERCIAL: _ed25519(3)}) == [("entitlement", False, ("ed25519",))]
    assert load_config_anchors({COMMERCIAL_ML: _ml_dsa(3)}) == {}
    with pytest.raises(AnchorError, match="invalid_anchor"):
        load_config_anchors({COMMERCIAL: _ed25519(3), COMMERCIAL_ML: "not base64"})


def test_an_ml_dsa_key_without_its_ed25519_key_configures_nothing() -> None:
    assert load_config_anchors({PROV_ML: _ml_dsa(1), PREV_ML: _ml_dsa(2)}) == {}


def test_the_override_relocates_the_current_ed25519_variable_only() -> None:
    env = {OVERRIDE: "SITE_KEY", "SITE_KEY": _ed25519(1), PROV: _ed25519(9)}
    (anchor,) = load_config_anchors(env).values()
    assert base64.b64encode(anchor.keys["ed25519"]).decode() == _ed25519(1)
    env = {OVERRIDE: "SITE_KEY", "SITE_KEY": _ed25519(1), PROV_ML: _ml_dsa(1)}
    assert _labels(env) == [("provisioning", False, ("ed25519", "ml-dsa-65"))]
    env = {OVERRIDE: "SITE_KEY", PREV: _ed25519(2), PROV: _ed25519(1)}
    assert _labels(env) == [("provisioning", True, ("ed25519",))]


@pytest.mark.parametrize("name", ["1BAD", "A-B", "A B", "A.B", "   "])
def test_an_override_that_names_no_variable_is_refused(name: str) -> None:
    with pytest.raises(AnchorError, match=OVERRIDE):
        load_config_anchors({OVERRIDE: name, PROV: _ed25519(1)})


@pytest.mark.parametrize(
    ("slot", "forges"),
    [
        (PROV, "provisioning document"),
        (PREV, "provisioning document"),
        (COMMERCIAL, "entitlement document"),
        (COMM, "binding"),
        (COMM_PREV, "binding"),
        (OFFLINE, "offline approval"),
    ],
)
def test_a_published_test_key_is_refused_in_every_slot(slot: str, forges: str) -> None:
    published = base64.b64encode(sorted(PUBLISHED_TEST_KEYS)[0]).decode("ascii")
    env = {PROV: _ed25519(1), COMM: _ed25519(4), slot: published}
    with pytest.raises(AnchorError, match="private seed is published") as refusal:
        load_config_anchors(env)
    assert slot in str(refusal.value) and forges in str(refusal.value)


@pytest.mark.parametrize("slot", [PROV_ML, PREV_ML, COMM_ML])
def test_an_ml_dsa_key_that_is_not_one_is_an_invalid_anchor(slot: str) -> None:
    short = base64.b64encode(b"\x01" * 32).decode("ascii")
    env = {PROV: _ed25519(1), PREV: _ed25519(2), COMM: _ed25519(4), slot: short}
    with pytest.raises(AnchorError, match="^invalid_anchor: " + slot):
        load_config_anchors(env)


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        ({PROV: _ed25519(1), PREV: _ed25519(1)}, "shared_key"),
        ({COMM: _ed25519(4), COMM_PREV: _ed25519(4)}, "shared_key"),
        ({PROV: _ed25519(1), COMM: _ed25519(1)}, "anchor_collision"),
        ({PREV: _ed25519(2), COMM_PREV: _ed25519(2)}, "anchor_collision"),
        ({PROV: _ed25519(1), COMMERCIAL: _ed25519(1)}, "anchor_collision"),
        ({COMMERCIAL: _ed25519(3), COMM: _ed25519(3)}, "anchor_collision"),
        (
            {
                PROV: _ed25519(1),
                PROV_ML: _ml_dsa(1),
                COMM: _ed25519(4),
                COMM_ML: _ml_dsa(1),
            },
            "anchor_collision",
        ),
        (
            {
                PROV: _ed25519(1),
                PROV_ML: _ml_dsa(1),
                PREV: _ed25519(2),
                PREV_ML: _ml_dsa(1),
            },
            "shared_key",
        ),
    ],
    ids=[
        "provisioning generations",
        "commissioning generations",
        "provisioning and commissioning",
        "previous generations of two classes",
        "provisioning and commercial",
        "commercial and commissioning",
        "ml-dsa across classes",
        "ml-dsa across generations",
    ],
)
def test_one_key_in_two_anchors_is_refused(env: dict[str, str], reason: str) -> None:
    with pytest.raises(AnchorError, match=f"^{reason}: "):
        load_config_anchors(env)


@pytest.mark.parametrize("other", [PROV, PREV, COMMERCIAL, COMM, COMM_PREV])
def test_the_offline_token_key_in_any_other_anchor_is_a_collision(other: str) -> None:
    """The offline-token anchor verifies no artifact of the set, yet a key it
    shares with any other anchor erases the separation of the two authorities."""
    with pytest.raises(
        AnchorError, match="^anchor_collision: .*offline approval current anchors"
    ):
        load_config_anchors({other: _ed25519(7), OFFLINE: _ed25519(7)})


def test_a_collision_between_slots_that_are_not_adjacent_is_refused() -> None:
    env = {
        PROV: _ed25519(1),
        PREV: _ed25519(2),
        COMMERCIAL: _ed25519(3),
        COMM: _ed25519(4),
        COMM_PREV: _ed25519(1),
    }
    with pytest.raises(
        AnchorError, match="^anchor_collision: the provisioning current"
    ):
        load_config_anchors(env)


def test_the_corpus_keys_are_refused_as_published() -> None:
    corpus = json.loads(CORPUS.read_text())
    for key_set in corpus["key_sets"].values():
        ed25519 = key_set["ed25519"]["public_b64"]
        with pytest.raises(AnchorError, match="private seed is published"):
            load_config_anchors({PROV: ed25519})
