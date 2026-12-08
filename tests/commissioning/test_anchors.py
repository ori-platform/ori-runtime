# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Commissioning anchors: read from the fixed environment locations, as key material."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.security.commissioning.anchors import (
    COMMISSIONING_ANCHOR_ENV,
    COMMISSIONING_ANCHOR_ML_DSA_65_ENV,
    COMMISSIONING_ANCHOR_PREVIOUS_ENV,
    COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV,
    PROVISIONING_ANCHOR_ML_DSA_65_ENV,
    AnchorError,
    anchor_collision,
    load_commissioning_anchors,
    provisioning_anchor,
)
from ori.security.published_test_keys import PUBLISHED_TEST_KEYS


def _key() -> bytes:
    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def test_no_anchor_configured_is_not_an_error() -> None:
    anchors = load_commissioning_anchors({})
    assert anchors.current is None and anchors.previous is None
    assert not anchors.configured


def test_both_generations_are_read_as_raw_key_material() -> None:
    current, previous = _key(), _key()
    anchors = load_commissioning_anchors(
        {
            COMMISSIONING_ANCHOR_ENV: _b64(current),
            COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(previous),
        }
    )
    assert anchors.current == {"ed25519": current}
    assert anchors.previous == {"ed25519": previous}
    assert anchors.configured


@pytest.mark.parametrize(
    "text",
    [
        "not base64!",
        base64.b64encode(b"short").decode(),
        base64.b64encode(b"x" * 33).decode(),
        "",
    ],
    ids=["not-base64", "too-short", "too-long", "blank-previous-only"],
)
def test_a_key_that_is_not_a_canonical_32_byte_key_is_refused(text: str) -> None:
    env = {COMMISSIONING_ANCHOR_ENV: text or _b64(_key())}
    if text == "":
        env[COMMISSIONING_ANCHOR_PREVIOUS_ENV] = "   "
        anchors = load_commissioning_anchors(env)
        assert anchors.previous is None
        return
    with pytest.raises(AnchorError):
        load_commissioning_anchors(env)


def test_an_alternative_spelling_of_the_same_key_is_refused() -> None:
    """Round-trip equality, like the key inside a binding: one spelling only."""
    raw = _key()
    text = _b64(raw)
    # Flip an unused low bit of the final character; the bytes decode the same.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    index = len(text.rstrip("=")) - 1
    for candidate in alphabet:
        variant = text[:index] + candidate + text[index + 1 :]
        if candidate != text[index] and base64.b64decode(variant, validate=True) == raw:
            with pytest.raises(AnchorError):
                load_commissioning_anchors({COMMISSIONING_ANCHOR_ENV: variant})
            return
    pytest.fail(
        "no alternative spelling found; the canonical rule has nothing to refuse"
    )


def test_a_previous_generation_needs_a_current_one() -> None:
    with pytest.raises(AnchorError):
        load_commissioning_anchors({COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(_key())})


def test_the_previous_generation_cannot_be_the_current_one() -> None:
    key = _b64(_key())
    with pytest.raises(AnchorError):
        load_commissioning_anchors(
            {COMMISSIONING_ANCHOR_ENV: key, COMMISSIONING_ANCHOR_PREVIOUS_ENV: key}
        )


def test_collision_is_compared_as_key_material_across_generations() -> None:
    provisioning, current, previous = _key(), _key(), _key()
    anchors = load_commissioning_anchors(
        {
            COMMISSIONING_ANCHOR_ENV: _b64(current),
            COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(previous),
        }
    )
    assert not anchor_collision(anchors, {"ed25519": provisioning})
    assert anchor_collision(anchors, {"ed25519": current})
    assert anchor_collision(anchors, {"ed25519": previous})
    assert not anchor_collision(anchors, None)
    assert not anchor_collision(
        load_commissioning_anchors({}), {"ed25519": provisioning}
    )


def test_a_published_test_key_is_refused_as_the_current_anchor() -> None:
    """Its private seed ships in this repository, so it authenticates nobody."""
    published = _b64(next(iter(PUBLISHED_TEST_KEYS)))
    with pytest.raises(AnchorError) as refusal:
        load_commissioning_anchors({COMMISSIONING_ANCHOR_ENV: published})
    assert COMMISSIONING_ANCHOR_ENV in str(refusal.value)
    assert "private seed is published" in str(refusal.value)


def test_a_published_test_key_is_refused_in_the_previous_slot() -> None:
    """A verify-only generation still accepts documents, so it is not exempt."""
    published = _b64(next(iter(PUBLISHED_TEST_KEYS)))
    with pytest.raises(AnchorError) as refusal:
        load_commissioning_anchors(
            {
                COMMISSIONING_ANCHOR_ENV: _b64(_key()),
                COMMISSIONING_ANCHOR_PREVIOUS_ENV: published,
            }
        )
    assert COMMISSIONING_ANCHOR_PREVIOUS_ENV in str(refusal.value)


def test_every_published_test_key_is_refused() -> None:
    """One refused key does not establish that the set is consulted."""
    for raw in PUBLISHED_TEST_KEYS:
        with pytest.raises(AnchorError):
            load_commissioning_anchors({COMMISSIONING_ANCHOR_ENV: _b64(raw)})


def test_a_key_that_was_never_published_is_still_accepted() -> None:
    """The guard refuses published material, not every key it has not seen."""
    fresh = _key()
    anchors = load_commissioning_anchors({COMMISSIONING_ANCHOR_ENV: _b64(fresh)})
    assert anchors.current == {"ed25519": fresh}


def _ml_dsa() -> bytes:
    return MLDSA65PrivateKey.generate().public_key().public_bytes_raw()


def test_each_slot_pairs_its_ml_dsa_key_with_its_ed25519_key() -> None:
    current, previous = _key(), _key()
    current_ml, previous_ml = _ml_dsa(), _ml_dsa()
    anchors = load_commissioning_anchors(
        {
            COMMISSIONING_ANCHOR_ENV: _b64(current),
            COMMISSIONING_ANCHOR_ML_DSA_65_ENV: _b64(current_ml),
            COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(previous),
            COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV: _b64(previous_ml),
        }
    )
    assert anchors.current == {"ed25519": current, "ml-dsa-65": current_ml}
    assert anchors.previous == {"ed25519": previous, "ml-dsa-65": previous_ml}


@pytest.mark.parametrize(
    ("ed25519_name", "ml_dsa_name"),
    [
        (COMMISSIONING_ANCHOR_ENV, COMMISSIONING_ANCHOR_ML_DSA_65_ENV),
        (
            COMMISSIONING_ANCHOR_PREVIOUS_ENV,
            COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV,
        ),
    ],
    ids=["current", "previous"],
)
def test_an_ml_dsa_key_without_its_ed25519_key_configures_no_slot(
    ed25519_name: str, ml_dsa_name: str
) -> None:
    env = {ml_dsa_name: _b64(_ml_dsa())}
    if ed25519_name == COMMISSIONING_ANCHOR_PREVIOUS_ENV:
        env[COMMISSIONING_ANCHOR_ENV] = _b64(_key())
    anchors = load_commissioning_anchors(env)
    slot = (
        anchors.current
        if ed25519_name == COMMISSIONING_ANCHOR_ENV
        else anchors.previous
    )
    assert slot is None


@pytest.mark.parametrize(
    "text",
    [
        "not base64!",
        base64.b64encode(b"x" * 1951).decode(),
        base64.b64encode(b"x" * 1953).decode(),
        base64.b64encode(b"x" * 32).decode(),
    ],
    ids=["not-base64", "one-short", "one-long", "an-ed25519-length"],
)
def test_an_ml_dsa_anchor_that_is_not_an_encoded_key_is_refused(text: str) -> None:
    with pytest.raises(AnchorError) as refusal:
        load_commissioning_anchors(
            {
                COMMISSIONING_ANCHOR_ENV: _b64(_key()),
                COMMISSIONING_ANCHOR_ML_DSA_65_ENV: text,
            }
        )
    assert COMMISSIONING_ANCHOR_ML_DSA_65_ENV in str(refusal.value)
    if text != "not base64!":
        assert "1952-byte" in str(refusal.value)


def test_a_non_canonical_ml_dsa_spelling_is_refused() -> None:
    text = _b64(_ml_dsa())
    with pytest.raises(AnchorError):
        load_commissioning_anchors(
            {
                COMMISSIONING_ANCHOR_ENV: _b64(_key()),
                COMMISSIONING_ANCHOR_ML_DSA_65_ENV: text[:-4] + "\n" + text[-4:],
            }
        )


def _negated(key: bytes) -> bytes:
    return key[:31] + bytes([key[31] ^ 0x80])


@pytest.mark.parametrize("shared", ["ed25519", "ed25519-negated", "ml-dsa-65"])
def test_a_key_held_by_both_slots_is_shared_key(shared: str) -> None:
    current, previous = _key(), _key()
    current_ml, previous_ml = _ml_dsa(), _ml_dsa()
    if shared == "ed25519":
        previous = current
    elif shared == "ed25519-negated":
        previous = _negated(current)
    else:
        previous_ml = current_ml
    env = {
        COMMISSIONING_ANCHOR_ENV: _b64(current),
        COMMISSIONING_ANCHOR_ML_DSA_65_ENV: _b64(current_ml),
        COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(previous),
        COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV: _b64(previous_ml),
    }
    with pytest.raises(AnchorError) as refusal:
        load_commissioning_anchors(env)
    assert "shared_key" in str(refusal.value)


def test_collision_reads_each_slots_ed25519_key_by_identity() -> None:
    provisioning = _key()
    anchors = load_commissioning_anchors(
        {
            COMMISSIONING_ANCHOR_ENV: _b64(_key()),
            COMMISSIONING_ANCHOR_ML_DSA_65_ENV: _b64(_ml_dsa()),
            COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(provisioning),
        }
    )
    assert anchor_collision(anchors, {"ed25519": provisioning})
    assert anchor_collision(anchors, {"ed25519": _negated(provisioning)})


_SECURITY = {"config_signature": {"trust_anchor_env": "ORI_TEST_PROVISIONING"}}


def test_the_provisioning_anchor_holds_its_ml_dsa_key_from_the_fixed_location() -> None:
    ed25519, ml_dsa = _key(), _ml_dsa()
    env = {
        "ORI_TEST_PROVISIONING": _b64(ed25519),
        PROVISIONING_ANCHOR_ML_DSA_65_ENV: _b64(ml_dsa),
    }
    assert provisioning_anchor(_SECURITY, env) == {
        "ed25519": ed25519,
        "ml-dsa-65": ml_dsa,
    }
    # Without its Ed25519 key the slot is not configured.
    assert (
        provisioning_anchor(
            _SECURITY, {PROVISIONING_ANCHOR_ML_DSA_65_ENV: _b64(ml_dsa)}
        )
        is None
    )
    # A value that is not a 1,952-byte key is not compared.
    env[PROVISIONING_ANCHOR_ML_DSA_65_ENV] = _b64(ml_dsa[:-1])
    assert provisioning_anchor(_SECURITY, env) == {"ed25519": ed25519}


@pytest.mark.parametrize("slot", ["current", "previous"])
def test_collision_compares_each_slots_ml_dsa_key_with_the_provisioning_one(
    slot: str,
) -> None:
    shared = _ml_dsa()
    env = {
        COMMISSIONING_ANCHOR_ENV: _b64(_key()),
        COMMISSIONING_ANCHOR_ML_DSA_65_ENV: _b64(_ml_dsa()),
        COMMISSIONING_ANCHOR_PREVIOUS_ENV: _b64(_key()),
        COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV: _b64(_ml_dsa()),
        "ORI_TEST_PROVISIONING": _b64(_key()),
        PROVISIONING_ANCHOR_ML_DSA_65_ENV: _b64(shared),
    }
    anchors = load_commissioning_anchors(env)
    assert not anchor_collision(anchors, provisioning_anchor(_SECURITY, env))
    name = (
        COMMISSIONING_ANCHOR_ML_DSA_65_ENV
        if slot == "current"
        else COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_ENV
    )
    env[name] = _b64(shared)
    anchors = load_commissioning_anchors(env)
    assert anchor_collision(anchors, provisioning_anchor(_SECURITY, env))
