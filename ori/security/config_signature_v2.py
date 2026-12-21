# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Decide a provisioning document's envelope under runtime-config-signing/v2.

An anchor set holding one key twice is refused first, in every case, as
configuration load refuses it. Then the contract's order: form, the signature
set under the kept policy, key selection across every configured anchor, every
component's signature, then authority over a document proven signed by the key
set it names. A retained document is decided by form and the signature set
alone. Nothing of the document is read before its envelope passes.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import combinations
from typing import Any, Literal

from ori.security.commissioning.key_sets import (
    KeySelectionRefusedError,
    KeySet,
    select_among,
    shared_key,
)
from ori.security.signature_suite import (
    KEY_LENGTH,
    Policy,
    SignatureSetRefusedError,
    canonical_base64,
    check_policy,
    component_verifies,
    parse_signature_set,
    signing_input,
)

SCHEMA = "ori.config_signature.v2"
_ENVELOPE_FIELDS = frozenset(
    {"schema", "signer_id", "signed_at_ms", "signing_keys", "signatures"}
)
_SIGNING_KEY_ALGORITHMS = ("ed25519", "ml-dsa-65")

AnchorClass = Literal[
    "provisioning", "commissioning", "entitlement", "offline_approval"
]

#: The signature-suite purpose a provisioning document is signed under.
PURPOSE = "runtime_config"
#: The policy this release operates under for the purpose: step S1. It changes
#: only with a release, and the installer keeps it, refusing a lower release.
RUNTIME_CONFIG_POLICY = Policy(
    generation=1,
    accepted=frozenset(_SIGNING_KEY_ALGORITHMS),
    required=frozenset({"ed25519"}),
)


@dataclass(frozen=True)
class Anchor:
    """One configured slot: its class, whether it is the previous generation,
    and its key set."""

    anchor_class: AnchorClass
    previous: bool
    keys: KeySet


@dataclass(frozen=True)
class Verdict:
    """`accepted`, or `refused` at a stage with the contract's reason."""

    result: Literal["accepted", "refused"]
    stage: str = ""
    reason: str = ""


ACCEPTED = Verdict("accepted")


def _refused(stage: str, reason: str) -> Verdict:
    return Verdict("refused", stage, reason)


def _signing_keys(value: object) -> dict[str, bytes] | None:
    """The named key set, or None when it is not the contract's form."""
    if not isinstance(value, dict) or "ed25519" not in value:
        return None
    if not set(value) <= set(_SIGNING_KEY_ALGORITHMS):
        return None
    keys: dict[str, bytes] = {}
    for algorithm, text in value.items():
        raw = canonical_base64(text) if isinstance(text, str) else None
        if raw is None or len(raw) != KEY_LENGTH[algorithm]:
            return None
        keys[algorithm] = raw
    return keys


def _well_formed(envelope: Mapping[str, Any]) -> bool:
    signer_id = envelope.get("signer_id")
    signed_at = envelope.get("signed_at_ms")
    return (
        set(envelope) == _ENVELOPE_FIELDS
        and envelope.get("schema") == SCHEMA
        and isinstance(signer_id, str)
        and bool(signer_id)
        and type(signed_at) is int
        and signed_at > 0
        and _signing_keys(envelope.get("signing_keys")) is not None
        # The field's type is form; what the array holds is the suite's.
        and isinstance(envelope.get("signatures"), list)
    )


def collision(anchors: Iterable[Anchor]) -> tuple[str, Anchor, Anchor] | None:
    """The first two anchors holding one key: `shared_key` within a class,
    `anchor_collision` across classes; None when every key is separate."""
    for one, other in combinations(tuple(anchors), 2):
        if shared_key(one.keys, other.keys):
            same = one.anchor_class == other.anchor_class
            return ("shared_key" if same else "anchor_collision", one, other)
    return None


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def config_member_sha256(config: Mapping[str, Any]) -> str:
    """SHA-256 of the signed payload's `config` member in its canonical bytes.

    Freshness compares this at an equal generation (runtime-config-orchestration/v1).
    """
    return hashlib.sha256(_canonical(config)).hexdigest()


def message(config: Mapping[str, Any], envelope: Mapping[str, Any]) -> bytes:
    """`ori.config_signature.v2 NUL` and the canonical signed payload."""
    payload = {
        "config": config,
        "schema": envelope["schema"],
        "signed_at_ms": envelope["signed_at_ms"],
        "signer_id": envelope["signer_id"],
        "signing_keys": envelope["signing_keys"],
    }
    return SCHEMA.encode("ascii") + b"\0" + _canonical(payload)


def verify_envelope(
    config: Mapping[str, Any],
    envelope: object,
    *,
    anchors: Mapping[str, Anchor],
    policy: Policy,
    retained: bool,
) -> Verdict:
    """Decide a runtime-config/v2 document's `config_signature`.

    *config* is every top-level key but `config_signature`, as parsed before
    environment expansion. *anchors* are every configured slot of every class.
    """
    # Decided at configuration load, before any document is read.
    collided = collision(anchors.values())
    if collided is not None:
        return _refused("configuration_load", collided[0])
    if not isinstance(envelope, dict) or not _well_formed(envelope):
        return _refused("form", "malformed")
    try:
        components = parse_signature_set(envelope["signatures"])
        check_policy(components, policy)
    except SignatureSetRefusedError as exc:
        return _refused("signature_set", exc.reason)
    if retained:
        return ACCEPTED
    named = _signing_keys(envelope["signing_keys"])
    assert named is not None
    try:
        selected = select_among(
            named,
            tuple(name for name, _ in components),
            {name: anchor.keys for name, anchor in anchors.items()},
        )
    except KeySelectionRefusedError as exc:
        return _refused("key_selection", exc.reason)
    try:
        data = signing_input(components, message(config, envelope))
    except (TypeError, ValueError, RecursionError):
        # A value with no canonical JSON spelling was never signed.
        return _refused("signature", "bad_signature")
    keys = anchors[selected].keys
    if not all(
        component_verifies(name, keys[name], signature, data)
        for name, signature in components
    ):
        return _refused("signature", "bad_signature")
    anchor = anchors[selected]
    if anchor.anchor_class != "provisioning":
        return _refused("authority", "wrong_authority")
    if anchor.previous:
        return _refused("authority", "superseded_signer")
    return ACCEPTED


def legacy_policy_verdict(envelope: object, policy: Policy) -> Verdict | None:
    """A legacy v1 envelope against the kept policy, or None when it passes.

    Its one Ed25519 signature is the set `[ed25519]`; under a policy that
    requires more it is `missing_required_component`, before any key is read.
    Any envelope a legacy document carries is read so, whatever its form: v1
    verification decides that. None is also returned for an absent envelope,
    which is `require_signed`'s.
    """
    if envelope is None:
        return None
    try:
        check_policy((("ed25519", b""),), policy)
    except SignatureSetRefusedError as exc:
        return _refused("signature_set", exc.reason)
    return None
