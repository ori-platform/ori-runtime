# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-release-bundle/v3: the signature envelope, key sets and kept policies.

Decides an envelope in the contract's verification order, steps 1 to 5: size,
earlier version, form, the signature set under signature-suite/v1 and the
installer's own policy, then activation against the kept policies. Step 6, the
artifact checks, stays with the bundle verifier. Every refusal carries the
contract's stable error identifier.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from ori.policy.device_policy_v4 import DEVICE_POLICY_POLICY
from ori.policy.device_policy_v4 import PURPOSE as DEVICE_POLICY_PURPOSE
from ori.security.approvers.lan_reply import LAN_REPLY_POLICY
from ori.security.approvers.lan_reply import PURPOSE as LAN_REPLY_PURPOSE
from ori.security.commissioning.binding import BINDING_POLICY, PROFILE_POLICY
from ori.security.config_signature_v2 import PURPOSE as RUNTIME_CONFIG_PURPOSE
from ori.security.config_signature_v2 import RUNTIME_CONFIG_POLICY
from ori.security.ed25519_keys import key_identity, refused_public_key_clause
from ori.security.signature_suite import (
    KEY_LENGTH,
    REGISTRY_ORDER,
    SIGNATURE_LENGTH,
    Policy,
    SignatureSetRefusedError,
    backend_can_verify,
    canonical_base64,
    check_policy,
    component_verifies,
    parse_signature_set,
    signing_input,
)
from ori.utils.strict_json import unique_members

PURPOSE = "runtime_release_bundle"
ENVELOPE_SCHEMA = "ori.runtime_release_bundle_signature.v2"
PREDECESSOR_SCHEMA = "ori.runtime_release_bundle_signature.v1"
REGISTRY_SCHEMA = "ori.runtime_release_keys.v2"
MESSAGE_DOMAIN = ENVELOPE_SCHEMA.encode("ascii") + b"\0"
MAX_ENVELOPE_BYTES = 16_384
#: The identifiers this purpose may accept or hold keys for.
RELEASE_ALGORITHMS = frozenset({"ed25519", "ml-dsa-87"})
ENVELOPE_FIELDS = frozenset(
    {
        "artifact",
        "artifact_sha256",
        "artifact_size",
        "key_id",
        "runtime_version",
        "schema",
        "signature_policies",
        "signatures",
        "target",
    }
)
_POLICY_FIELDS = frozenset({"generation", "accepted", "required"})
_REGISTRY_FIELDS = frozenset({"key_sets", "schema"})
_KEY_SET_FIELDS = frozenset({"key_id", "keys", "purpose", "status"})
_STATUSES = frozenset({"active", "verify_only", "revoked"})
_MAX_INTEGER = 2**53 - 1
_HEX = frozenset("0123456789abcdef")


class ReleaseBundleError(Exception):
    """A refusal under one of the contract's stable error identifiers."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class KeySet:
    """One signer's keys, one per identifier, recognised together."""

    key_id: str
    keys: Mapping[str, bytes]
    status: str


@dataclass(frozen=True)
class AdmittedEnvelope:
    """An envelope that passed steps 1 to 5, with the policies to record."""

    envelope: Mapping[str, Any]
    policies: Mapping[str, Policy]


def _fail(code: str, detail: str) -> NoReturn:
    raise ReleaseBundleError(code, detail)


def _strict_json(raw: bytes, code: str) -> Any:
    """RFC 8259 UTF-8 JSON, unique member names, integers 0 to 2^53 - 1 only."""

    def integer(text: str) -> int:
        if text.startswith("-") or int(text) > _MAX_INTEGER:
            raise ValueError("integer out of range")
        return int(text)

    def refused(text: str) -> Any:
        raise ValueError(f"not an integer: {text}")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_members(ValueError),
            parse_int=integer,
            parse_float=refused,
            parse_constant=refused,
        )
        # An escaped lone surrogate decodes but is not a Unicode string.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReleaseBundleError(code, "not strict JSON") from exc
    return value


def canonical_json(value: Any) -> bytes:
    """The contract's canonical JSON: sorted keys, compact, unescaped UTF-8."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def signing_message(envelope: Mapping[str, Any]) -> bytes:
    """`ori.runtime_release_bundle_signature.v2 NUL` canonical JSON less `signatures`."""
    unsigned = {k: v for k, v in envelope.items() if k != "signatures"}
    return MESSAGE_DOMAIN + canonical_json(unsigned)


def parse_policy(value: object, *, ordered: bool, code: str) -> Policy:
    """A `{generation, accepted, required}` policy under the suite's load rules."""
    if not isinstance(value, dict) or set(value) != _POLICY_FIELDS:
        _fail(code, "a policy has exactly generation, accepted and required")
    generation = value["generation"]
    lists = (value["accepted"], value["required"])
    if any(
        not isinstance(names, list)
        or not all(isinstance(name, str) for name in names)
        or len(set(names)) != len(names)
        for names in lists
    ):
        _fail(code, "accepted and required are lists of distinct identifiers")
    if ordered and any(
        names != sorted(names, key=REGISTRY_ORDER.index)
        for names in lists
        if set(names) <= set(REGISTRY_ORDER)
    ):
        _fail(code, "accepted and required are written in registry order")
    try:
        return Policy(generation, frozenset(lists[0]), frozenset(lists[1]))
    except ValueError:
        _fail(code, "the policy breaks the suite's load rules")


def policy_json(policy: Policy) -> dict[str, Any]:
    """A policy as the contract writes it, identifiers in registry order."""
    return {
        "generation": policy.generation,
        "accepted": [n for n in REGISTRY_ORDER if n in policy.accepted],
        "required": [n for n in REGISTRY_ORDER if n in policy.required],
    }


#: The policies this release's code operates under, one per signature-suite
#: purpose it verifies in production. The installer verifies under the
#: `runtime_release_bundle` one; the producer declares all of them as the
#: envelope's `signature_policies`, which the installer keeps, so no later
#: release can activate below them.
OPERATING_POLICIES: Mapping[str, Mapping[str, Any]] = {
    "commissioned_safety_binding": policy_json(BINDING_POLICY),
    "commissioned_firmware_profile": policy_json(PROFILE_POLICY),
    LAN_REPLY_PURPOSE: policy_json(LAN_REPLY_POLICY),
    RUNTIME_CONFIG_PURPOSE: policy_json(RUNTIME_CONFIG_POLICY),
    DEVICE_POLICY_PURPOSE: policy_json(DEVICE_POLICY_POLICY),
    PURPOSE: {
        "generation": 1,
        "accepted": ["ed25519", "ml-dsa-87"],
        "required": ["ed25519"],
    },
}


#: Reads, when called, the kept policies of the installation the install
#: targets: that root's record.
KeptReader = Callable[[], Sequence[Mapping[str, Policy]]]


def operating_policies() -> dict[str, Policy]:
    """`OPERATING_POLICIES`, each held to the envelope's form rules."""
    policies = parse_policies(OPERATING_POLICIES, code="invalid_signature_policy")
    load_installer_policy(OPERATING_POLICIES[PURPOSE])
    return policies


def installer_policy() -> Policy:
    """The installer's own policy for this purpose, as shipped with this code."""
    return load_installer_policy(OPERATING_POLICIES[PURPOSE])


def parse_policies(value: object, *, code: str) -> dict[str, Policy]:
    """A `signature_policies` object: every purpose's policy in registry order,
    `runtime_release_bundle` among them and accepting only this purpose's ids."""
    if not isinstance(value, Mapping) or PURPOSE not in value:
        _fail(code, "the policies do not declare runtime_release_bundle")
    policies = {
        purpose: parse_policy(policy, ordered=True, code=code)
        for purpose, policy in value.items()
        if isinstance(purpose, str)
    }
    if len(policies) != len(value):
        _fail(code, "a purpose is not a string")
    if not policies[PURPOSE].accepted <= RELEASE_ALGORITHMS:
        _fail(code, "the runtime_release_bundle policy accepts a forbidden identifier")
    return policies


def encode_policies(policies: Mapping[str, Policy]) -> bytes:
    """Policies as canonical JSON, in the shape of `signature_policies`."""
    return canonical_json({p: policy_json(v) for p, v in policies.items()})


def decode_policies(raw: bytes, *, code: str) -> dict[str, Policy]:
    """Policies written by `encode_policies`, or a refusal under *code*."""
    return parse_policies(_strict_json(raw, code), code=code)


def read_envelope(path: Path) -> bytes:
    """An envelope's bytes, at most one past the 16,384-byte bound, so step 1
    refuses an oversize one before anything parses it."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_ENVELOPE_BYTES + 1)
    except OSError as exc:
        raise ReleaseBundleError(
            "invalid_signature_envelope", "the envelope cannot be read"
        ) from exc
    return raw


def sign_envelope(
    unsigned: Mapping[str, Any], signers: Mapping[str, Callable[[bytes], bytes]]
) -> dict[str, Any]:
    """Complete *unsigned* with a signature set made by *signers*, one per
    identifier, each signing the suite's signing input over the message.

    A signer that raises, or returns a signature of the wrong length, is
    `signing_failed`. The result is held to the form and size of step 1 to 3.
    """
    names = [name for name in REGISTRY_ORDER if name in signers]
    if not names or len(names) != len(signers) or not set(names) <= RELEASE_ALGORITHMS:
        _fail("signing_failed", "signers must name ed25519 or ml-dsa-87 only")
    envelope = {k: v for k, v in unsigned.items() if k != "signatures"}
    data = signing_input(tuple((n, b"") for n in names), signing_message(envelope))
    signatures: list[str] = []
    for name in names:
        try:
            signature = signers[name](data)
        except ReleaseBundleError:
            raise
        except Exception as exc:
            raise ReleaseBundleError(
                "signing_failed", f"the {name} signer failed"
            ) from exc
        if not isinstance(signature, bytes) or len(signature) != SIGNATURE_LENGTH[name]:
            _fail("signing_failed", f"the {name} signer returned a malformed signature")
        signatures.append(f"{name}:{base64.b64encode(signature).decode('ascii')}")
    envelope["signatures"] = signatures
    raw = canonical_json(envelope)
    if len(raw) > MAX_ENVELOPE_BYTES:
        _fail("signing_failed", "the signed envelope exceeds 16,384 bytes")
    try:
        _envelope_form(_strict_json(raw, "signing_failed"))
    except ReleaseBundleError as exc:
        _fail("signing_failed", f"the signed envelope is malformed: {exc}")
    return envelope


def load_installer_policy(value: object) -> Policy:
    """The installer's own policy for this purpose, or `invalid_signature_policy`."""
    policy = parse_policy(value, ordered=False, code="invalid_signature_policy")
    if not policy.accepted <= RELEASE_ALGORITHMS:
        _fail("invalid_signature_policy", "the policy accepts an identifier v3 forbids")
    return policy


def load_key_registry(raw: bytes) -> dict[str, KeySet]:
    """`ori.runtime_release_keys.v2`, refused as a whole when any rule breaks."""
    code = "invalid_release_key_registry"
    document = _strict_json(raw, code)
    if (
        not isinstance(document, dict)
        or set(document) != _REGISTRY_FIELDS
        or document["schema"] != REGISTRY_SCHEMA
        or not isinstance(document["key_sets"], list)
    ):
        _fail(code, "the registry is not an ori.runtime_release_keys.v2 object")
    registry: dict[str, KeySet] = {}
    for entry in document["key_sets"]:
        key_set = _key_set(entry)
        if key_set.key_id in registry:
            _fail(code, f"key_id {key_set.key_id!r} appears twice")
        registry[key_set.key_id] = key_set
    _refuse_shared_keys(registry)
    return registry


def _key_set(entry: object) -> KeySet:
    code = "invalid_release_key_registry"
    if not isinstance(entry, dict) or set(entry) != _KEY_SET_FIELDS:
        _fail(code, "a key set has exactly key_id, keys, purpose and status")
    key_id, keys, purpose, status = (
        entry["key_id"],
        entry["keys"],
        entry["purpose"],
        entry["status"],
    )
    if not isinstance(key_id, str) or purpose != PURPOSE or status not in _STATUSES:
        _fail(code, "a key set's key_id, purpose or status is invalid")
    if not isinstance(keys, dict) or not keys:
        _fail(code, f"key set {key_id!r} holds no keys")
    decoded: dict[str, bytes] = {}
    for algorithm, text in keys.items():
        raw = canonical_base64(text) if isinstance(text, str) else None
        if (
            algorithm not in RELEASE_ALGORITHMS
            or raw is None
            or len(raw) != KEY_LENGTH[algorithm]
        ):
            _fail(code, f"key set {key_id!r} holds an invalid {algorithm!r} key")
        if algorithm == "ed25519" and refused_public_key_clause(raw) is not None:
            _fail(code, f"key set {key_id!r} holds an Ed25519 key not admitted")
        decoded[algorithm] = raw
    return KeySet(key_id=key_id, keys=decoded, status=status)


def _refuse_shared_keys(registry: Mapping[str, KeySet]) -> None:
    """A key in two key sets, a key and its negation included, is refused."""
    seen: dict[tuple[str, bytes], str] = {}
    for key_set in registry.values():
        for algorithm, raw in key_set.keys.items():
            holder = (algorithm, key_identity(raw) if algorithm == "ed25519" else raw)
            if holder in seen:
                _fail("shared_release_key", f"{seen[holder]!r} and {key_set.key_id!r}")
            seen[holder] = key_set.key_id


def decide_envelope(
    raw: bytes,
    *,
    registry: Mapping[str, KeySet],
    policy: Policy,
    kept: KeptReader,
) -> AdmittedEnvelope:
    """Steps 1 to 5 of the verification order; the first refusal that applies.

    *kept* is read at step 5 and returns the kept policies of every
    installation the install could target; the release must meet each.
    """
    if len(raw) > MAX_ENVELOPE_BYTES:
        _fail("invalid_signature_envelope", "the envelope exceeds 16,384 bytes")
    envelope = _strict_json(raw, "invalid_signature_envelope")
    if isinstance(envelope, dict) and envelope.get("schema") == PREDECESSOR_SCHEMA:
        _fail("release_predates_contract", "the envelope is v1/v2 of this contract")
    policies = _envelope_form(envelope)
    _verify_set(envelope, registry, policy)
    for record in kept():
        refusal = activation_refusal(record, policies)
        if refusal is not None:
            _fail(refusal, "the release is below a kept policy")
    return AdmittedEnvelope(envelope=envelope, policies=policies)


def _envelope_form(envelope: object) -> dict[str, Policy]:
    code = "invalid_signature_envelope"
    if not isinstance(envelope, dict) or set(envelope) != ENVELOPE_FIELDS:
        _fail(code, "the envelope does not hold exactly v3's fields")
    if envelope["schema"] != ENVELOPE_SCHEMA:
        _fail(code, "the envelope's schema is not v3's")
    for name in ("artifact", "artifact_sha256", "key_id", "runtime_version", "target"):
        if not isinstance(envelope[name], str):
            _fail(code, f"{name} is not a string")
    digest = envelope["artifact_sha256"]
    if not (
        digest.startswith("sha256:") and len(digest) == 71 and set(digest[7:]) <= _HEX
    ):
        _fail(code, "artifact_sha256 is not sha256: and 64 lowercase hex digits")
    size = envelope["artifact_size"]
    if isinstance(size, bool) or not isinstance(size, int):
        _fail(code, "artifact_size is not a non-negative integer")
    if not isinstance(envelope["signature_policies"], dict):
        _fail(code, "signature_policies is not an object")
    return parse_policies(envelope["signature_policies"], code=code)


def _verify_set(
    envelope: Mapping[str, Any], registry: Mapping[str, KeySet], policy: Policy
) -> None:
    try:
        components = parse_signature_set(envelope["signatures"])
        check_policy(components, policy)
    except SignatureSetRefusedError as exc:
        _fail(exc.reason, "the signature set is refused")
    key_set = registry.get(envelope["key_id"])
    if key_set is None or any(name not in key_set.keys for name, _ in components):
        _fail("untrusted_release_key", "no key in the named key set for a component")
    if not all(backend_can_verify(name, key_set.keys[name]) for name, _ in components):
        _fail(
            "crypto_unavailable", "the backend cannot verify an identifier in the set"
        )
    data = signing_input(components, signing_message(envelope))
    failed = [
        name
        for name, signature in components
        if not component_verifies(name, key_set.keys[name], signature, data)
    ]
    if failed:
        _fail("signature_verification_failed", f"{', '.join(failed)} did not verify")
    if key_set.status == "revoked":
        _fail("untrusted_release_key", f"key set {key_set.key_id!r} is revoked")


def activation_refusal(
    kept: Mapping[str, Policy], declared: Mapping[str, Policy]
) -> str | None:
    """The suite's activation rule: none, or `release_policy_rollback`."""
    for purpose, kept_policy in kept.items():
        release = declared.get(purpose)
        if (
            release is None
            or release.generation < kept_policy.generation
            or (release.generation == kept_policy.generation and release != kept_policy)
        ):
            return "release_policy_rollback"
    return None


def rollback_refusal(
    kept: Mapping[str, Policy], prior_policies: Mapping[str, Policy] | None
) -> str | None:
    """Whether automatic rollback may activate a prior release.

    ``prior_policies`` is None for a release that predates this version, or one
    whose declared policies the installer does not hold.
    """
    if prior_policies is None:
        return "release_predates_contract"
    return activation_refusal(kept, prior_policies)
