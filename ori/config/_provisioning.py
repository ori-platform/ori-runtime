# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The provisioning document, read and decided in runtime-config/v2's order.

The anchor set is read from its fixed locations first and refused whole when a
key is refused or two anchors share one. The document's marker then picks its
rules. A v2 document's envelope is decided under runtime-config-signing/v2 and
this release's policy, then its content against the shipped schema, before
expansion. A legacy document is verified under v1's rules against the current
provisioning anchor alone, then derived by the migration steps, each drop
reported. Only then are the same bytes parsed with expansion, and what the
section parsers receive carries no v2-only member and no retired path. The
latch, freshness and the inventory generation are decided elsewhere.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any

from ori.config._document import _load_config_document, _read_config_text
from ori.config._fields import ConfigValidationError
from ori.config._runtime_config_v2 import (
    SCHEMA_MARKER,
    Refused,
    migrate_legacy_document,
    parse_provisioning_text,
    shipped_schema,
    validate_document,
)
from ori.security.commissioning.anchors import AnchorError
from ori.security.config_anchors_v2 import load_config_anchors
from ori.security.config_signature_v2 import (
    RUNTIME_CONFIG_POLICY,
    Anchor,
    config_member_sha256,
    legacy_policy_verdict,
    verify_envelope,
)
from ori.security.config_signature_v2 import SCHEMA as ENVELOPE_SCHEMA
from ori.security.config_signatures import (
    CONFIG_REQUIRE_SIGNED_ENV,
    CONFIG_SIGNATURE_SECTION,
    ConfigSignatureError,
    ConfigSignatureVerification,
    config_signature_policy_from_raw_config,
    current_provisioning_anchor_env,
    verify_config_signature_if_needed,
)
from ori.utils.bool_utils import is_truthy
from ori.utils.path_utils import shown

logger = logging.getLogger("ori.config")


@dataclass(frozen=True)
class ProvisioningDocument:
    """A document that passed every stage here, expanded for the section parsers."""

    data: dict[str, Any]
    signature: ConfigSignatureVerification
    # The document as signed, before `${VAR}` expansion: a sensor's source,
    # fallbacks included, is compared in this form (commissioned-safety-binding/v3).
    as_signed: Any = None
    legacy: bool = False
    # The canonical `config` member's digest; empty for a legacy document.
    config_sha256: str = ""


class ProvisioningRefusedError(ConfigValidationError):
    """A refusal that names its contract verdict (`wrong_authority`, `stale`, ...)."""

    def __init__(self, verdict: str, message: str) -> None:
        super().__init__(message)
        self.verdict = verdict


def decide_provisioning_document(
    path: str, *, retained_config_sha256: str = ""
) -> ProvisioningDocument:
    """Read, verify and classify `path`; every refusal is `ConfigValidationError`.

    A v2 document whose `config` member hashes to *retained_config_sha256* is the
    accepted one, retained: runtime-config-signing/v2 decides it by form and
    signature set alone, so a rotated signer does not refuse it, and its
    envelope's signer facts, never verified, are not reported.
    """
    text = _read_config_text(path)
    try:
        anchors = load_config_anchors()
    except AnchorError as exc:
        reason = str(exc).split(":", 1)[0]
        raise ProvisioningRefusedError(
            reason if reason in ("anchor_collision", "shared_key") else "anchor_error",
            f"Config file {shown(path)} cannot be judged: the anchor set is "
            f"refused: {exc}",
        ) from None
    document = parse_provisioning_text(text, path)
    _require_mapping(document, path)
    if "schema" not in document:
        return _load_legacy(text, path)
    return _load_v2(document, text, path, anchors, retained_config_sha256)


def _require_mapping(document: Any, path: str) -> None:
    if not isinstance(document, dict):
        raise ConfigValidationError(
            f"Config file {shown(path)} must be a YAML mapping at the top level."
        )


def _load_v2(
    document: dict[str, Any],
    text: str,
    path: str,
    anchors: dict[str, Anchor],
    retained_config_sha256: str,
) -> ProvisioningDocument:
    required = _require_signed(document)
    signed = CONFIG_SIGNATURE_SECTION in document
    config = {k: v for k, v in document.items() if k != CONFIG_SIGNATURE_SECTION}
    try:
        config_sha256 = config_member_sha256(config)
    except (TypeError, ValueError, RecursionError):
        # No canonical spelling, so never the retained one: the envelope or
        # the schema names the verdict.
        config_sha256 = ""
    retained = bool(config_sha256) and config_sha256 == retained_config_sha256
    if signed:
        verdict = verify_envelope(
            config,
            document[CONFIG_SIGNATURE_SECTION],
            anchors=anchors,
            policy=RUNTIME_CONFIG_POLICY,
            retained=retained,
        )
        if verdict.result != "accepted":
            raise ProvisioningRefusedError(
                verdict.reason,
                f"Config file {shown(path)} refused at {verdict.stage}: "
                f"{verdict.reason}",
            )
    elif required:
        raise ProvisioningRefusedError(
            "malformed",
            f"Config file {shown(path)} refused at form: malformed: "
            "require_signed is set and the document carries no config_signature",
        )
    outcome = validate_document(document, shipped_schema())
    if isinstance(outcome, Refused):
        raise ProvisioningRefusedError(
            outcome.refusals[0].verdict.value,
            f"Config file {shown(path)} refused under {SCHEMA_MARKER}: "
            + "; ".join(str(refusal) for refusal in outcome.refusals),
        )
    expanded = parse_provisioning_text(text, path, expand_env=True)
    _require_mapping(expanded, path)
    # A retained envelope is checked for form and signature set only, so its
    # signer facts are not verified and are not reported.
    verified: dict[str, Any] = (
        document[CONFIG_SIGNATURE_SECTION] if signed and not retained else {}
    )
    return ProvisioningDocument(
        data=_without_v2_members(expanded),
        as_signed=document,
        config_sha256=config_sha256,
        signature=ConfigSignatureVerification(
            verified=signed,
            required=required,
            trust_anchor_env=current_provisioning_anchor_env(),
            signer_id=str(verified.get("signer_id", "")),
            signed_at_ms=verified.get("signed_at_ms"),
            schema=ENVELOPE_SCHEMA,
        ),
    )


def _require_signed(document: dict[str, Any]) -> bool:
    """`ORI_CONFIG_REQUIRE_SIGNED`, or the document's own `require_signed`."""
    security = document.get("security")
    signature = security.get("config_signature") if isinstance(security, dict) else None
    own = signature.get("require_signed") if isinstance(signature, dict) else None
    return is_truthy(own) or is_truthy(os.environ.get(CONFIG_REQUIRE_SIGNED_ENV, ""))


def _without_v2_members(document: dict[str, Any]) -> dict[str, Any]:
    """The document the section parsers read: no marker, envelope or generation."""
    data = {
        key: value
        for key, value in document.items()
        if key not in ("schema", CONFIG_SIGNATURE_SECTION)
    }
    device = data.get("device")
    if isinstance(device, dict):
        data["device"] = {
            k: v for k, v in device.items() if k != "inventory_generation"
        }
    skills = data.get("skills")
    if isinstance(skills, list):
        data["skills"] = [
            {k: v for k, v in skill.items() if k != "digest"}
            if isinstance(skill, dict)
            else skill
            for skill in skills
        ]
    return data


def _load_legacy(text: str, path: str) -> ProvisioningDocument:
    """A document with no marker: v1's limits and signature, then the derivation."""
    legacy = _load_config_document(text, path)
    _require_mapping(legacy, path)
    refused = legacy_policy_verdict(
        legacy.get(CONFIG_SIGNATURE_SECTION), RUNTIME_CONFIG_POLICY
    )
    if refused is not None:
        raise ProvisioningRefusedError(
            refused.reason,
            f"Config file {shown(path)} refused at {refused.stage}: {refused.reason}",
        )
    try:
        policy = config_signature_policy_from_raw_config(legacy)
    except ConfigSignatureError as exc:
        raise ConfigValidationError(str(exc)) from None
    try:
        verification = verify_config_signature_if_needed(legacy, policy)
    except (ConfigSignatureError, TypeError, ValueError, RecursionError) as exc:
        raise ProvisioningRefusedError(
            "bad_signature",
            f"Config file {shown(path)} refused at signature: bad_signature: {exc}",
        ) from None
    expanded = _load_config_document(text, path, expand_env=True)
    _require_mapping(expanded, path)
    derived, notes = migrate_legacy_document(expanded, shipped_schema())
    logger.warning(
        "[config] legacy_accepted: %s has no %s marker; it was verified under "
        "runtime-config-signing/v1 and derived as a v2 document at generation 1",
        shown(path),
        SCHEMA_MARKER,
    )
    for note in notes:
        logger.warning("[config] legacy document: %s", note)
    return ProvisioningDocument(
        data=_without_v2_members(derived),
        signature=verification,
        as_signed=legacy,
        legacy=True,
    )
