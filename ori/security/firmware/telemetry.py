# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Verification of device-signed firmware telemetry (evidence Layer 1).

Implements the consumer side of ``ori-specs/firmware-telemetry/v1.md``. A
fault object at ``v`` 2 is read with the closed detail sets the amendable
``firmware-telemetry/v3`` draft lists; that is not a conformance claim to the
draft. It covers
provisioning anchors, capability-manifest pinning, Ed25519 envelope
verification, ``(boot_id, seq)`` freshness, and receiver-derived trust
grades. The canonical JSON rules here are the byte-level signing
contract shared with the edge firmware's C producer and the private
evidence-chain artifact; the shared golden vectors are committed under
``tests/fixtures`` and any divergence is a fleet-wide signature break.

Grade semantics (never signed by firmware — receiver-derived):

* ``attested``      — signature valid, fresh, posture ``sealed_flash``
  or ``hardware_key``.
* ``attested_dev``  — signature valid and fresh, but posture is
  ``development``; never eligible for insurer-facing export.
* ``unattested``    — no device signature (legacy adapters); outside
  this module's scope by definition.
* ``rejected``      — any verification failure; fail closed, construct
  no ``SensorReading``, and record the reason code.

Heartbeat envelopes (``readings: []``) prove liveness, posture,
freshness, and manifest binding; they advance the high-water mark but
never construct a ``SensorReading`` and never trigger reasoning or
actions.

Canonical number constraint:
non-integer numbers must be exactly zero or have magnitude in
``[1e-4, 1e16)`` — the empirically verified zone where CPython,
``serde_json``, and the C serializer produce identical bytes. Values
outside the zone are invalid by contract.

Chain-append atomicity with the high-water-mark advance remains the
verifier-grade target (see DECISIONS.md); the registry lives in the
runtime state store and its advance is a guarded, strictly monotonic
UPDATE.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any, Mapping

from ori.security.ed25519_keys import admit_public_key, refused_public_key_clause
from ori.security.firmware.signing_domains import (
    RUNTIME_KEY_DOMAINS_FIELD,
    RUNTIME_KEY_DOMAINS_VALUES,
    declares_signing_domains,
)

__all__ = [
    "ALARM_WORD_SENSOR_TYPE",
    "ALARM_WORD_UNIT",
    "DEVICE_MODES",
    "MANIFEST_POLICY_REVISION",
    "FirmwareFaultVerification",
    "FirmwareVerificationError",
    "TelemetryVerification",
    "canonical_json_bytes",
    "derive_device_mode",
    "validate_manifest_policy",
    "manifest_channel_map",
    "verify_fault_message",
    "verify_manifest_message",
    "verify_telemetry_message",
]

SUPPORTED_ALG = "ed25519"
SIGNATURE_PREFIX = "ed25519:"
JSON_SAFE_INT_MAX = 9007199254740991  # 2**53 - 1

POSTURES = ("development", "sealed_flash", "hardware_key")
PRODUCTION_POSTURES = ("sealed_flash", "hardware_key")
# firmware-telemetry/v2 closes device_mode to these and actuator_node is never
# accepted, because a manifest with no channel is refused before its mode is read.
DEVICE_MODES = frozenset({"sensor_node", "bridge_node", "actuator_node", "mixed"})
# Names the rules validate_manifest_policy applies, so a stored anchor is
# re-checked when they change rather than once for all time.
MANIFEST_POLICY_REVISION = "firmware-telemetry/v2 runtime-key-domains command-results"
SUPPORTED_TRANSPORTS = frozenset({"mqtt", "uart", "rs485"})
SUPPORTED_CHANNEL_PROTOCOLS = frozenset(
    {"adc", "gpio", "i2c", "uart", "modbus_rtu", "rs232", "pulse", "one_wire"}
)
SUPPORTED_ACTION_AUTHORITIES = frozenset({"local_interlock_only", "runtime_commanded"})
SUPPORTED_FIRMWARE_ACTIONS = frozenset({"relay_open", "relay_close"})
MANIFEST_REQUIRED_FIELDS = frozenset(
    {
        "v",
        "alg",
        "device_id",
        "firmware_version",
        "board_profile",
        "device_mode",
        "public_key_b64",
        "posture",
        "secure_boot_enabled",
        "flash_encryption_enabled",
        "key_storage",
        "transports",
        "channels",
        "actions",
        "interlocks",
    }
)
#: firmware-telemetry/v2 Command Results: a device that signs the
#: command_result family declares it, with this one value.
COMMAND_RESULTS_FIELD = "command_results"
COMMAND_RESULTS_VALUE = "firmware-command-result/v1"
MANIFEST_OPTIONAL_FIELDS = frozenset(
    {
        "deployment_maintenance_limit_ms",
        RUNTIME_KEY_DOMAINS_FIELD,
        COMMAND_RESULTS_FIELD,
    }
)
_ACTION_FIELDS = frozenset({"action", "channel", "authority"})
_INTERLOCK_FIELDS = frozenset({"name", "channel", "action"})

#: firmware-telemetry/v2 Layer 1 evidence families: the closed set of keys a
#: topic payload carries beside `signature`, exactly one of them.
FAMILY_KEYS = frozenset(
    {"envelope", "fault", "maintenance_event", "result", "command_result"}
)


def payload_family(message: object) -> str | None:
    """The payload's one family key, or None when it is not exactly one.

    Decided on the keys alone, before any inner object is read, and applied by
    every verifier as well as the route: no layer relies on another's check.
    """
    if not isinstance(message, dict):
        return None
    keys = set(message)
    if "signature" not in keys:
        return None
    families = keys - {"signature"}
    if len(families) != 1 or not families <= FAMILY_KEYS:
        return None
    (family,) = families
    return str(family)


GRADE_ATTESTED = "attested"
GRADE_ATTESTED_DEV = "attested_dev"
GRADE_REJECTED = "rejected"

# Error vocabulary from the contract's error-semantics table.
ERR_UNKNOWN_DEVICE = "unknown_device"
ERR_INVALID_SIGNATURE_FORMAT = "invalid_signature_format"
ERR_PUBLIC_KEY_MISMATCH = "public_key_mismatch"
ERR_SIGNATURE_FAILED = "signature_verification_failed"
ERR_CAPABILITY_HASH_MISMATCH = "capability_hash_mismatch"
ERR_SEQUENCE_REPLAY = "sequence_replay"
ERR_BOOT_ROLLBACK = "boot_rollback"
# Runtime code for the contract's rule that uptime resets only with boot_id.
ERR_UPTIME_REGRESSION = "uptime_regression"
ERR_UNSUPPORTED_CHANNEL = "unsupported_channel"
ERR_INVALID_POSTURE = "invalid_posture"
ERR_INVALID_READING = "invalid_reading"
ERR_INVALID_ENVELOPE = "invalid_envelope"
ERR_INVALID_DEVICE_MODE = "invalid_device_mode"
ERR_NO_CHANNELS = "no_channels"
ERR_INVALID_RUNTIME_KEY_DOMAINS = "invalid_runtime_key_domains"
ERR_INVALID_COMMAND_RESULTS = "invalid_command_results"
ERR_UNSUPPORTED_ALG = "unsupported_alg"
ERR_DEVICE_REVOKED = "device_revoked"
ERR_DEVICE_NOT_APPROVED = "device_not_approved"
# ori-specs/device-provisioning/v1.md: a changed key may never arrive
# through ordinary registration.
ERR_KEY_CHANGE_REQUIRES_REPROVISIONING = "key_change_requires_reprovisioning"
# Re-provisioning must actually replace the key. Submitting the current key
# changes nothing, and returning to a previously used one would make
# rotation reversible by whoever still holds the old key.
ERR_SAME_KEY_NOT_A_ROTATION = "same_key_not_a_rotation"
ERR_KEY_EPOCH_REUSED = "key_epoch_reused"
# firmware-telemetry/v2 Controller Profiles.
ERR_CONTROLLER_PROFILE_MISSING = "controller_profile_missing"
ERR_CONTROLLER_PROFILE_UNEXPECTED = "controller_profile_unexpected"
ERR_INVALID_CONTROLLER_PROFILE = "invalid_controller_profile"
ERR_INVALID_ALARM_CHANNEL = "invalid_alarm_channel"
# firmware-telemetry/v2 Reading Envelope at v 2, in the order the sixth step checks them.
ERR_UNSUPPORTED_VERSION = "unsupported_version"
ERR_LIVENESS_NONCE_AT_V1 = "liveness_nonce_at_v1"
ERR_LIVENESS_NONCE_MISSING = "liveness_nonce_missing"
ERR_INVALID_LIVENESS_NONCE = "invalid_liveness_nonce"
ERR_UNEXPECTED_FIELD = "unexpected_field"
ENVELOPE_V2_FIELDS = frozenset(
    {
        "v",
        "alg",
        "device_id",
        "boot_id",
        "seq",
        "capability_hash",
        "posture",
        "device_uptime_ms",
        "emitted_at_ms",
        "liveness_nonce",
        "readings",
    }
)

BRIDGED_SOURCE = "foreign_device"
BRIDGED_PROTOCOL = "modbus_rtu"
ALARM_WORD_SENSOR_TYPE = "controller_alarm_word"
ALARM_WORD_UNIT = "bitmask"
FLEET_IDENTIFIER_MAX_LEN = 48
_CONTROLLER_PROFILE_FIELDS = frozenset(
    {"id", "digest", "profile_channel", "qualification", "record"}
)
_RECORD_MAX_LEN = 127
_RECORD_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/"
)
_DIGEST_HEX = frozenset("0123456789abcdef")


def key_epoch_id(*, device_id: str, public_key_b64: str) -> str:
    """The epoch identifier for a device identity and its key.

    ori-specs/device-provisioning/v1.md. Deterministically derived so two
    independent stores compute the same value without coordinating —
    that is what makes "both accepted the same epoch" checkable rather
    than asserted. Changes ONLY when the device key changes, which is why
    it is the epoch telemetry replay state is scoped to.
    """
    return (
        "sha256:"
        + hashlib.sha256(
            canonical_json_bytes(
                {"device_id": device_id, "public_key_b64": public_key_b64, "v": 1}
            )
        ).hexdigest()
    )


def anchor_epoch_id(
    *,
    device_id: str,
    public_key_b64: str,
    posture: str,
    capability_hash: str,
) -> str:
    """The epoch identifier for a whole anchor.

    Changes when the key, posture, or capability hash changes. Posture is
    included because a device that becomes ``sealed_flash`` is materially
    a different trust proposition from the same device in
    ``development``, even with an unchanged key and manifest.

    This is the value cross-store agreement is expressed in.
    """
    return (
        "sha256:"
        + hashlib.sha256(
            canonical_json_bytes(
                {
                    "capability_hash": capability_hash,
                    "device_id": device_id,
                    "posture": posture,
                    "public_key_b64": public_key_b64,
                    "v": 1,
                }
            )
        ).hexdigest()
    )


FIRMWARE_FAULT_CODES = frozenset(
    {
        "command_rejected",
        "interlock_input_fault",
        "interlock_recovered",
        "interlock_tripped",
        "sensor_fault",
        "brownout_relay_fault",
        "ingress_degraded",
        # firmware-telemetry/v1: reported late, from a latch outside the store
        # that failed, so its own (boot_id, seq) describe when it was reported
        # rather than what was lost. Absence proves nothing — a device whose
        # storage is failing badly enough may never emit it — and sequence
        # gaps are not a substitute signal, because reservation ceilings make
        # gaps expected across a reboot.
        "storage_degraded",
        # firmware-telemetry/v3: at fault v 3 only, a count of the command
        # refusals a sender without the runtime key can cause.
        "command_refusals_counted",
    }
)

# firmware-commands/v1: command rejection details are a closed wire
# vocabulary. Accepting an invented token would make a valid signature look
# contract-compliant even though no conforming firmware command verifier can
# emit it.
COMMAND_REJECTION_VERDICTS = frozenset(
    {
        "malformed",
        "wrong_device",
        "bad_signature",
        "replayed",
        "capability_mismatch",
        "unknown_action",
        "storage_failure",
    }
)

# firmware-telemetry/v1 constrains ``detail`` to one of four degrees, and "not
# a closed set" does not mean "anything goes". Each code is validated as far as
# its category allows -- no further, and no less:
#
#   closed set    exact membership (below)
#   context-bound interlock rule name, known only from the pinned manifest
#   open          sensor_fault: no vocabulary can anticipate a future driver
#
# The remaining codes are absent on purpose. In particular, firmware currently
# emits brownout details as relay_err_<n>, but merged v1 did not make that
# grammar a receiver rejection rule. Tightening it here would reject payloads
# that v1 previously accepted and therefore requires a new major contract.
CLOSED_FAULT_DETAILS: dict[str, frozenset[str]] = {
    "command_rejected": COMMAND_REJECTION_VERDICTS,
    "ingress_degraded": frozenset(
        {
            "inbound_overflow",
            "subscribe_failed",
            "anchor_persist_failed",
            "mqtt_provision_epoch_failed",
            "provisioning_serial_io_failed",
            "provisioning_serial_overflow",
        }
    ),
    "storage_degraded": frozenset({"buffer_write_failed", "buffer_mount_failed"}),
}

# firmware-commands/v2 adds two verdicts for a command that was verified, fresh
# and authorised: the device's release-owned actuation rate policy refused it,
# or the device was orphaned and refused a close. Each is a refusal and never
# an execution.
COMMAND_REJECTION_VERDICTS_V2 = COMMAND_REJECTION_VERDICTS | {
    "rate_limited",
    "orphaned",
    # firmware-commands/v3: each refusal of the signature suite's verification,
    # never merged into another. A fault at v 1 never carries them.
    "malformed_signature_set",
    "unknown_algorithm",
    "algorithm_not_accepted",
    "missing_required_component",
    "unknown_signer",
}

# firmware-telemetry/v2 lists its closed sets in full for a fault object at
# v 2. ingress_degraded carries liveness_authority_failed there; v1's set is
# left as this runtime has always enforced it.
CLOSED_FAULT_DETAILS_V2: dict[str, frozenset[str]] = {
    "command_rejected": COMMAND_REJECTION_VERDICTS_V2,
    "ingress_degraded": CLOSED_FAULT_DETAILS["ingress_degraded"]
    | {"liveness_authority_failed"},
    # firmware-command-result/v1: the device could not record a command's result.
    # buffer_capability_superseded: it discarded, unpublished, buffered messages
    # signed under a manifest it no longer runs.
    "storage_degraded": CLOSED_FAULT_DETAILS["storage_degraded"]
    | {"command_record_write_failed", "buffer_capability_superseded"},
}

# The fault object's own v decides which closed sets apply. It is inside the
# signed bytes, so only the device chooses it, and no per-device version state
# is kept: a v 1 fault is judged under v1 whatever the device signed before.
# firmware-telemetry/v3: the ten verdicts a device counts instead of signing a
# command_rejected fault each. The four that need a fresh runtime-signed
# command stay per message and are not counted.
COUNTED_COMMAND_VERDICTS = COMMAND_REJECTION_VERDICTS_V2 - {
    "capability_mismatch",
    "unknown_action",
    "orphaned",
    "rate_limited",
}
COUNT_FAULT_CODE = "command_refusals_counted"
COUNT_FAULT_MAX = 2**31 - 1
CLOSED_FAULT_DETAILS_V3: dict[str, frozenset[str]] = {
    COUNT_FAULT_CODE: COUNTED_COMMAND_VERDICTS,
}

CLOSED_FAULT_DETAILS_BY_VERSION: dict[int, dict[str, frozenset[str]]] = {
    1: CLOSED_FAULT_DETAILS,
    2: CLOSED_FAULT_DETAILS_V2,
    3: CLOSED_FAULT_DETAILS_V3,
}
FAULT_FIELDS = frozenset(
    {
        "v",
        "alg",
        "device_id",
        "boot_id",
        "seq",
        "capability_hash",
        "posture",
        "device_uptime_ms",
        "code",
        "subject",
        "detail",
    }
)

# firmware-telemetry/v1: ``subject`` and ``detail`` are fleet-safe tokens
# bounded at 63 characters (the producer's 64-byte buffers include the
# NUL). The receiver enforces the same bound as the producer: accepting a
# shape the firmware could never emit would let a forged-but-unsigned
# field shape through the contract, and would let the two sides disagree
# about what is representable.
FAULT_TOKEN_MAX_LEN = 63
_FLEET_TOKEN_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)


def is_fleet_identifier(value: Any) -> bool:
    """A string of 1 to 48 characters from the fleet alphabet."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= FLEET_IDENTIFIER_MAX_LEN
        and _FLEET_TOKEN_CHARS.issuperset(value)
    )


def is_firmware_device_id(value: Any) -> bool:
    """firmware-telemetry/v2's `device_id`: a fleet identifier other than exactly
    `.` and `..`, which are URL dot-segments."""
    return is_fleet_identifier(value) and value not in (".", "..")


def _require_anchor_device(
    obj: dict[str, Any], anchor_device_id: str, kind: str
) -> None:
    """Refuse *obj* unless its `device_id` is the anchor's and a firmware device id."""
    device_id = _require_str(obj, "device_id", ERR_INVALID_ENVELOPE)
    if device_id != anchor_device_id or not is_firmware_device_id(device_id):
        raise FirmwareVerificationError(
            ERR_UNKNOWN_DEVICE, f"{kind} device_id mismatch"
        )


def is_profile_digest(value: Any) -> bool:
    """``sha256:`` and 64 lowercase hex."""
    return (
        isinstance(value, str)
        and len(value) == 71
        and value.startswith("sha256:")
        and _DIGEST_HEX.issuperset(value[7:])
    )


class FirmwareVerificationError(Exception):
    """A verification failure with a contract error code.

    Failures must be auditable and must never be downgraded to
    low-quality readings.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _check_canonical_numbers(obj: Any, path: str = "$") -> None:
    if isinstance(obj, bool):
        return
    if isinstance(obj, int):
        if abs(obj) > JSON_SAFE_INT_MAX:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"integer outside JSON-safe range at {path}"
            )
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"non-finite number at {path}"
            )
        magnitude = abs(obj)
        if magnitude != 0.0 and not (1e-4 <= magnitude < 1e16):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE,
                f"float outside the cross-language canonical zone at {path}",
            )
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise FirmwareVerificationError(
                    ERR_INVALID_ENVELOPE, f"non-string object key at {path}"
                )
            _check_canonical_numbers(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for index, value in enumerate(obj):
            _check_canonical_numbers(value, f"{path}[{index}]")


def canonical_json_bytes(obj: Any) -> bytes:
    """Canonical JSON bytes of *obj* per the Layer 1 contract.

    Keys sorted at every nesting level, no whitespace, UTF-8, RFC 8259
    escapes, no NaN/Infinity, numbers restricted to the cross-language
    agreement zone.
    """
    _check_canonical_numbers(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _decode_public_key(public_key_b64: str) -> bytes:
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FirmwareVerificationError(ERR_PUBLIC_KEY_MISMATCH, str(exc)) from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != public_key_b64:
        raise FirmwareVerificationError(
            ERR_PUBLIC_KEY_MISMATCH, "public key is not canonical 32-byte base64"
        )
    clause = refused_public_key_clause(raw)
    if clause is not None:
        raise FirmwareVerificationError(
            ERR_PUBLIC_KEY_MISMATCH, f"public key refused: {clause}"
        )
    return raw


def _decode_wire_signature(signature: str) -> bytes:
    if not isinstance(signature, str) or not signature.startswith(SIGNATURE_PREFIX):
        raise FirmwareVerificationError(
            ERR_INVALID_SIGNATURE_FORMAT, "signature must use ed25519:<base64>"
        )
    payload = signature[len(SIGNATURE_PREFIX) :]
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FirmwareVerificationError(ERR_INVALID_SIGNATURE_FORMAT, str(exc)) from exc
    if len(raw) != 64:
        raise FirmwareVerificationError(
            ERR_INVALID_SIGNATURE_FORMAT, "decoded signature must be 64 bytes"
        )
    # Reject non-canonical (malleable) encodings: re-encoding must
    # reproduce the wire payload exactly, including padding.
    if base64.b64encode(raw).decode("ascii") != payload:
        raise FirmwareVerificationError(
            ERR_INVALID_SIGNATURE_FORMAT, "signature base64 is not canonical"
        )
    return raw


def _verify_signature(public_key: bytes, message: bytes, signature: bytes) -> None:
    try:
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:  # pragma: no cover - hard runtime dependency
        raise FirmwareVerificationError(
            ERR_SIGNATURE_FAILED, "cryptography Ed25519 support unavailable"
        ) from exc
    try:
        verifier = admit_public_key(public_key)
    except ValueError as exc:
        raise FirmwareVerificationError(ERR_PUBLIC_KEY_MISMATCH, str(exc)) from exc
    try:
        verifier.verify(signature, message)
    except InvalidSignature as exc:
        raise FirmwareVerificationError(
            ERR_SIGNATURE_FAILED, "signature does not verify"
        ) from exc


def _require_str(obj: dict[str, Any], key: str, code: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise FirmwareVerificationError(code, f"missing or invalid {key}")
    return value


def _require_int(obj: dict[str, Any], key: str, code: str) -> int:
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FirmwareVerificationError(code, f"missing or invalid {key}")
    if value > JSON_SAFE_INT_MAX:
        raise FirmwareVerificationError(code, f"{key} outside JSON-safe range")
    return value


def _require_list(obj: dict[str, Any], key: str, code: str) -> list[Any]:
    value = obj.get(key)
    if not isinstance(value, list):
        raise FirmwareVerificationError(code, f"missing or invalid {key}")
    return value


def _validate_transport_list(manifest: dict[str, Any]) -> None:
    transports = _require_list(manifest, "transports", ERR_INVALID_ENVELOPE)
    if not transports:
        raise FirmwareVerificationError(
            ERR_INVALID_ENVELOPE, "transports cannot be empty"
        )
    for transport in transports:
        if not isinstance(transport, str) or transport not in SUPPORTED_TRANSPORTS:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"unsupported transport {transport!r}"
            )


def _validate_manifest_actions(manifest: dict[str, Any]) -> None:
    actions = _require_list(manifest, "actions", ERR_INVALID_ENVELOPE)
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"action {index} is not an object"
            )
        if set(action) != _ACTION_FIELDS:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"action {index} has unexpected fields"
            )
        name = _require_str(action, "action", ERR_INVALID_ENVELOPE)
        if name not in SUPPORTED_FIRMWARE_ACTIONS:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"unsupported firmware action {name!r}"
            )
        _require_str(action, "channel", ERR_INVALID_ENVELOPE)
        authority = _require_str(action, "authority", ERR_INVALID_ENVELOPE)
        if authority not in SUPPORTED_ACTION_AUTHORITIES:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE,
                f"action {name!r} has unsupported authority {authority!r}",
            )


def manifest_channel_map(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return a normalized channel map from a verified manifest shape.

    The result is the runtime's durable contract for what the firmware
    device is allowed to report. Telemetry readings must match by
    channel, sensor_type, and unit; quality must meet the manifest's
    floor when one is declared.
    """
    channels = _require_list(manifest, "channels", ERR_INVALID_ENVELOPE)
    if not channels:
        raise FirmwareVerificationError(ERR_NO_CHANNELS, "channels cannot be empty")

    out: dict[str, dict[str, Any]] = {}
    allowed_keys = {
        "channel",
        "sensor_type",
        "unit",
        "protocol",
        "source",
        "quality_floor",
    }
    for index, channel in enumerate(channels):
        if not isinstance(channel, dict):
            raise FirmwareVerificationError(
                ERR_UNSUPPORTED_CHANNEL, f"channel {index} is not an object"
            )
        if set(channel) - {"controller_profile"} != allowed_keys:
            raise FirmwareVerificationError(
                ERR_UNSUPPORTED_CHANNEL, f"channel {index} has unexpected fields"
            )
        name = _require_str(channel, "channel", ERR_UNSUPPORTED_CHANNEL)
        if name in out:
            raise FirmwareVerificationError(
                ERR_UNSUPPORTED_CHANNEL, f"duplicate channel {name!r}"
            )
        sensor_type = _require_str(channel, "sensor_type", ERR_INVALID_READING)
        unit = _require_str(channel, "unit", ERR_INVALID_READING)
        protocol = _require_str(channel, "protocol", ERR_UNSUPPORTED_CHANNEL)
        if protocol not in SUPPORTED_CHANNEL_PROTOCOLS:
            raise FirmwareVerificationError(
                ERR_UNSUPPORTED_CHANNEL, f"unsupported protocol {protocol!r}"
            )
        source = _require_str(channel, "source", ERR_UNSUPPORTED_CHANNEL)
        quality_floor = channel.get("quality_floor")
        if (
            isinstance(quality_floor, bool)
            or not isinstance(quality_floor, (int, float))
            or not math.isfinite(float(quality_floor))
            or not (0.0 <= float(quality_floor) <= 1.0)
        ):
            raise FirmwareVerificationError(
                ERR_INVALID_READING, f"invalid quality_floor for channel {name!r}"
            )
        entry: dict[str, Any] = {
            "sensor_type": sensor_type,
            "unit": unit,
            "protocol": protocol,
            "source": source,
            "quality_floor": float(quality_floor),
        }
        profile = _validate_channel_profile(name, channel)
        if profile is not None:
            entry["controller_profile"] = profile
        out[name] = entry
    _validate_one_profile_per_id(out)
    return out


def _validate_channel_profile(
    name: str, channel: Mapping[str, Any]
) -> dict[str, Any] | None:
    """firmware-telemetry/v2's per-channel Controller Profiles rules."""
    bridged = channel["source"] == BRIDGED_SOURCE
    if bridged and "controller_profile" not in channel:
        raise FirmwareVerificationError(
            ERR_CONTROLLER_PROFILE_MISSING,
            f"bridged channel {name!r} names no controller profile",
        )
    if not bridged and "controller_profile" in channel:
        raise FirmwareVerificationError(
            ERR_CONTROLLER_PROFILE_UNEXPECTED,
            f"channel {name!r} is not bridged and names a controller profile",
        )
    profile: dict[str, Any] | None = None
    if bridged:
        profile = _validate_profile_binding(name, channel["controller_profile"])
        if channel["protocol"] != BRIDGED_PROTOCOL:
            raise FirmwareVerificationError(
                ERR_INVALID_CONTROLLER_PROFILE,
                f"bridged channel {name!r} is not on {BRIDGED_PROTOCOL}",
            )
    alarm_type = channel["sensor_type"] == ALARM_WORD_SENSOR_TYPE
    alarm_unit = channel["unit"] == ALARM_WORD_UNIT
    if (alarm_type or alarm_unit) and not (bridged and alarm_type and alarm_unit):
        raise FirmwareVerificationError(
            ERR_INVALID_ALARM_CHANNEL,
            f"channel {name!r} declares {ALARM_WORD_SENSOR_TYPE} or "
            f"{ALARM_WORD_UNIT} without being a bridged alarm word",
        )
    return profile


def _validate_profile_binding(name: str, profile: Any) -> dict[str, Any]:
    def refuse(why: str) -> FirmwareVerificationError:
        return FirmwareVerificationError(
            ERR_INVALID_CONTROLLER_PROFILE,
            f"channel {name!r} controller_profile {why}",
        )

    if not isinstance(profile, dict) or set(profile) != _CONTROLLER_PROFILE_FIELDS:
        raise refuse("is not an object with exactly its five fields")
    if not is_fleet_identifier(profile["id"]):
        raise refuse("id is not a fleet identifier")
    if not is_profile_digest(profile["digest"]):
        raise refuse("digest is not sha256: and 64 lowercase hex")
    if not is_fleet_identifier(profile["profile_channel"]):
        raise refuse("profile_channel is not a fleet identifier")
    qualification = profile["qualification"]
    record = profile["record"]
    if qualification == "unqualified":
        if record is not None:
            raise refuse("is unqualified and names a record")
    elif qualification == "qualified":
        if not _is_record_path(record):
            raise refuse("is qualified without a valid record path")
    else:
        raise refuse("qualification is neither qualified nor unqualified")
    return {
        "id": profile["id"],
        "digest": profile["digest"],
        "profile_channel": profile["profile_channel"],
        "qualification": qualification,
        "record": record,
    }


def _is_record_path(record: Any) -> bool:
    return (
        isinstance(record, str)
        and 1 <= len(record) <= _RECORD_MAX_LEN
        and _RECORD_CHARS.issuperset(record)
        and not record.startswith("/")
        and not record.endswith("/")
        and "//" not in record
        and ".." not in record
    )


def _validate_one_profile_per_id(channels: Mapping[str, Mapping[str, Any]]) -> None:
    """One id names one digest, qualification and record, and one digest one id."""
    by_id: dict[str, tuple[Any, Any, Any]] = {}
    by_digest: dict[str, str] = {}
    for name, channel in channels.items():
        profile = channel.get("controller_profile")
        if profile is None:
            continue
        held = (profile["digest"], profile["qualification"], profile["record"])
        if by_id.setdefault(profile["id"], held) != held:
            raise FirmwareVerificationError(
                ERR_INVALID_CONTROLLER_PROFILE,
                f"channel {name!r} names profile {profile['id']!r} with another "
                "digest, qualification or record",
            )
        if by_digest.setdefault(profile["digest"], profile["id"]) != profile["id"]:
            raise FirmwareVerificationError(
                ERR_INVALID_CONTROLLER_PROFILE,
                f"channel {name!r} names digest {profile['digest']} under a "
                "second profile id",
            )


def _is_version_one(value: Any) -> bool:
    """Exactly the integer 1: `True == 1` and `1.0 == 1` in Python, not on the wire."""
    return type(value) is int and value == 1


def is_liveness_nonce(value: Any) -> bool:
    """Exactly 32 lowercase hexadecimal characters."""
    return (
        type(value) is str and len(value) == 32 and all(c in _DIGEST_HEX for c in value)
    )


def _envelope_version(envelope: dict[str, Any]) -> tuple[int, str | None]:
    """The envelope's `v` and its `liveness_nonce`, under that version's grammar."""
    version = envelope.get("v")
    if type(version) is not int or version not in (1, 2):
        raise FirmwareVerificationError(ERR_UNSUPPORTED_VERSION, repr(version)[:64])
    if version == 1:
        if "liveness_nonce" in envelope:
            raise FirmwareVerificationError(ERR_LIVENESS_NONCE_AT_V1)
        return 1, None
    if "liveness_nonce" not in envelope:
        raise FirmwareVerificationError(ERR_LIVENESS_NONCE_MISSING)
    nonce = envelope["liveness_nonce"]
    if nonce is not None and not is_liveness_nonce(nonce):
        raise FirmwareVerificationError(ERR_INVALID_LIVENESS_NONCE)
    extra = set(envelope) - ENVELOPE_V2_FIELDS
    if extra:
        raise FirmwareVerificationError(
            ERR_UNEXPECTED_FIELD, ", ".join(sorted(extra))[:128]
        )
    return 2, nonce


def _validate_manifest_interlocks(manifest: dict[str, Any]) -> None:
    interlocks = _require_list(manifest, "interlocks", ERR_INVALID_ENVELOPE)
    for index, interlock in enumerate(interlocks):
        if not isinstance(interlock, dict) or set(interlock) != _INTERLOCK_FIELDS:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE,
                f"interlock {index} is not an object with exactly "
                "name, channel and action",
            )
        for field_name in sorted(_INTERLOCK_FIELDS):
            _require_str(interlock, field_name, ERR_INVALID_ENVELOPE)


def _validate_manifest_fields(manifest: dict[str, Any]) -> None:
    keys = set(manifest)
    missing = MANIFEST_REQUIRED_FIELDS - keys
    unknown = keys - MANIFEST_REQUIRED_FIELDS - MANIFEST_OPTIONAL_FIELDS
    if missing or unknown:
        raise FirmwareVerificationError(
            ERR_INVALID_ENVELOPE,
            f"manifest fields: missing {sorted(missing)}, unknown {sorted(unknown)}",
        )
    for flag in ("secure_boot_enabled", "flash_encryption_enabled"):
        if not isinstance(manifest[flag], bool):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"{flag} must be a boolean"
            )
    if "deployment_maintenance_limit_ms" in manifest:
        limit = manifest["deployment_maintenance_limit_ms"]
        if type(limit) is not int or limit < 1:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE,
                "deployment_maintenance_limit_ms must be a positive integer",
            )
    _validate_declarations(manifest)


def _validate_declarations(manifest: dict[str, Any]) -> None:
    # Compared whole: never by prefix, length, NUL, trimming, case or
    # normalization, any of which would admit a value the contract defines
    # nothing for. Applied to fresh and stored manifests alike.
    if RUNTIME_KEY_DOMAINS_FIELD in manifest and not declares_signing_domains(manifest):
        raise FirmwareVerificationError(
            ERR_INVALID_RUNTIME_KEY_DOMAINS,
            f"{RUNTIME_KEY_DOMAINS_FIELD} must be the string "
            f"{RUNTIME_KEY_DOMAINS_VALUES[0]!r} or {RUNTIME_KEY_DOMAINS_VALUES[1]!r}",
        )
    # The same whole-value comparison, for the same reason.
    if COMMAND_RESULTS_FIELD in manifest and not (
        type(manifest[COMMAND_RESULTS_FIELD]) is str
        and manifest[COMMAND_RESULTS_FIELD] == COMMAND_RESULTS_VALUE
    ):
        raise FirmwareVerificationError(
            ERR_INVALID_COMMAND_RESULTS,
            f"{COMMAND_RESULTS_FIELD} must be the string {COMMAND_RESULTS_VALUE!r}",
        )


def derive_device_mode(
    channels: Mapping[str, Mapping[str, Any]], actions: list[Any]
) -> str:
    """The device_mode firmware-telemetry/v2 says a manifest's arrays determine."""
    roles = {
        "bridged" if channel["source"] == "foreign_device" else "metering"
        for channel in channels.values()
    }
    if actions:
        roles.add("actions")
    if len(roles) > 1:
        return "mixed"
    if roles == {"metering"}:
        return "sensor_node"
    if roles == {"bridged"}:
        return "bridge_node"
    return "actuator_node"


def _validate_manifest_contract(manifest: dict[str, Any]) -> None:
    _validate_manifest_fields(manifest)
    _require_str(manifest, "firmware_version", ERR_INVALID_ENVELOPE)
    _require_str(manifest, "board_profile", ERR_INVALID_ENVELOPE)
    _require_str(manifest, "key_storage", ERR_INVALID_ENVELOPE)
    _validate_transport_list(manifest)
    channels = manifest_channel_map(manifest)
    _validate_manifest_actions(manifest)
    _validate_manifest_interlocks(manifest)
    _validate_device_mode(manifest, channels)


def validate_manifest_policy(manifest: Any) -> None:
    """Apply the device-mode rules to a manifest already verified and stored.

    An anchor registered before these rules may hold a manifest they refuse;
    its evidence is refused and it is not promoted until it is re-registered.
    """
    if not isinstance(manifest, dict):
        raise FirmwareVerificationError(
            ERR_INVALID_ENVELOPE, "stored manifest is not an object"
        )
    channels = manifest_channel_map(manifest)
    actions = manifest.get("actions")
    if not isinstance(actions, list):
        raise FirmwareVerificationError(
            ERR_INVALID_ENVELOPE, "stored manifest has no actions list"
        )
    _validate_device_mode(manifest, channels)
    _validate_declarations(manifest)


def _validate_device_mode(
    manifest: dict[str, Any], channels: Mapping[str, Mapping[str, Any]]
) -> None:
    mode = manifest.get("device_mode")
    if not isinstance(mode, str) or mode not in DEVICE_MODES:
        raise FirmwareVerificationError(
            ERR_INVALID_DEVICE_MODE, "device_mode is not a defined mode"
        )
    expected = derive_device_mode(channels, manifest["actions"])
    if mode != expected:
        raise FirmwareVerificationError(
            ERR_INVALID_DEVICE_MODE,
            f"device_mode {mode!r} disagrees with the arrays, which make it {expected!r}",
        )


def verify_manifest_message(
    message: dict[str, Any],
    *,
    anchor_device_id: str,
    anchor_public_key_b64: str,
) -> str:
    """Verify a signed capability-manifest message against a
    provisioning anchor and return its canonical ``sha256:<hex>`` hash.

    Rejects (fail closed) on device-id or public-key mismatch with the
    anchor, hash mismatch, signature failure, unsupported algorithm, or
    a posture whose boolean security fields disagree.
    """
    if not isinstance(message, dict) or not isinstance(message.get("manifest"), dict):
        raise FirmwareVerificationError(ERR_INVALID_ENVELOPE, "missing manifest object")
    manifest: dict[str, Any] = message["manifest"]

    if not _is_version_one(manifest.get("v")):
        raise FirmwareVerificationError(
            ERR_INVALID_ENVELOPE, "unsupported manifest version"
        )
    if manifest.get("alg") != SUPPORTED_ALG:
        raise FirmwareVerificationError(ERR_UNSUPPORTED_ALG, str(manifest.get("alg")))
    _require_anchor_device(manifest, anchor_device_id, "manifest")
    if (
        _require_str(manifest, "public_key_b64", ERR_PUBLIC_KEY_MISMATCH)
        != anchor_public_key_b64
    ):
        raise FirmwareVerificationError(
            ERR_PUBLIC_KEY_MISMATCH, "manifest public key does not match anchor"
        )

    posture = _require_str(manifest, "posture", ERR_INVALID_POSTURE)
    if posture not in POSTURES:
        raise FirmwareVerificationError(ERR_INVALID_POSTURE, posture)
    if posture in PRODUCTION_POSTURES:
        if not (
            manifest.get("secure_boot_enabled") is True
            and manifest.get("flash_encryption_enabled") is True
        ):
            raise FirmwareVerificationError(
                ERR_INVALID_POSTURE,
                "production posture claimed without secure boot + flash encryption",
            )
    _validate_manifest_contract(manifest)

    canonical = canonical_json_bytes(manifest)
    manifest_hash = "sha256:" + hashlib.sha256(canonical).hexdigest()
    claimed_hash = message.get("manifest_hash")
    if claimed_hash != manifest_hash:
        raise FirmwareVerificationError(
            ERR_CAPABILITY_HASH_MISMATCH, "manifest_hash mismatch"
        )

    public_key = _decode_public_key(anchor_public_key_b64)
    signature = _decode_wire_signature(str(message.get("signature", "")))
    _verify_signature(public_key, canonical, signature)
    return manifest_hash


@dataclass
class TelemetryVerification:
    """Outcome of one telemetry-message verification."""

    grade: str
    device_id: str
    boot_id: int = 0
    seq: int = 0
    posture: str = ""
    capability_hash: str = ""
    device_uptime_ms: int = 0
    is_heartbeat: bool = False
    readings: list[dict[str, Any]] = field(default_factory=list)
    error_code: str = ""
    error_detail: str = ""
    version: int = 0
    liveness_nonce: str | None = None
    # Sensor ids of the channels the accepted manifest declares unbridged: the
    # only ones delivered to safety evaluation (safety-profile/v2).
    evaluable_sensor_ids: frozenset[str] = frozenset()
    # When this runtime began signing the liveness message the readings name, on
    # the signing clock; None when they have no age bound (firmware-telemetry/v2).
    signing_start_ns: int | None = None

    @property
    def accepted(self) -> bool:
        return self.grade in (GRADE_ATTESTED, GRADE_ATTESTED_DEV)


@dataclass
class FirmwareFaultVerification:
    """Outcome of one signed firmware fault-event verification."""

    grade: str
    device_id: str
    boot_id: int = 0
    seq: int = 0
    posture: str = ""
    device_uptime_ms: int = 0
    code: str = ""
    subject: str = ""
    detail: str = ""
    version: int = 0
    error_code: str = ""
    error_detail: str = ""

    @property
    def accepted(self) -> bool:
        return self.grade in (GRADE_ATTESTED, GRADE_ATTESTED_DEV)


def _validate_reading(
    reading: Any,
    index: int,
    accepted_channels: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    if not isinstance(reading, dict):
        raise FirmwareVerificationError(
            ERR_INVALID_READING, f"reading {index} is not an object"
        )
    allowed_keys = {"channel", "sensor_type", "unit", "value", "quality"}
    if set(reading.keys()) != allowed_keys:
        raise FirmwareVerificationError(
            ERR_INVALID_READING, f"reading {index} has unexpected fields"
        )
    channel = _require_str(reading, "channel", ERR_UNSUPPORTED_CHANNEL)
    sensor_type = _require_str(reading, "sensor_type", ERR_INVALID_READING)
    unit = _require_str(reading, "unit", ERR_INVALID_READING)
    value = reading.get("value")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FirmwareVerificationError(
            ERR_INVALID_READING, f"reading {index} value not numeric"
        )
    if not math.isfinite(float(value)):
        raise FirmwareVerificationError(
            ERR_INVALID_READING, f"reading {index} value not finite"
        )
    quality = reading.get("quality")
    if isinstance(quality, bool) or not isinstance(quality, (int, float)):
        raise FirmwareVerificationError(
            ERR_INVALID_READING, f"reading {index} quality invalid"
        )
    if not (0.0 <= float(quality) <= 1.0):
        raise FirmwareVerificationError(
            ERR_INVALID_READING, f"reading {index} quality out of range"
        )
    if accepted_channels is not None:
        expected = accepted_channels.get(channel)
        if expected is None:
            raise FirmwareVerificationError(
                ERR_UNSUPPORTED_CHANNEL,
                f"reading {index} channel {channel!r} is not in the accepted manifest",
            )
        if sensor_type != expected.get("sensor_type") or unit != expected.get("unit"):
            raise FirmwareVerificationError(
                ERR_INVALID_READING,
                f"reading {index} does not match the accepted manifest channel",
            )
        # Quality describes a measurement, so an alarm word is not held to the
        # floor (firmware-telemetry/v2 Controller Profiles).
        quality_floor = expected.get("quality_floor")
        if (
            quality_floor is not None
            and expected.get("sensor_type") != ALARM_WORD_SENSOR_TYPE
            and float(quality) < float(quality_floor)
        ):
            raise FirmwareVerificationError(
                ERR_INVALID_READING,
                f"reading {index} quality below manifest floor",
            )
    return {
        "channel": channel,
        "sensor_type": sensor_type,
        "unit": unit,
        "value": float(value),
        "quality": float(quality),
    }


def verify_telemetry_message(
    message: dict[str, Any],
    *,
    anchor_device_id: str,
    anchor_public_key_b64: str,
    anchor_posture: str,
    accepted_manifest_hash: str,
    last_boot_id: int,
    last_seq: int,
    last_uptime_ms: int | None,
    approved: bool = True,
    revoked: bool = False,
    accepted_channels: Mapping[str, Mapping[str, Any]] | None = None,
) -> TelemetryVerification:
    """Verify one signed telemetry message per the contract's consumer
    flow. Never raises for contract violations: returns a ``rejected``
    verification carrying the error code, so the caller can raise a
    fault event and record the rejection without exceptions steering
    control flow on the hot path.
    """

    def rejected(code: str, detail: str = "") -> TelemetryVerification:
        return TelemetryVerification(
            grade=GRADE_REJECTED,
            device_id=anchor_device_id,
            error_code=code,
            error_detail=detail,
        )

    try:
        if revoked:
            raise FirmwareVerificationError(ERR_DEVICE_REVOKED)
        if not approved:
            raise FirmwareVerificationError(ERR_DEVICE_NOT_APPROVED)
        if payload_family(message) != "envelope" or not isinstance(
            message["envelope"], dict
        ):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE,
                "not exactly an envelope object and its signature",
            )
        envelope: dict[str, Any] = message["envelope"]

        # v1's consumer flow: alg, the capability hash and the signature come
        # before any field is validated, so a v 2 envelope's nonce, posture and
        # readings are judged only once the anchored key has signed them.
        if envelope.get("alg") != SUPPORTED_ALG:
            raise FirmwareVerificationError(
                ERR_UNSUPPORTED_ALG, str(envelope.get("alg"))
            )
        _require_anchor_device(envelope, anchor_device_id, "envelope")

        capability_hash = _require_str(
            envelope, "capability_hash", ERR_CAPABILITY_HASH_MISMATCH
        )
        if capability_hash != accepted_manifest_hash:
            # Capability drift: the device is treated as unapproved
            # until an operator explicitly re-approves it.
            raise FirmwareVerificationError(
                ERR_CAPABILITY_HASH_MISMATCH,
                "capability hash does not match pinned manifest",
            )

        # Signature over the canonical envelope bytes, against the
        # anchored key only — never a key carried in the message.
        canonical = canonical_json_bytes(envelope)
        public_key = _decode_public_key(anchor_public_key_b64)
        signature = _decode_wire_signature(str(message.get("signature", "")))
        _verify_signature(public_key, canonical, signature)

        # The sixth step, whose version checks come first (firmware-telemetry/v2).
        version, liveness_nonce = _envelope_version(envelope)

        posture = _require_str(envelope, "posture", ERR_INVALID_POSTURE)
        if posture not in POSTURES:
            raise FirmwareVerificationError(ERR_INVALID_POSTURE, posture)
        if posture != anchor_posture:
            # A device must not upgrade (or change) its own grade by
            # claiming a posture other than the provisioned one.
            raise FirmwareVerificationError(
                ERR_INVALID_POSTURE, "posture does not match provisioning anchor"
            )

        boot_id = _require_int(envelope, "boot_id", ERR_INVALID_ENVELOPE)
        seq = _require_int(envelope, "seq", ERR_INVALID_ENVELOPE)
        uptime = _require_int(envelope, "device_uptime_ms", ERR_INVALID_ENVELOPE)
        if "emitted_at_ms" not in envelope:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "missing emitted_at_ms"
            )
        emitted = envelope["emitted_at_ms"]
        if emitted is not None and (
            isinstance(emitted, bool) or not isinstance(emitted, int)
        ):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "invalid emitted_at_ms"
            )

        readings_raw = envelope.get("readings")
        if not isinstance(readings_raw, list):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "readings must be an array"
            )
        readings = [
            _validate_reading(r, i, accepted_channels)
            for i, r in enumerate(readings_raw)
        ]

        # Freshness after signature: a rejected counter on a validly
        # signed envelope is a replay signal worth recording as such.
        if boot_id < last_boot_id:
            raise FirmwareVerificationError(
                ERR_BOOT_ROLLBACK, f"boot_id {boot_id} < {last_boot_id}"
            )
        if seq <= last_seq:
            raise FirmwareVerificationError(
                ERR_SEQUENCE_REPLAY, f"seq {seq} <= {last_seq}"
            )
        if (
            boot_id == last_boot_id
            and last_uptime_ms is not None
            and uptime < last_uptime_ms
        ):
            raise FirmwareVerificationError(
                ERR_UPTIME_REGRESSION,
                f"device_uptime_ms {uptime} < {last_uptime_ms} within boot {boot_id}",
            )

        grade = GRADE_ATTESTED if posture in PRODUCTION_POSTURES else GRADE_ATTESTED_DEV
        return TelemetryVerification(
            grade=grade,
            device_id=anchor_device_id,
            boot_id=boot_id,
            seq=seq,
            posture=posture,
            capability_hash=capability_hash,
            device_uptime_ms=uptime,
            is_heartbeat=len(readings) == 0,
            readings=readings,
            version=version,
            liveness_nonce=liveness_nonce,
        )
    except FirmwareVerificationError as exc:
        return rejected(exc.code, exc.detail)


def verify_fault_message(
    message: dict[str, Any],
    *,
    anchor_device_id: str,
    anchor_public_key_b64: str,
    anchor_posture: str,
    accepted_manifest_hash: str,
    last_boot_id: int,
    last_seq: int,
    last_uptime_ms: int | None,
    approved: bool = True,
    revoked: bool = False,
) -> FirmwareFaultVerification:
    """Verify one signed firmware fault event.

    Fault events share the telemetry freshness stream and signature
    contract but never become ``SensorReading`` objects. They are
    evidence about a device-side refusal, suspension, or backstop.
    """

    def rejected(code: str, detail: str = "") -> FirmwareFaultVerification:
        return FirmwareFaultVerification(
            grade=GRADE_REJECTED,
            device_id=anchor_device_id,
            error_code=code,
            error_detail=detail,
        )

    try:
        if revoked:
            raise FirmwareVerificationError(ERR_DEVICE_REVOKED)
        if not approved:
            raise FirmwareVerificationError(ERR_DEVICE_NOT_APPROVED)
        if payload_family(message) != "fault" or not isinstance(message["fault"], dict):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "not exactly a fault object and its signature"
            )
        fault: dict[str, Any] = message["fault"]

        fault_version = fault.get("v")
        if (
            type(fault_version) is not int
            or fault_version not in CLOSED_FAULT_DETAILS_BY_VERSION
        ):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "unsupported fault version"
            )
        # A fault at v 3, and only there, carries `count`.
        if set(fault) != FAULT_FIELDS | ({"count"} if fault_version == 3 else set()):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "fault object has unexpected fields"
            )
        if fault.get("alg") != SUPPORTED_ALG:
            raise FirmwareVerificationError(ERR_UNSUPPORTED_ALG, str(fault.get("alg")))
        _require_anchor_device(fault, anchor_device_id, "fault")

        capability_hash = _require_str(
            fault, "capability_hash", ERR_CAPABILITY_HASH_MISMATCH
        )
        if capability_hash != accepted_manifest_hash:
            raise FirmwareVerificationError(
                ERR_CAPABILITY_HASH_MISMATCH,
                "capability hash does not match pinned manifest",
            )

        posture = _require_str(fault, "posture", ERR_INVALID_POSTURE)
        if posture not in POSTURES:
            raise FirmwareVerificationError(ERR_INVALID_POSTURE, posture)
        if posture != anchor_posture:
            raise FirmwareVerificationError(
                ERR_INVALID_POSTURE, "posture does not match provisioning anchor"
            )

        boot_id = _require_int(fault, "boot_id", ERR_INVALID_ENVELOPE)
        seq = _require_int(fault, "seq", ERR_INVALID_ENVELOPE)
        uptime = _require_int(fault, "device_uptime_ms", ERR_INVALID_ENVELOPE)
        code = _require_str(fault, "code", ERR_INVALID_ENVELOPE)
        if code not in FIRMWARE_FAULT_CODES:
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, f"unsupported fault code {code!r}"
            )
        if (fault_version == 3) != (code == COUNT_FAULT_CODE):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "unsupported fault version for its code"
            )
        subject = fault.get("subject")
        detail = fault.get("detail")
        if not isinstance(subject, str) or not isinstance(detail, str):
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE, "fault subject and detail must be strings"
            )
        for _name, _token in (("subject", subject), ("detail", detail)):
            if len(_token) > FAULT_TOKEN_MAX_LEN:
                raise FirmwareVerificationError(
                    ERR_INVALID_ENVELOPE,
                    f"fault {_name} exceeds {FAULT_TOKEN_MAX_LEN} characters",
                )
            if not _FLEET_TOKEN_CHARS.issuperset(_token):
                raise FirmwareVerificationError(
                    ERR_INVALID_ENVELOPE,
                    f"fault {_name} leaves the fleet-safe token alphabet",
                )
        closed_details = CLOSED_FAULT_DETAILS_BY_VERSION[fault_version].get(code)
        if closed_details is not None and detail not in closed_details:
            # Empty is rejected here too: a closed-vocabulary code carries the
            # condition, and a blank one names nothing a consumer can act on.
            raise FirmwareVerificationError(
                ERR_INVALID_ENVELOPE,
                f"unsupported {code} detail {detail!r}",
            )
        if fault_version == 3:
            count = fault["count"]
            if type(count) is not int or not 1 <= count <= COUNT_FAULT_MAX:
                raise FirmwareVerificationError(
                    ERR_INVALID_ENVELOPE,
                    f"invalid fault count: not an integer from 1 to {COUNT_FAULT_MAX}",
                )
        canonical = canonical_json_bytes(fault)
        public_key = _decode_public_key(anchor_public_key_b64)
        signature = _decode_wire_signature(str(message.get("signature", "")))
        _verify_signature(public_key, canonical, signature)

        if boot_id < last_boot_id:
            raise FirmwareVerificationError(
                ERR_BOOT_ROLLBACK, f"boot_id {boot_id} < {last_boot_id}"
            )
        if seq <= last_seq:
            raise FirmwareVerificationError(
                ERR_SEQUENCE_REPLAY, f"seq {seq} <= {last_seq}"
            )
        if (
            boot_id == last_boot_id
            and last_uptime_ms is not None
            and uptime < last_uptime_ms
        ):
            raise FirmwareVerificationError(
                ERR_UPTIME_REGRESSION,
                f"device_uptime_ms {uptime} < {last_uptime_ms} within boot {boot_id}",
            )

        grade = GRADE_ATTESTED if posture in PRODUCTION_POSTURES else GRADE_ATTESTED_DEV
        return FirmwareFaultVerification(
            grade=grade,
            device_id=anchor_device_id,
            boot_id=boot_id,
            seq=seq,
            posture=posture,
            device_uptime_ms=uptime,
            code=code,
            subject=subject,
            detail=detail,
            version=fault_version,
        )
    except FirmwareVerificationError as exc:
        return rejected(exc.code, exc.detail)
