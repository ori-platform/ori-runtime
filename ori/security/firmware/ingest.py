# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Ingestion gate for device-signed firmware telemetry.

Binds the pure verification core (:mod:`ori.security.firmware.telemetry`)
to the state store's device registry, and converts accepted envelopes
into :class:`~ori.network.events.SensorReading` objects.

Trust boundary rules enforced here:

* A failed verification never becomes a ``SensorReading`` — the result
  carries the contract error code for fault handling and audit.
* The freshness high-water mark advances through the store's guarded
  UPDATE; if a concurrent writer got there first, the message is
  reported as ``sequence_replay`` even though its signature verified.
* The advance is bound to the anchor the message was verified against.
  If a promotion, rotation or re-registration moved the anchor in
  between, the message is verified again against the anchor now held.
* Heartbeat envelopes advance freshness and liveness but produce no
  readings and must never reach reasoning or actions.
* The device claims order and origin; the runtime claims time. Reading
  timestamps are the trusted receipt time, never a measurement time the
  device does not report, and the device's advisory ``emitted_at_ms`` and
  uptime ride along in metadata, clearly labelled. How long ago the reading
  was polled is bounded only by the reading-age tracker, at use.
* A bridged reading carries the controller profile the manifest it was
  accepted under names, qualification included. A bridged measurement outside
  its usable document's range is a producer defect and is not used. An alarm
  word never becomes a ``SensorReading``: it is a bitmask, not a quantity, and
  goes to the alarm tracker as a snapshot of its poll.
* A bridged channel is never named evaluable, so its readings are withheld from
  safety evaluation whatever a zone binds and whatever its profile attests.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Callable, TypeVar

from ori.hal.producer_paths import ARRIVAL_CLOCK, producer_time_for
from ori.network.events import SensorReading
from ori.security.firmware.controller_profiles import (
    ControllerAlarmTracker,
    ControllerProfileLibrary,
    interpret_alarm_word,
    measurement_in_range,
)
from ori.security.firmware.reading_age import ReadingAgeTracker
from ori.security.firmware.signing_domains import declares_signing_domains
from ori.security.firmware.telemetry import (
    ALARM_WORD_SENSOR_TYPE,
    BRIDGED_SOURCE,
    ERR_BOOT_ROLLBACK,
    ERR_DEVICE_NOT_APPROVED,
    ERR_DEVICE_REVOKED,
    ERR_KEY_CHANGE_REQUIRES_REPROVISIONING,
    ERR_KEY_EPOCH_REUSED,
    ERR_SAME_KEY_NOT_A_ROTATION,
    ERR_SEQUENCE_REPLAY,
    ERR_UNKNOWN_DEVICE,
    ERR_UPTIME_REGRESSION,
    GRADE_REJECTED,
    MANIFEST_POLICY_REVISION,
    FirmwareFaultVerification,
    FirmwareVerificationError,
    TelemetryVerification,
    canonical_json_bytes,
    manifest_channel_map,
    validate_manifest_policy,
    verify_fault_message,
    verify_manifest_message,
    verify_telemetry_message,
)
from ori.state.store import FIRMWARE_ANCHOR_COLUMNS

logger = logging.getLogger(__name__)


def _warn_if_undeclared(device_id: str, manifest: Any, *, active: bool) -> None:
    """Say so when an undeclared manifest is stored, or becomes the one in force.

    A stored candidate changes nothing until it is promoted, so it is reported
    as what promoting it would do; the active manifest is reported as what is.
    """
    if declares_signing_domains(manifest):
        return
    if active:
        logger.warning(
            "firmware device %r: the active manifest does not declare "
            "runtime_key_domains; no command or liveness is signed for it and its "
            "runtime_commanded actions are unavailable",
            device_id,
        )
    else:
        logger.warning(
            "firmware device %r: a candidate manifest awaiting promotion does not "
            "declare runtime_key_domains; once promoted, no command or liveness "
            "is signed for it",
            device_id,
        )


__all__ = ["FirmwareTelemetryGate"]

ERR_ANCHOR_MISSING = "anchor_missing"
# Verifies against the current anchor, but the anchor moved under every advance.
ERR_ANCHOR_UNSTABLE = "anchor_unstable"

# Advances one message may lose to an anchor moving under it.
_MAX_LOST_ADVANCES = 3

_V = TypeVar("_V", TelemetryVerification, FirmwareFaultVerification)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _activation_id(row: dict[str, Any]) -> int:
    """The row's activation; -1 never matches an active anchor's."""
    value = row.get("activation_id")
    return value if isinstance(value, int) else -1


class FirmwareTelemetryGate:
    """Registry-backed verification of firmware telemetry messages."""

    def __init__(
        self,
        store: Any,
        *,
        profiles: ControllerProfileLibrary | None = None,
        alarms: ControllerAlarmTracker | None = None,
        reading_age: ReadingAgeTracker | None = None,
    ) -> None:
        self._store = store
        self._manifest_policy: dict[tuple[str, str, str], tuple[str, str] | None] = {}
        self.profiles = profiles if profiles is not None else ControllerProfileLibrary()
        self.alarms = alarms if alarms is not None else ControllerAlarmTracker()
        # Without a liveness table nothing matches, so every reading is unbounded.
        self.reading_age = (
            reading_age if reading_age is not None else ReadingAgeTracker(None)
        )

    def _stored_manifest_refusal(
        self, device_id: str, capability_hash: str, manifest: Any
    ) -> tuple[str, str] | None:
        """Why a stored manifest fails the current manifest rules, if it does.

        Decided once per anchor and rule revision: the manifest is pinned by the
        capability hash, so the answer cannot change while both stay the same.
        """
        key = (device_id, capability_hash, MANIFEST_POLICY_REVISION)
        if key in self._manifest_policy:
            return self._manifest_policy[key]
        refusal: tuple[str, str] | None = None
        try:
            validate_manifest_policy(manifest)
        except FirmwareVerificationError as exc:
            refusal = (
                exc.code,
                f"stored manifest fails {MANIFEST_POLICY_REVISION}: {exc.detail}; "
                "re-register the device",
            )
        self._manifest_policy[key] = refusal
        return refusal

    async def _freshness_refusal(self, verification: Any) -> tuple[str, str]:
        """The reason a message lost the atomic advance, read against the new mark."""
        row = await self._store.get_firmware_device(verification.device_id)
        if row is not None:
            if row["revoked"]:
                return ERR_DEVICE_REVOKED, "device was revoked before the advance"
            if not row["approved"]:
                return ERR_DEVICE_NOT_APPROVED, "device is not approved"
            boot_id = int(row["last_boot_id"])
            last_uptime = row["last_uptime_ms"]
            if verification.boot_id < boot_id:
                return ERR_BOOT_ROLLBACK, (
                    f"boot_id {verification.boot_id} < {boot_id}"
                )
            if (
                verification.boot_id == boot_id
                and verification.seq > int(row["last_seq"])
                and last_uptime is not None
                and verification.device_uptime_ms < last_uptime
            ):
                return ERR_UPTIME_REGRESSION, (
                    f"device_uptime_ms {verification.device_uptime_ms} < "
                    f"{last_uptime} within boot {boot_id}"
                )
        return ERR_SEQUENCE_REPLAY, "high-water mark advanced by a newer message"

    async def _verify_and_advance(
        self,
        device_id: str,
        verify: Callable[[dict[str, Any]], _V],
        rejected: Callable[[str, str], _V],
        record: Callable[[_V, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> tuple[_V, dict[str, Any] | None]:
        """Verify against the stored anchor and advance freshness under it.

        Returns the verification and, when it was accepted and the mark
        advanced, the row it was verified against. A `record` builds the
        fault row committed in the advance's own transaction.
        """
        row = await self._store.get_firmware_device(device_id) if device_id else None
        attempts = 0
        while True:
            if row is None:
                return rejected(
                    ERR_ANCHOR_MISSING, "no provisioning anchor for device"
                ), None
            refusal = self._stored_manifest_refusal(
                str(row["device_id"]), str(row["capability_hash"]), row.get("manifest")
            )
            if refusal is not None:
                return rejected(*refusal), None
            verification = verify(row)
            if not verification.accepted:
                return verification, None
            if attempts >= _MAX_LOST_ADVANCES:
                return rejected(
                    ERR_ANCHOR_UNSTABLE,
                    f"the anchor changed under each of {attempts} advances",
                ), None
            extra: dict[str, Any] = {}
            if record is not None:
                extra["fault_event"] = record(verification, row)
            if await self._store.advance_firmware_freshness(
                verification.device_id,
                boot_id=verification.boot_id,
                seq=verification.seq,
                uptime_ms=verification.device_uptime_ms,
                verified_against=row,
                **extra,
            ):
                return verification, row
            attempts += 1
            current = await self._store.get_firmware_device(device_id)
            if (
                current is not None
                and all(
                    current[column] == row[column] for column in FIRMWARE_ANCHOR_COLUMNS
                )
                and current.get("activation_id") == row.get("activation_id")
            ):
                # The mark moved: the message is refused against the mark it
                # now faces, under that reason.
                code, detail = await self._freshness_refusal(verification)
                return rejected(code, detail), None
            row = current

    async def register_device(
        self,
        *,
        device_id: str,
        public_key_b64: str,
        posture: str,
        manifest_message: dict[str, Any],
        board_profile: str = "",
    ) -> str:
        """Provision a device anchor from its signed capability manifest.

        Verifies the manifest against the supplied anchor identity and
        stores the anchor with its pinned capability hash, unapproved:
        telemetry is not accepted until an operator approves. Returns
        the pinned ``sha256:<hex>`` capability hash. Raises
        :class:`FirmwareVerificationError` on any mismatch.
        """
        manifest_hash = verify_manifest_message(
            manifest_message,
            anchor_device_id=device_id,
            anchor_public_key_b64=public_key_b64,
        )
        manifest = manifest_message["manifest"]
        if manifest.get("posture") != posture:
            raise FirmwareVerificationError(
                "invalid_posture",
                "manifest posture does not match provisioning posture",
            )
        channel_map = manifest_channel_map(manifest)
        outcome = await self._store.upsert_firmware_device_anchor(
            device_id=device_id,
            public_key_b64=public_key_b64,
            posture=posture,
            capability_hash=manifest_hash,
            board_profile=str(manifest.get("board_profile", board_profile)),
            manifest_json=canonical_json_bytes(manifest).decode("utf-8"),
            channel_map_json=json.dumps(
                channel_map,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ),
        )

        # ori-specs/device-provisioning/v1.md. Registration may refuse; it
        # never silently overwrites an anchor or clears a revocation.
        if outcome == "refused_revoked":
            raise FirmwareVerificationError(
                ERR_DEVICE_REVOKED,
                f"device {device_id!r} is revoked; reinstatement is an explicit "
                "operation, never a side effect of registration",
            )
        if outcome == "refused_key_change":
            raise FirmwareVerificationError(
                ERR_KEY_CHANGE_REQUIRES_REPROVISIONING,
                f"device {device_id!r} presented a different public key; a key "
                "change requires an explicit re-provisioning transaction with "
                "independent identity confirmation",
            )

        if outcome != "unchanged":
            _warn_if_undeclared(device_id, manifest, active=False)
        if outcome == "pending_manifest_epoch":
            logger.info(
                "firmware device %r published a new manifest epoch; stored as a "
                "PENDING candidate awaiting promotion (the active anchor is "
                "unchanged)",
                device_id,
            )
        elif outcome == "unchanged":
            logger.debug(
                "firmware device %r re-published an identical anchor (no-op)",
                device_id,
            )
        else:
            logger.info(
                "firmware device %r provisioned (posture=%s, awaiting approval)",
                device_id,
                posture,
            )
        return manifest_hash

    async def approve_device(
        self,
        device_id: str,
        *,
        actor: str,
        reason: str,
        expected_anchor_epoch_id: str | None = None,
    ) -> bool:
        """Promote the pending anchor to active.

        `actor` and `reason` are mandatory: promotion is a trust
        transition, and ori-specs/device-provisioning/v1.md requires every
        one to be attributed. The pending candidate is the anchor checked
        against the current manifest rules, and the store promotes only that
        candidate: one replaced in between is not promoted. A caller that
        confirmed a particular candidate names it in `expected_anchor_epoch_id`.
        """
        pending = await self._store.get_pending_firmware_anchor(device_id)
        if pending is None:
            return False
        if (
            expected_anchor_epoch_id is not None
            and pending["anchor_epoch_id"] != expected_anchor_epoch_id
        ):
            return False
        try:
            manifest = json.loads(pending["manifest_json"])
        except (TypeError, ValueError):
            manifest = None
        refusal = self._stored_manifest_refusal(
            device_id, str(pending["capability_hash"]), manifest
        )
        if refusal is not None:
            raise FirmwareVerificationError(*refusal)
        promoted = bool(
            await self._store.approve_firmware_device(
                device_id,
                actor=actor,
                reason=reason,
                expected_anchor_epoch_id=str(pending["anchor_epoch_id"]),
            )
        )
        if promoted:
            _warn_if_undeclared(device_id, manifest, active=True)
        return promoted

    async def revoke_device(self, device_id: str, *, actor: str, reason: str) -> bool:
        """Take an identity out of service. Attribution is mandatory."""
        return bool(
            await self._store.revoke_firmware_device(
                device_id, actor=actor, reason=reason
            )
        )

    async def reinstate_device(
        self, device_id: str, *, actor: str, reason: str
    ) -> bool:
        """Return a revoked identity to service.

        Clears the revoked flag and returns the retained anchor to
        **pending**. It activates nothing: promotion stays a separate,
        separately audited act.
        """
        return bool(
            await self._store.reinstate_firmware_device(
                device_id, actor=actor, reason=reason
            )
        )

    async def reprovision_device(
        self,
        *,
        device_id: str,
        public_key_b64: str,
        posture: str,
        manifest_message: dict[str, Any],
        actor: str,
        reason: str,
        board_profile: str = "",
    ) -> str:
        """Accept a NEW key for an existing identity.

        Ordinary registration refuses a changed key because a self-signed
        manifest proves consistency, never provenance. This is the
        deliberate path, and the caller is responsible for having
        confirmed the device identity independently of the manifest.

        Stores the new-key anchor as pending; the previously active anchor
        stays active until promotion.
        """
        manifest_hash = verify_manifest_message(
            manifest_message,
            anchor_device_id=device_id,
            anchor_public_key_b64=public_key_b64,
        )
        manifest = manifest_message["manifest"]
        if manifest.get("posture") != posture:
            raise FirmwareVerificationError(
                "invalid_posture",
                "manifest posture does not match provisioning posture",
            )
        channel_map = manifest_channel_map(manifest)
        outcome = await self._store.reprovision_firmware_device(
            device_id=device_id,
            public_key_b64=public_key_b64,
            posture=posture,
            capability_hash=manifest_hash,
            manifest_json=canonical_json_bytes(manifest).decode("utf-8"),
            channel_map_json=json.dumps(
                channel_map,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ),
            board_profile=str(manifest.get("board_profile", board_profile)),
            actor=actor,
            reason=reason,
        )
        if outcome == "unknown_device":
            raise FirmwareVerificationError(
                ERR_UNKNOWN_DEVICE, f"cannot re-provision unknown device {device_id!r}"
            )
        if outcome == "revoked":
            raise FirmwareVerificationError(
                ERR_DEVICE_REVOKED,
                f"device {device_id!r} is revoked; reinstate it first, or it "
                "would return to service without anyone saying so",
            )
        if outcome == "refused_same_key":
            raise FirmwareVerificationError(
                ERR_SAME_KEY_NOT_A_ROTATION,
                f"device {device_id!r} submitted its CURRENT key; re-provisioning "
                "replaces a key, and accepting this would move the active anchor "
                "back to pending while the registry still trusted it",
            )
        if outcome == "refused_key_reuse":
            raise FirmwareVerificationError(
                ERR_KEY_EPOCH_REUSED,
                f"device {device_id!r} has used that key before. An old key may "
                "be the one rotated away from because it was compromised, so "
                "returning to it would make rotation reversible",
            )
        _warn_if_undeclared(device_id, manifest, active=False)
        logger.info(
            "firmware device %r re-provisioned with a new key; pending promotion",
            device_id,
        )
        return manifest_hash

    async def ingest(
        self,
        message: dict[str, Any],
        *,
        received_at_ms: int | None = None,
    ) -> tuple[TelemetryVerification, list[SensorReading]]:
        """Verify one telemetry message and, when accepted, return the
        trusted-time-stamped readings. Rejections return an empty
        reading list and the contract error code on the verification.
        """
        received = received_at_ms if received_at_ms is not None else _now_ms()

        envelope = message.get("envelope") if isinstance(message, dict) else None
        device_id = ""
        if isinstance(envelope, dict) and isinstance(envelope.get("device_id"), str):
            device_id = envelope["device_id"]

        def verify(row: dict[str, Any]) -> TelemetryVerification:
            return verify_telemetry_message(
                message,
                anchor_device_id=row["device_id"],
                anchor_public_key_b64=row["public_key_b64"],
                anchor_posture=row["posture"],
                accepted_manifest_hash=row["capability_hash"],
                last_boot_id=row["last_boot_id"],
                last_seq=row["last_seq"],
                last_uptime_ms=row["last_uptime_ms"],
                approved=row["approved"],
                revoked=row["revoked"],
                accepted_channels=row["channel_map"],
            )

        def rejected(code: str, detail: str) -> TelemetryVerification:
            return TelemetryVerification(
                grade=GRADE_REJECTED,
                device_id=device_id,
                error_code=code,
                error_detail=detail,
            )

        verification, row = await self._verify_and_advance(device_id, verify, rejected)
        if row is None:
            self._log_rejection(verification)
            return verification, []

        # Matched at acceptance, after every check (firmware-telemetry/v2).
        verification.signing_start_ns = self.reading_age.note_accepted(
            version=verification.version,
            device_id=verification.device_id,
            boot_id=verification.boot_id,
            capability_hash=verification.capability_hash,
            seq=verification.seq,
            channels=[reading["channel"] for reading in verification.readings],
            liveness_nonce=verification.liveness_nonce,
            key_epoch_id=str(row["key_epoch_id"]),
        )

        if verification.is_heartbeat:
            # Liveness/posture/freshness proof only: no readings, no
            # reasoning, no actions.
            return verification, []

        emitted_at = None
        if isinstance(envelope, dict):
            emitted_at = envelope.get("emitted_at_ms")
        readings: list[SensorReading] = []
        evaluable: set[str] = set()
        for reading in verification.readings:
            sensor_id = f"{verification.device_id}:{reading['channel']}"
            channel = row["channel_map"].get(reading["channel"], {})
            if channel.get("source") not in (None, BRIDGED_SOURCE):
                evaluable.add(sensor_id)
            binding = channel.get("controller_profile")
            metadata: dict[str, Any] = {
                "source": "firmware",
                "attestation": verification.grade,
                "posture": verification.posture,
                "firmware_device_id": verification.device_id,
                "boot_id": verification.boot_id,
                "seq": verification.seq,
                "capability_hash": row["capability_hash"],
                # The key the message was verified under: (boot_id, seq) restart
                # with a new key, so this names the message with them.
                "key_epoch_id": str(row["key_epoch_id"]),
                "device_uptime_ms": verification.device_uptime_ms,
                # Advisory only; never a freshness or ordering proof.
                "device_emitted_at_ms": emitted_at,
            }
            if binding is not None:
                if channel.get("sensor_type") == ALARM_WORD_SENSOR_TYPE:
                    self._note_alarm_word(
                        verification, row, reading, channel, binding, received
                    )
                    continue
                status, _document, profile_channel = self.profiles.resolve(
                    binding, channel
                )
                if profile_channel is not None and not measurement_in_range(
                    profile_channel, reading["value"]
                ):
                    logger.warning(
                        "firmware producer defect: device=%s channel=%s value=%r is "
                        "not the decode of any raw count in profile %s channel %s; "
                        "the reading is not used",
                        verification.device_id,
                        reading["channel"],
                        reading["value"],
                        binding["digest"],
                        binding["profile_channel"],
                    )
                    continue
                metadata["controller_profile"] = dict(binding)
                metadata["controller_profile_status"] = status
            readings.append(
                SensorReading(
                    producer_time=producer_time_for("firmware", ARRIVAL_CLOCK),
                    sensor_id=sensor_id,
                    sensor_type=reading["sensor_type"],
                    value=reading["value"],
                    unit=reading["unit"],
                    timestamp=received,
                    quality=reading["quality"],
                    metadata=metadata,
                )
            )
        verification.evaluable_sensor_ids = frozenset(evaluable)
        return verification, readings

    def _note_alarm_word(
        self,
        verification: TelemetryVerification,
        row: dict[str, Any],
        reading: dict[str, Any],
        channel: dict[str, Any],
        binding: dict[str, Any],
        received: int,
    ) -> None:
        """Make an accepted alarm-word reading its channel's latest reading."""
        status, document, profile_channel = self.profiles.resolve(binding, channel)
        interpretation = None
        not_interpreted = ""
        if profile_channel is None:
            not_interpreted = f"profile_{status}"
        elif len(verification.readings) != 1:
            # Two values under one label could be read two ways.
            not_interpreted = "shared_envelope"
        else:
            interpretation = interpret_alarm_word(profile_channel, reading["value"])
            if interpretation is None:
                not_interpreted = "value_not_a_word"
        self.alarms.note_reading(
            device_id=verification.device_id,
            channel=reading["channel"],
            activation=(str(row["anchor_epoch_id"]), _activation_id(row)),
            key_epoch_id=str(row["key_epoch_id"]),
            boot_id=verification.boot_id,
            seq=verification.seq,
            received_at_ms=received,
            value=reading["value"],
            poll_interval_ms=None if document is None else document.poll_interval_ms,
            interpretation=interpretation,
            not_interpreted=not_interpreted,
            profile=binding,
            profile_status=status,
        )

    async def alarm_states(self) -> list[dict[str, Any]]:
        """Every tracked alarm-word channel's state against its active anchor."""
        return await self.alarms.states(self._store.get_firmware_device)

    async def ingest_fault(
        self,
        message: dict[str, Any],
        *,
        received_at_ms: int | None = None,
    ) -> FirmwareFaultVerification:
        """Verify and durably record one signed firmware fault event.

        Fault events consume the same device freshness stream as
        telemetry, but they must never become ``SensorReading`` objects
        and must never trigger runtime actions.
        """
        received = received_at_ms if received_at_ms is not None else _now_ms()

        fault = message.get("fault") if isinstance(message, dict) else None
        device_id = ""
        if isinstance(fault, dict) and isinstance(fault.get("device_id"), str):
            device_id = fault["device_id"]

        def verify(row: dict[str, Any]) -> FirmwareFaultVerification:
            return verify_fault_message(
                message,
                anchor_device_id=row["device_id"],
                anchor_public_key_b64=row["public_key_b64"],
                anchor_posture=row["posture"],
                accepted_manifest_hash=row["capability_hash"],
                last_boot_id=row["last_boot_id"],
                last_seq=row["last_seq"],
                last_uptime_ms=row["last_uptime_ms"],
                approved=row["approved"],
                revoked=row["revoked"],
            )

        def rejected(code: str, detail: str) -> FirmwareFaultVerification:
            return FirmwareFaultVerification(
                grade=GRADE_REJECTED,
                device_id=device_id,
                error_code=code,
                error_detail=detail,
            )

        def record(
            verification: FirmwareFaultVerification, row: dict[str, Any]
        ) -> dict[str, Any]:
            return {
                "grade": verification.grade,
                "posture": verification.posture,
                "capability_hash": row["capability_hash"],
                "code": verification.code,
                "subject": verification.subject,
                "detail": verification.detail,
                "device_uptime_ms": verification.device_uptime_ms,
                "received_at_ms": received,
                "fault_json": canonical_json_bytes(fault).decode("utf-8")
                if isinstance(fault, dict)
                else "{}",
            }

        verification, row = await self._verify_and_advance(
            device_id, verify, rejected, record
        )
        if row is None:
            self._log_fault_rejection(verification)
            return verification

        if verification.code == "sensor_fault":
            channel = row["channel_map"].get(verification.subject, {})
            if channel.get("sensor_type") == ALARM_WORD_SENSOR_TYPE:
                self.alarms.note_fault(
                    device_id=verification.device_id,
                    channel=verification.subject,
                    activation=(str(row["anchor_epoch_id"]), _activation_id(row)),
                )

        logger.warning(
            "firmware fault accepted: device=%s code=%s subject=%s detail=%s",
            verification.device_id,
            verification.code,
            verification.subject or "<none>",
            verification.detail or "<none>",
        )
        return verification

    @staticmethod
    def _log_rejection(verification: TelemetryVerification) -> None:
        # Auditable, never silently downgraded to a low-quality reading.
        logger.warning(
            "firmware telemetry rejected: device=%s code=%s detail=%s",
            verification.device_id or "<unknown>",
            verification.error_code,
            verification.error_detail,
        )

    @staticmethod
    def _log_fault_rejection(verification: FirmwareFaultVerification) -> None:
        logger.warning(
            "firmware fault rejected: device=%s code=%s detail=%s",
            verification.device_id or "<unknown>",
            verification.error_code,
            verification.error_detail,
        )
