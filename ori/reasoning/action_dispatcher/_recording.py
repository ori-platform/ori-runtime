# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Action recording and attestation: what one action-log row holds, and signing
it into the evidence chain."""

import asyncio
import json
import logging
import sqlite3
import uuid
from typing import Any

from ori.network.events import ActionResult
from ori.reasoning.action_authority import attestable, authority_snapshot_json
from ori.reasoning.action_dispatcher._core import (
    DispatcherCore,
    _RecordMeta,
    _stamp_correlation_id,
)
from ori.reasoning.action_registry import ACTION_REGISTRY
from ori.reasoning.elevator import SkillContext
from ori.security.evidence.first_party import (
    AUTHORITY_UNAVAILABLE_REASON,
    AuthorityUnavailableError,
    ForeignIdentityError,
)

logger = logging.getLogger(__name__)

# How long the record writer waits on one signature. A signer that does not
# answer leaves its row pending for reconciliation rather than holding every
# record behind it.
_ATTESTATION_BOUND_S = 10.0
_INPUT_ATTESTATION_GRADES = frozenset({"attested", "attested_dev", "unattested"})
_INPUT_POSTURES = frozenset({"development", "sealed_flash", "hardware_key"})


def _input_attestation_evidence(context: Any) -> tuple[str, str]:
    """Receiver-derived trust grade and posture of the triggering reading.

    Firmware telemetry accepted by :class:`FirmwareTelemetryGate` carries
    ``metadata["attestation"]`` and ``metadata["posture"]``. All legacy/local
    HAL readings are explicit ``unattested`` inputs for evidence purposes
    rather than silently blank.
    """
    event = getattr(context, "event", None)
    reading = getattr(event, "reading", None)
    metadata = getattr(reading, "metadata", None)
    if not isinstance(metadata, dict):
        return "unattested", ""
    grade = str(metadata.get("attestation") or "").strip().lower()
    posture = str(metadata.get("posture") or "").strip().lower()
    if grade not in _INPUT_ATTESTATION_GRADES or posture not in _INPUT_POSTURES:
        return "unattested", ""
    if grade == "unattested":
        return "unattested", ""
    if grade == "attested_dev":
        if posture == "development":
            return "attested_dev", "development"
        return "unattested", ""
    if posture in {"sealed_flash", "hardware_key"}:
        return "attested", posture
    return "unattested", ""


def _input_firmware_freshness(context: Any) -> tuple[str, int, int]:
    """Layer 1 source freshness identity for atomic evidence attestation.

    These fields are receiver-derived from an already-accepted firmware
    reading. Missing or malformed values become the empty tuple, which
    forces the evidence path to use the normal runtime-only append.
    """
    event = getattr(context, "event", None)
    reading = getattr(event, "reading", None)
    metadata = getattr(reading, "metadata", None)
    if not isinstance(metadata, dict):
        return "", 0, 0
    if str(metadata.get("source") or "").strip().lower() != "firmware":
        return "", 0, 0
    firmware_device_id = str(metadata.get("firmware_device_id") or "").strip()
    try:
        boot_id = int(metadata.get("boot_id", 0))
        seq = int(metadata.get("seq", 0))
    except (TypeError, ValueError):
        return "", 0, 0
    if not firmware_device_id or boot_id <= 0 or seq <= 0:
        return "", 0, 0
    return firmware_device_id, boot_id, seq


class ActionRecording(DispatcherCore):
    """Writes one action-log row, and signs it once it is committed."""

    async def _log_action(
        self,
        action_result: ActionResult,
        context: SkillContext,
        *,
        durable: bool = False,
        meta: _RecordMeta | None = None,
    ) -> None:
        """Persist *action_result* to the ``action_log`` table.

        Uses ``context.state_store`` first; falls back to the dispatcher's own
        ``_state_store``.  Silently skips logging if no store is available.

        Args:
            action_result: The result to persist.
            context: Skill execution context (carries state_store).
            durable: Raise a store that is busy or failing to the caller, which
                retries, rather than dropping the row.
        """
        store = None
        if hasattr(context, "state_store") and context.state_store is not None:
            store = context.state_store
        elif self._state_store is not None:
            store = self._state_store

        if store is None:
            return

        _stamp_correlation_id(action_result, context)
        if meta is None:
            # Every row is named: a refusal or a suppression is a record a
            # contributor, a resolver or an export must be able to point at.
            meta = _RecordMeta(key=uuid.uuid4().hex)

        # The trigger that matched, kept apart from the sensor that reported.
        # `matched_trigger` is empty when no trigger name reached this dispatch,
        # and authority construction takes only that: a licence naming a sensor
        # id as its trigger would invent provenance from a different field,
        # which is the defect this path had. The legacy row/display value keeps
        # its historical fallback so nothing else changes shape.
        matched_trigger = str(getattr(context, "trigger_name", "") or "")
        trigger_name = matched_trigger or (
            str(context.event.sensor_id or "") if context.event is not None else ""
        )
        attest = bool(self._evidence_attestor is not None and attestable(action_result))
        action_row_id: int | None = None
        sensor_id = ""
        # The identity the row names is the one that may attest it.
        device_id = str(context.event.device_id or "") if context.event else ""
        input_attestation_grade, input_posture = _input_attestation_evidence(context)
        (
            input_firmware_device_id,
            input_firmware_boot_id,
            input_firmware_seq,
        ) = _input_firmware_freshness(context)
        # Build the registration snapshot with approval provenance BEFORE
        # logging, so it lands in the same insert as the action row. A
        # follow-up write would leave a crash window in which a pending
        # action has no provenance and can never be reconciled.
        #
        # A store read failure here must not stop the action being logged:
        # the evidence gap should fail visibly (an unsigned or
        # provenance-less row a verifier can see) rather than silently
        # losing the action record itself.
        try:
            firmware_registration = await self._build_firmware_registration_snapshot(
                store, input_firmware_device_id
            )
        except sqlite3.OperationalError:
            if durable:
                # Retried whole, so the row still lands with its provenance.
                raise
            logger.exception(
                "ActionDispatcher: failed to build firmware registration "
                "snapshot for device=%r; logging action without it",
                input_firmware_device_id,
            )
            firmware_registration = None
        except Exception:
            logger.exception(
                "ActionDispatcher: failed to build firmware registration "
                "snapshot for device=%r; logging action without it",
                input_firmware_device_id,
            )
            firmware_registration = None
        firmware_registration_json = (
            json.dumps(firmware_registration, sort_keys=True)
            if firmware_registration is not None
            else ""
        )
        record_kind = meta.kind
        if record_kind != "dispatch":
            # A contributor performed nothing and holds no licence: it is not a
            # runtime_action and is never a candidate for attestation.
            attest = False
        authority_json = (
            authority_snapshot_json(
                action_result, context, trigger_name=matched_trigger
            )
            if record_kind == "dispatch"
            else None
        )
        binding_seq = self._binding_seq_for(action_result.action_name)
        try:
            if hasattr(store, "log_action_for_event"):
                reading = context.event.reading if context.event else None
                sensor_id = reading.sensor_id if reading is not None else ""
                action_row_id = await store.log_action_for_event(
                    action_result,
                    trigger_name=trigger_name,
                    device_id=device_id,
                    sensor_id=sensor_id,
                    sensor_type=reading.sensor_type if reading is not None else "",
                    input_attestation_grade=input_attestation_grade,
                    input_posture=input_posture,
                    input_firmware_device_id=input_firmware_device_id,
                    input_firmware_boot_id=input_firmware_boot_id,
                    input_firmware_seq=input_firmware_seq,
                    input_firmware_registration=firmware_registration_json,
                    attestation_pending=attest,
                    binding_seq=binding_seq,
                    authority_json=authority_json,
                    record_kind=record_kind,
                    record_key=meta.key,
                    contributed_to=meta.contributed_to,
                )
            else:
                # This insert cannot store the licence with the row, so the row
                # is never marked for attestation: signing a licence the log
                # does not hold would leave reconciliation nothing to replay.
                attest = False
                action_row_id = await store.log_action(
                    action_result,
                    trigger_name,
                    record_kind=record_kind,
                    record_key=meta.key,
                    contributed_to=meta.contributed_to,
                )
        except Exception:
            # A durable record is the writer's to retry or count lost; any
            # failure swallowed here would read to it as a record written.
            if durable:
                raise
            logger.exception(
                "ActionDispatcher: failed to log action=%r to action_log",
                action_result.action_name,
            )
            return

        if attest and action_row_id:
            await self._attest_action(
                store,
                action_row_id,
                action_result,
                trigger_name,
                sensor_id,
                input_attestation_grade,
                input_posture,
                input_firmware_device_id,
                input_firmware_boot_id,
                input_firmware_seq,
                firmware_registration,
                device_id=device_id,
                authority_json=authority_json,
            )

    def _binding_seq_for(self, action_name: str) -> int | None:
        """The binding in force for a physical action; None for any other."""
        capability = ACTION_REGISTRY.get(action_name)
        if (
            capability is None
            or not capability.physical
            or self._binding_seq_in_force is None
        ):
            return None
        try:
            return self._binding_seq_in_force()
        except Exception:
            logger.exception(
                "ActionDispatcher: binding lookup failed while logging action=%r",
                action_name,
            )
            return None

    async def _build_firmware_registration_snapshot(
        self, store: Any, device_id: str
    ) -> dict | None:
        """The provisioning registration plus the approval provenance.

        Returns ``None`` when there is no firmware source or the store
        cannot supply one. The approval provenance is the actor and reason
        of the promotion that made the device's current anchor active --
        the SAME operator decision, resolved by the store, never invented
        here.
        """
        if not device_id or not hasattr(store, "get_firmware_device"):
            return None
        registration = await store.get_firmware_device(device_id)
        if registration is None:
            return None
        registration = dict(registration)
        if hasattr(store, "firmware_active_promotion_attribution"):
            attribution = await store.firmware_active_promotion_attribution(device_id)
            if attribution is not None:
                registration["approval_actor"] = attribution["actor"]
                registration["approval_reason"] = attribution["reason"]
        return registration

    async def _attest_action(
        self,
        store: Any,
        action_row_id: int,
        action_result: ActionResult,
        trigger_name: str,
        sensor_id: str,
        input_attestation_grade: str,
        input_posture: str,
        input_firmware_device_id: str,
        input_firmware_boot_id: int,
        input_firmware_seq: int,
        firmware_registration: dict | None = None,
        *,
        device_id: str,
        authority_json: str | None,
    ) -> None:
        """Sign a Tier C/D action into the evidence chain (append-after-log).

        Option B atomicity (DECISIONS.md 2026-07-10): the action_log row is
        committed first with ``attestation_status='pending'``; signing then
        moves it to ``signed`` or ``failed``. Failures never affect the
        action outcome and are repaired by startup reconciliation.
        """
        row = {
            "id": action_row_id,
            "device_id": device_id,
            "action_name": action_result.action_name,
            "tier": action_result.tier,
            "executed": action_result.executed,
            "approved": action_result.approved,
            "action_taken": action_result.action_taken,
            "trigger_name": trigger_name,
            "proposal_id": action_result.proposal_id,
            "correlation_id": action_result.correlation_id,
            "sensor_id": sensor_id,
            "input_attestation_grade": input_attestation_grade,
            "input_posture": input_posture,
            "input_firmware_device_id": input_firmware_device_id,
            "input_firmware_boot_id": input_firmware_boot_id,
            "input_firmware_seq": input_firmware_seq,
            "timestamp": action_result.timestamp,
        }
        # The snapshot was built and stored in the action row's own insert
        # (see _log_action), so it is already durable. Reuse it here rather
        # than re-querying, so what is attested is exactly what was logged.
        row["input_firmware_registration"] = firmware_registration
        # The licence stored in the same insert, never rebuilt here: the
        # attestor replays it, and a row without it is refused terminally.
        row["authority_json"] = authority_json

        try:
            # Cross-store confirmation gate on the immediate signing path.
            # Firmware-sourced evidence is signed at emission only once the
            # source device's active epoch is confirmed in the evidence
            # store. A confirmation_pending or quarantined epoch -- or any
            # error reading that status -- leaves the row pending (already
            # logged as such) for later reconciliation, which runs the
            # coordinator; it is never signed here under unconfirmed
            # authority. The lookup lives inside this boundary so a transient
            # store failure cannot escape and disturb action processing.
            # Bounded, because this runs in the record writer: a signer or a
            # status read that never answers would otherwise hold every record
            # behind it. The row stays pending and reconciliation signs it,
            # idempotently on its event id should the late signature land.
            try:
                confirmed = await asyncio.wait_for(
                    self._firmware_source_confirmed(
                        store, input_firmware_device_id, firmware_registration
                    ),
                    _ATTESTATION_BOUND_S,
                )
                if not confirmed:
                    return
                seq = await asyncio.wait_for(
                    self._evidence_attestor.attest_action(row), _ATTESTATION_BOUND_S
                )
            except TimeoutError:
                logger.warning(
                    "ActionDispatcher: attestation of action_log id=%s did not "
                    "answer within %.0fs; the row stays pending for reconciliation",
                    action_row_id,
                    _ATTESTATION_BOUND_S,
                )
                return
            except ForeignIdentityError as exc:
                # Left pending, so it stays in the gap count.
                logger.error(
                    "ActionDispatcher: action_log id=%s is not attested: %s",
                    action_row_id,
                    exc,
                )
                return
            except AuthorityUnavailableError as exc:
                # Terminal, not transient. Retrying cannot recover a licence
                # that was never recorded, and re-selecting the row would log
                # once per reconciliation pass for the life of the device.
                logger.error(
                    "ActionDispatcher: refusing to attest action_log id=%s tier=%s: %s",
                    action_row_id,
                    row.get("tier"),
                    exc,
                )
                if hasattr(store, "set_action_attestation"):
                    await store.set_action_attestation(
                        action_row_id,
                        status="refused",
                        attestation_seq=None,
                        reason=AUTHORITY_UNAVAILABLE_REASON,
                    )
                return
            status = "signed" if seq is not None else "failed"
            if hasattr(store, "set_action_attestation"):
                await store.set_action_attestation(
                    action_row_id, status=status, attestation_seq=seq
                )
        except Exception:
            logger.exception(
                "ActionDispatcher: evidence attestation errored for action_log id=%s",
                action_row_id,
            )
            try:
                if hasattr(store, "set_action_attestation"):
                    await store.set_action_attestation(
                        action_row_id, status="failed", attestation_seq=None
                    )
            except Exception:
                logger.exception(
                    "ActionDispatcher: failed to mark attestation failure for id=%s",
                    action_row_id,
                )

    async def _firmware_source_confirmed(
        self, store: Any, device_id: str, registration: dict | None
    ) -> bool:
        """Whether a firmware-sourced action's epoch is cross-store confirmed.

        A non-firmware action has no anchor to confirm and always passes.
        For a firmware-sourced action, only a stored ``confirmed`` status
        permits immediate signing; anything else (pending, quarantined, a
        store that cannot answer, or an error reading the status) fails
        closed and leaves the row for reconciliation. This never raises, so
        a transient store failure cannot disturb action processing.
        """
        source_device_id = str(device_id or "").strip()
        if not source_device_id:
            return True
        if not hasattr(store, "get_firmware_confirmation_status"):
            return False
        epoch = ""
        if isinstance(registration, dict):
            epoch = str(registration.get("anchor_epoch_id", "") or "")
        if not epoch:
            return False
        try:
            status = await store.get_firmware_confirmation_status(
                source_device_id, epoch
            )
        except Exception:
            logger.exception(
                "ActionDispatcher: confirmation status lookup errored for "
                "device=%r; leaving firmware evidence pending",
                source_device_id,
            )
            return False
        return bool(status == "confirmed")

    def _resolve_state_store(self, context: SkillContext) -> Any:
        if hasattr(context, "state_store") and context.state_store is not None:
            return context.state_store
        return self._state_store
