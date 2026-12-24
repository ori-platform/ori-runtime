# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Signs Tier C/D action evidence into the runtime's own evidence chain.

This replaces the loader that imported a private evidence artifact named by
three environment variables. The format it produced was never publicly
specified, which meant a device could not be independently verified and the
runtime could not be built or tested without an artifact most environments did
not have. `evidence/v3.md` specifies the format, and this produces it.

The chain, the delivery ledger and the ingest service each hold a thread-bound
SQLite connection, so all three are constructed on -- and reached only through
-- a single `EvidenceExecutor`. See `evidence_executor` for why that discipline
is structural rather than conventional.

What this deliberately does not do is grant authority. Attesting an action
records that it happened. Sealing an anchor registration asks the evidence
authority to register this device's key; it does not make an epoch active:
only a signed epoch confirmation arriving through ingest does that. Nor does
any of it gate anything -- attestation runs after the action executed, and
registration state is read by health alone, so neither can become the reason
a relay failed.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import unicodedata
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from ori.security.alert_delivery_record import (
    build_enrolment_proof,
)
from ori.security.alert_delivery_record import (
    build_record as build_alert_delivery_record,
)
from ori.security.app_notice_record import build_app_notice_record
from ori.security.evidence.anchor import RuntimeAnchor, derive_runtime_anchor
from ori.security.evidence.authority_keys import verifying_purposes
from ori.security.evidence.bound import (
    BoundIngestService,
    BoundOutboundQueue,
    ExecutorBoundConfirmationBackend,
)
from ori.security.evidence.chain import (
    SCHEMA_VERSION,
    EvidenceChain,
    attestation_event_id,
    declined_event_id,
)
from ori.security.evidence.custody_keys import CustodyKeyRegistry
from ori.security.evidence.declined import (
    DECLINED_EVENT_TYPE,
    DeclinedUnavailableError,
    declined_payload,
)
from ori.security.evidence.device_key import EvidenceDeviceKey
from ori.security.evidence.disposition import DispositionVerifier
from ori.security.evidence.executor import (
    EvidenceExecutor,
    EvidenceExecutorClosedError,
)
from ori.security.evidence.ingest_service import (
    ConfirmedEpochReader,
    EvidenceIngestService,
)
from ori.security.evidence.ledger import EvidenceDeliveryLedger
from ori.security.evidence.policy import safe_failure_reason
from ori.security.evidence.registration import (
    CONFIRMATION_OVERDUE_MS,
    DELIVERY_EPOCH_STOPPED,
    DELIVERY_IDENTITY_STOPPED,
    DELIVERY_NOT_STOPPED,
    DELIVERY_STATUS_FIELD,
    RegistrationOffer,
    RegistrationStatus,
    build_anchor_registration,
    is_digest,
)
from ori.security.posture import PostureMembers, build_record
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

#: Chain event type for a Tier C/D action.
ACTION_EVENT_TYPE = "SAFETY_ACTION_EXECUTED"


class RegistrationUnreadableError(Exception):
    """The evidence store holds a registration state that could not be read."""


class ForeignIdentityError(Exception):
    """The record names another device identity, or none, so it is not signed.

    The identity is the `device_id`, per evidence-exchange's identity
    replacement: a new key or epoch does not make a new one.
    """


class FirstPartyEvidenceAttestor:
    """Opens the first-party evidence stack and signs action rows into it."""

    def __init__(
        self,
        *,
        db_path: str,
        key_path: str,
        device_secret: str,
        device_id: str,
        custody_keys: CustodyKeyRegistry | None = None,
        authority_keys: dict[tuple[str, str], Any] | None = None,
        authority_keys_refused: bool = False,
        disposition_verifier: DispositionVerifier | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._key_path = str(key_path)
        self._device_secret = str(device_secret)
        self._device_id = str(device_id)
        # Derived once the key exists, never supplied. A caller cannot pass an
        # epoch or selector that disagrees with the key actually in use, because
        # there is no argument through which to pass one.
        self._anchor: RuntimeAnchor | None = None
        self._custody_keys = custody_keys
        self._authority_keys = dict(authority_keys or {})
        self._authority_keys_refused = bool(authority_keys_refused)
        # The seam a disposition verifier drops into once its contract exists;
        # the ingest service installs one that verifies nothing when None.
        self._disposition_verifier = disposition_verifier

        self._executor = EvidenceExecutor()
        self._chain: EvidenceChain | None = None
        self._ledger: EvidenceDeliveryLedger | None = None
        self._ingest: BoundIngestService | None = None
        self._outbound: BoundOutboundQueue | None = None
        self._sealed_listener: Callable[[], None] | None = None
        self._public_key_hex = ""
        self._device_key: EvidenceDeviceKey | None = None

    @property
    def available(self) -> bool:
        return self._chain is not None

    @property
    def device_id(self) -> str:
        """The identity this attestor signs for, and the only one."""
        return self._device_id

    def _require_own(self, record: Mapping[str, object]) -> None:
        """Refuse a stored record this identity did not write.

        The signed payload names no other device, so signing one would claim
        its act as this identity's own.
        """
        recorded = record.get("device_id")
        if not recorded or recorded != self._device_id:
            raise ForeignIdentityError(
                "the record names another device identity"
                if recorded
                else "the record names no device identity"
            )

    @property
    def public_key_hex(self) -> str:
        """This device's own verification anchor, as hex."""
        return self._public_key_hex

    @property
    def protocol_version(self) -> str:
        """Schema version of the chain this runtime writes."""
        return SCHEMA_VERSION if self._chain is not None else ""

    @property
    def action_event_type(self) -> str:
        return ACTION_EVENT_TYPE

    @property
    def atomic_freshness_available(self) -> bool:
        """Whether Layer 1 freshness is atomically *verified*, not merely signed.

        False, and deliberately so. This attestor signs the firmware
        coordinates its caller supplies, which records that those values were
        presented -- it does not establish that they were fresh, monotonic, or
        attributable to a confirmed epoch. The previous implementation checked
        registration and epoch state inside the same transaction as the append
        before claiming this.

        Reporting True on the strength of signing alone would let the runtime
        describe an unverified reading as freshness-bound evidence. Returning
        False keeps the claim honest until the transactional validation exists;
        the coordinates are still signed, and still recorded as presented.
        """
        return False

    @property
    def anchor(self) -> RuntimeAnchor | None:
        """The derived identity this runtime seals evidence under."""
        return self._anchor

    @property
    def ingest(self) -> BoundIngestService | None:
        """Inbound authority artifacts, marshalled onto the evidence thread."""
        return self._ingest

    @property
    def authority_keys_refused(self) -> bool:
        """Whether the release shipped a registry that was refused and read as none."""
        return self._authority_keys_refused

    @property
    def verifying_authority_purposes(self) -> frozenset[str]:
        """The authority purposes this attestor holds a verifying key for."""
        return verifying_purposes(self._authority_keys)

    @property
    def custody_configured(self) -> bool:
        """Whether custody acknowledgements can be verified at all."""
        return self._custody_keys is not None

    @property
    def application_storage_fault(self) -> bool:
        """runtime-health/v4's application-storage fault signal; False with no ingest."""
        ingest = self._ingest
        return bool(ingest is not None and ingest.application_storage_fault)

    @property
    def application_defect_fault(self) -> bool:
        """runtime-health/v4's application-defect fault signal; False with no ingest."""
        ingest = self._ingest
        return bool(ingest is not None and ingest.application_defect_fault)

    async def ingest_refusal_summary(self) -> dict[str, Any] | None:
        """Retained refusal count and the latest refusal; None when unavailable."""
        if self._ledger is None:
            return None
        try:
            return await self._executor.run_async(self._refusal_summary_sync)
        except Exception as exc:
            logger.warning(
                "[evidence] refusal summary read failed (%s)", safe_failure_reason(exc)
            )
            return None

    def _refusal_summary_sync(self) -> dict[str, Any]:
        assert self._ledger is not None
        count, last = self._ledger.ingest_refusal_summary()
        return {
            "count": count,
            "last": None
            if last is None
            else {
                "artifact_type": str(last["artifact_type"]),
                "reason": str(last["reason"]),
                "observed_at_ms": int(last["observed_at_ms"]),
            },
        }

    @property
    def outbound(self) -> BoundOutboundQueue | None:
        """What the courier still has to carry, marshalled onto the evidence thread."""
        return self._outbound

    def set_sealed_listener(self, listener: Callable[[], None] | None) -> None:
        """Called on the event loop after each envelope or checkpoint is retained."""
        self._sealed_listener = listener

    def _notify_sealed(self) -> None:
        listener = self._sealed_listener
        if listener is None:
            return
        try:
            listener()
        except Exception:
            logger.warning("[evidence] sealed listener failed")

    async def start(self) -> bool:
        """Open the key, chain and ledger on the evidence thread.

        First start on a device is key provisioning: the Ed25519 device key is
        generated and sealed at ``key_path``. Failure is contained -- the
        runtime continues without attestation rather than refusing to run,
        because evidence records what happened and must not decide whether it
        may happen.
        """
        try:
            await self._executor.run_async(self._open_sync)
        except Exception as exc:
            logger.warning(
                "[evidence] evidence signing is unavailable (%s); Tier C/D "
                "actions continue and are recorded as attestation gaps until "
                "signing is restored.",
                safe_failure_reason(exc),
            )
            self._chain = None
            self._ledger = None
            self._ingest = None
            self._outbound = None
            return False
        return True

    def _open_sync(self) -> None:
        """Construct every thread-bound object on the evidence worker."""
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        key = EvidenceDeviceKey.load_or_create(self._key_path, self._device_secret)
        anchor = derive_runtime_anchor(
            device_id=self._device_id, pubkey_hex=key.public_key_hex
        )
        chain = EvidenceChain(self._db_path, key, self._device_id)
        ledger: EvidenceDeliveryLedger | None = None
        try:
            ledger = EvidenceDeliveryLedger(
                self._db_path,
                key,
                self._device_id,
                anchor_epoch_id=anchor.anchor_epoch_id,
                key_id=anchor.key_id,
            )
            service = EvidenceIngestService(
                ledger=ledger,
                registry=self._authority_keys,
                device_id=self._device_id,
                device_pubkey_hex=key.public_key_hex,
                custody_keys=self._custody_keys,
                disposition_verifier=self._disposition_verifier,
            )
            ledger.record_current_anchor(
                posture=anchor.posture, recorded_at_ms=now_ms()
            )
        except BaseException:
            # Nothing that failed to open is kept open: neither is reachable
            # from close() until it is assigned below.
            try:
                if ledger is not None:
                    ledger.close()
            finally:
                chain.close()
            raise
        self._anchor = anchor
        self._device_key = key
        self._chain = chain
        self._ledger = ledger
        self._ingest = BoundIngestService(self._executor, service)
        self._outbound = BoundOutboundQueue(self._executor, ledger)
        self._public_key_hex = key.public_key_hex

    def attestation_event_id(self, action_log_id: int) -> str:
        """Deterministic idempotency key for one action_log row.

        Derived per `evidence/v3`, which binds the device into the identity and
        uses the neutral namespace. It deliberately does not reproduce the v1
        identifier: that namespace encodes a private product name in its bytes,
        and a v2 row carrying a v1 identity would be wrong on both counts.
        Identifiers already written under v1 stay as they are and stay opaque.
        """
        return attestation_event_id(self._device_id, action_log_id)

    async def attest_action(
        self, action_row: dict[str, Any], *, reconciled: bool = False
    ) -> int | None:
        """Sign one action_log row into the chain; return the chain seq.

        Idempotent on the deterministic event id, so retrying a row whose append
        succeeded but whose status update was lost returns the existing seq
        rather than attesting twice.

        Returns None on failure. Callers mark the row failed and leave repair to
        reconciliation; they must not treat None as a reason to undo the action,
        which has already happened.

        Raises:
            ForeignIdentityError: when another identity's row is offered.
            AuthorityUnavailableError: when the row's licence cannot be replayed.
        """
        self._require_own(action_row)
        if self._chain is None:
            return None
        action_log_id = int(action_row.get("id", 0))
        event_id = self.attestation_event_id(action_log_id)
        # AuthorityUnavailableError is deliberately not caught here. Returning
        # None means "this did not sign, retry it"; a row whose licence cannot
        # be recovered will never sign however often it is retried, and the two
        # outcomes need different terminal states. The caller distinguishes them.
        payload = _action_payload(action_row, reconciled=reconciled)
        emitted_at_ms = int(action_row.get("timestamp", 0))
        try:
            row = await self._executor.run_async(
                self._append_and_seal_sync, event_id, emitted_at_ms, payload
            )
        except Exception:
            logger.warning(
                "[evidence] failed to sign action_log id=%s tier=%s",
                action_row.get("id"),
                action_row.get("tier"),
            )
            return None
        self._notify_sealed()
        return int(row["seq"])

    async def attest_tier_c_declined(
        self, proposal: Mapping[str, object], *, late: bool
    ) -> int | None:
        """Sign one declined proposal whose safe default settled; return the seq.

        Once per proposal: a row already attested under the proposal's identity,
        at emission or late, is returned rather than signed again. Returns None
        on a failure to sign, which never touches the decision or safe default.

        Raises:
            ForeignIdentityError: when another identity's proposal is offered.
            DeclinedUnavailableError: when the record yields no conforming payload.
        """
        self._require_own(proposal)
        if self._chain is None:
            return None
        payload = declined_payload(proposal, late=late)
        event_id = declined_event_id(self._device_id, str(payload["proposal_id"]))
        emitted_at_ms = proposal.get("decision_recorded_at_ms")
        if not isinstance(emitted_at_ms, int) or emitted_at_ms <= 0:
            raise DeclinedUnavailableError("the decision's commit time is not recorded")
        try:
            row = await self._executor.run_async(
                self._attest_once_sync, event_id, emitted_at_ms, payload
            )
        except Exception:
            logger.warning(
                "[evidence] failed to sign declined proposal %s", payload["proposal_id"]
            )
            return None
        self._notify_sealed()
        return int(row["seq"])

    def _attest_once_sync(
        self, event_id: str, emitted_at_ms: int, payload: dict[str, Any]
    ) -> sqlite3.Row:
        assert self._chain is not None
        assert self._ledger is not None
        existing = self._chain.find_by_event_id(event_id)
        if existing is not None:
            # Sealed again only when a crash lost its seal: a reseal re-verifies.
            if self._ledger.find(event_id) is None:
                self._ledger.seal(existing, sealed_at_ms=now_ms())
            return existing
        row: sqlite3.Row = self._append_and_seal_sync(
            event_id, emitted_at_ms, payload, event_type=DECLINED_EVENT_TYPE
        )
        return row

    def _append_and_seal_sync(
        self,
        event_id: str,
        emitted_at_ms: int,
        payload: dict[str, Any],
        *,
        event_type: str = ACTION_EVENT_TYPE,
    ) -> Any:
        """Append the row, then seal it into a delivery envelope.

        Both steps, or the row is signed but undeliverable: it would advance no
        delivery high-water mark and give the courier nothing to carry, while
        the runtime reported the action as attested. Each step is idempotent on
        its own identity, so a crash between them is repaired by retrying.

        Both run on the evidence worker, and ``EvidenceExecutor.run`` admits a
        nested call inline, so this does not deadlock the single-slot executor.
        """
        assert self._chain is not None
        assert self._ledger is not None
        row = self._chain.append(
            event_id=event_id,
            event_type=event_type,
            emitted_at_ms=emitted_at_ms,
            payload=payload,
            created_at_ms=now_ms(),
        )
        self._ledger.seal(row, sealed_at_ms=now_ms())
        return row

    async def chain_head_hash(self) -> str | None:
        """The hash of the most recent chain row, or None when unavailable.

        Read on the health path, so a failure returns None rather than raising:
        health exists to report state, and a health call that raises reports
        nothing at all -- including the parts that were fine.
        """
        if self._chain is None:
            return None
        try:
            return await self._executor.run_async(self._head_hash_sync)
        except Exception as exc:
            logger.warning(
                "[evidence] chain head read failed (%s)", safe_failure_reason(exc)
            )
            return None

    def _head_hash_sync(self) -> str:
        assert self._chain is not None
        _seq, head_hash = self._chain.head()
        return head_hash

    async def pending_export_count(self) -> int | None:
        """Sealed envelopes no courier has acknowledged holding.

        Measured on the delivery ledger, not the chain: a chain row exists as
        soon as an action is signed, and counting those would report evidence as
        awaiting a courier before sealing had produced anything to carry.

        Custody rather than receipt, because they fail for different reasons and
        conflating them hides which hop is stalled. An accepted custody
        acknowledgement is what makes this fall; a receipt does not, since it
        moves the next hop.
        """
        if self._ledger is None:
            return None
        try:
            return await self._executor.run_async(self._pending_count_sync)
        except Exception as exc:
            logger.warning(
                "[evidence] pending count read failed (%s)", safe_failure_reason(exc)
            )
            return None

    def _pending_count_sync(self) -> int:
        assert self._ledger is not None
        return self._ledger.awaiting_custody_count()

    async def awaiting_receipt(self, at_ms: int) -> tuple[int, int | None] | None:
        """Envelopes a courier holds and the authority has not receipted.

        The count and the oldest one's age at *at_ms*; None when the ledger
        cannot be read.
        """
        if self._ledger is None:
            return None
        try:
            return await self._executor.run_async(self._ledger.awaiting_receipt, at_ms)
        except Exception as exc:
            logger.warning(
                "[evidence] awaiting-receipt read failed (%s)",
                safe_failure_reason(exc),
            )
            return None

    def posture_public_key(self) -> bytes | None:
        """The posture key's raw 32 bytes, or None while the key is not loaded.

        runtime-posture/v1's posture key is this evidence device key.
        """
        if self._device_key is None:
            return None
        return bytes.fromhex(self._device_key.public_key_hex)

    async def posture_boot_generation(self) -> int | None:
        """The ledger's boot counter, claimed durably before first use; None
        while the ledger is unavailable, so no posture record is signed."""
        if self._ledger is None:
            return None
        try:
            return int(await self._executor.run_async(self._ledger_boot_id))
        except Exception as exc:
            logger.warning(
                "[evidence] boot generation unavailable (%s); no posture record "
                "is signed",
                safe_failure_reason(exc),
            )
            return None

    def _ledger_boot_id(self) -> int:
        assert self._ledger is not None
        return self._ledger.boot_id

    def sign_posture_record(self, members: PostureMembers) -> bytes | None:
        """The signed posture record, or None while the key is not loaded.

        The key signs only through `build_record`, so every posture input it
        signs carries the `ori.runtime_posture.v1` prefix.
        """
        key = self._device_key
        if key is None:
            return None
        return build_record(
            members, public_key=bytes.fromhex(key.public_key_hex), sign=key.sign
        )

    def sign_alert_delivery_record(
        self, members: Mapping[str, object], version: int = 1
    ) -> bytes | None:
        """The signed alert-delivery record at *version*, or None while the key is not
        loaded.

        alert-delivery/v1's report key is this evidence device key. It signs
        only through that builder, so every report input it signs carries the
        `ori.alert_delivery.v1` prefix.
        """
        key = self._device_key
        if key is None:
            return None
        return build_alert_delivery_record(
            members,
            public_key=bytes.fromhex(key.public_key_hex),
            sign=key.sign,
            version=version,
        )

    def sign_app_notice_record(self, members: Mapping[str, object]) -> bytes | None:
        """The signed app-notice/v1 record, or None while the key is not loaded.

        Signs only through that builder, so the input is a signature-suite/v1
        component over the `ori.record_relay.app_notice.v1` domain.
        """
        key = self._device_key
        if key is None:
            return None
        return build_app_notice_record(
            members, public_key=bytes.fromhex(key.public_key_hex), sign=key.sign
        )

    def sign_report_key_enrolment(
        self, device_id: str, nonce: str
    ) -> tuple[bytes, bytes, bytes] | None:
        """alert-delivery/v1's enrolment proof as (challenge, public key,
        signature), or None while the report key is not loaded.

        Signs only through `build_enrolment_proof`, so the input carries the
        `ori.report_key_enrolment.v1` prefix and no caller-chosen bytes but the
        nonce.
        """
        key = self._device_key
        if key is None:
            return None
        public_key = bytes.fromhex(key.public_key_hex)
        challenge, signature = build_enrolment_proof(
            device_id=device_id, nonce=nonce, public_key=public_key, sign=key.sign
        )
        return challenge, public_key, signature

    async def issue_checkpoint(self) -> dict[str, Any] | None:
        """Sign a checkpoint for the current high-water mark and retain it.

        A checkpoint turns unexplained silence into a missed obligation: without
        one, a stalled courier and an idle device look the same to the
        authority. Failure is contained -- a checkpoint that cannot be issued
        must not stop the runtime, since it is a record about the runtime rather
        than a precondition for it.
        """
        if self._ledger is None:
            return None
        try:
            queued = await self._executor.run_async(self._checkpoint_sync, now_ms())
        except Exception as exc:
            logger.warning(
                "[evidence] could not issue a checkpoint (%s); the high-water "
                "mark is unchanged and the next interval will retry",
                safe_failure_reason(exc),
            )
            return None
        if queued is None:
            return None

        self._notify_sealed()
        return queued

    def _checkpoint_sync(self, issued_at_ms: int) -> dict[str, Any] | None:
        assert self._ledger is not None
        # An authority disposition that stopped this identity's or this epoch's
        # offers stops checkpoints with them. Action evidence is still signed
        # and sealed locally; only the offer stops.
        if self._anchor is not None and self._ledger.offers_stopped(
            self._anchor.anchor_epoch_id
        ):
            return None
        return dict(self._ledger.issue_checkpoint(issued_at_ms=issued_at_ms))

    def confirmation_backend(self) -> ExecutorBoundConfirmationBackend | None:
        """The confirmation coordinator's bound view of evidence state."""
        if self._ledger is None:
            return None
        return ExecutorBoundConfirmationBackend(
            self._executor, ConfirmedEpochReader(self._ledger)
        )

    async def reconcile_registration(
        self, commissioning_reference: str | None
    ) -> RegistrationStatus | None:
        """Bring the anchor registration in line with the recorded reference.

        Seals a registration when a reference is held for the current epoch
        and no obligation under it is open, and does nothing otherwise: an
        open obligation already holds the bytes that are re-offered. None when
        evidence is unavailable. Never raises, and gates nothing.
        """
        if self._ledger is None or self._anchor is None:
            return None
        try:
            status, sealed = await self._executor.run_async(
                self._reconcile_registration_sync, commissioning_reference, now_ms()
            )
        except Exception as exc:
            logger.warning(
                "[evidence] anchor registration could not be reconciled (%s); "
                "the next interval retries",
                safe_failure_reason(exc),
            )
            return None
        if sealed:
            logger.info(
                "[evidence] anchor registration sealed for the current epoch; "
                "awaiting its confirmation"
            )
            self._notify_sealed()
        return status

    def _reconcile_registration_sync(
        self, commissioning_reference: str | None, at_ms: int
    ) -> tuple[RegistrationStatus, bool]:
        assert self._ledger is not None
        assert self._anchor is not None
        assert self._device_key is not None
        anchor = self._anchor
        epoch = anchor.anchor_epoch_id
        if self._ledger.registration_confirmed(epoch, anchor.pubkey_hex):
            return RegistrationStatus.CONFIRMED, False
        # The latest attempt, open or closed by a terminal disposition. A closed
        # attempt is not resealed under the same reference: repair is a fresh
        # reference recorded by the operator. It stays `pending_confirmation`,
        # since the reference is held and no confirmation arrived; health
        # reports the closure as `registration_offer: closed`.
        current = self._ledger.current_registration_obligation(epoch)
        if current is None:
            held = RegistrationStatus.PENDING_AUTHORISATION
        else:
            held = RegistrationStatus.PENDING_CONFIRMATION
        if not is_digest(commissioning_reference) or self._ledger.offers_stopped(epoch):
            return held, False
        if current is not None and (
            str(current["commissioning_reference"]) == commissioning_reference
        ):
            return held, False
        assert commissioning_reference is not None
        registration = build_anchor_registration(
            device_key=self._device_key,
            device_id=anchor.device_id,
            anchor_epoch_id=epoch,
            posture=anchor.posture,
            key_id=anchor.key_id,
            registered_at_ms=at_ms,
            commissioning_reference=commissioning_reference,
            capability_profile=anchor.profile.as_document(),
        )
        self._ledger.seal_registration(registration, sealed_at_ms=at_ms)
        return RegistrationStatus.PENDING_CONFIRMATION, True

    async def registration_health(self, at_ms: int) -> dict[str, Any] | None:
        """The three `runtime-health/v3` registration fields; None when unknown."""
        try:
            return await self.read_registration_health(at_ms)
        except Exception as exc:
            logger.warning(
                "[evidence] registration status read failed (%s)",
                safe_failure_reason(exc),
            )
            return None

    async def read_registration_health(self, at_ms: int) -> dict[str, Any] | None:
        """The same fields; None with no ledger or anchor.

        A storage failure raises `RegistrationUnreadableError`; any other fault
        propagates as itself.
        """
        if self._ledger is None or self._anchor is None:
            return None
        try:
            return await self._executor.run_async(self._registration_health_sync, at_ms)
        except (sqlite3.Error, OSError, EvidenceExecutorClosedError) as exc:
            raise RegistrationUnreadableError(safe_failure_reason(exc)) from exc

    def _registration_health_sync(self, at_ms: int) -> dict[str, Any]:
        assert self._ledger is not None
        assert self._anchor is not None
        ledger = self._ledger
        epoch = self._anchor.anchor_epoch_id
        stop_scope = ledger.offer_stop_scope(epoch)
        stopped = stop_scope is not None
        current = ledger.current_registration_obligation(epoch)
        if ledger.registration_confirmed(epoch, self._anchor.pubkey_hex):
            status, since, offer = RegistrationStatus.CONFIRMED, None, None
        elif current is None:
            status, since, offer = RegistrationStatus.PENDING_AUTHORISATION, None, None
        else:
            status = RegistrationStatus.PENDING_CONFIRMATION
            since = int(current["sealed_at_ms"])
            if stopped or str(current["state"]) == "closed":
                offer = RegistrationOffer.CLOSED
            elif current["suspended_at_ms"] is not None:
                offer = RegistrationOffer.SUSPENDED
            else:
                offer = RegistrationOffer.OFFERING
        fields = _registration_fields(status, since, at_ms)
        fields["registration_offer"] = (offer or RegistrationOffer.NOT_APPLICABLE).value
        fields[DELIVERY_STATUS_FIELD] = {
            None: DELIVERY_NOT_STOPPED,
            "epoch": DELIVERY_EPOCH_STOPPED,
            "identity": DELIVERY_IDENTITY_STOPPED,
        }[stop_scope]
        # Copies another identity sealed, which this identity never carries.
        fields["foreign_identity_pending_count"] = (
            ledger.foreign_identity_pending_count()
        )
        # Retained under a stop, current and earlier epochs alike. Diagnostics.
        count, size, since = ledger.stopped_local()
        fields["stopped_local_artifact_count"] = count
        fields["stopped_local_bytes"] = size
        fields["oldest_stopped_local_since_ms"] = since
        last = ledger.last_disposition()
        fields["last_disposition"] = (
            None
            if last is None
            else {
                "disposition": str(last["disposition"]),
                "scope": str(last["scope"]),
                "observed_at_ms": int(last["observed_at_ms"]),
            }
        )
        return fields

    def close(self) -> None:
        """Close the chain and ledger on their owning thread, then stop it."""

        def _teardown() -> None:
            for handle in (self._ledger, self._chain):
                if handle is None:
                    continue
                try:
                    handle.close()
                except Exception as exc:  # pragma: no cover - teardown detail
                    logger.info(
                        "[evidence] an evidence handle did not close cleanly (%s)",
                        safe_failure_reason(exc),
                    )
            self._chain = None
            self._ledger = None
            self._ingest = None
            self._device_key = None

        self._executor.close(teardown=_teardown)


def _registration_fields(
    status: RegistrationStatus, pending_since_ms: int | None, at_ms: int
) -> dict[str, Any]:
    """`registration_status`, `registration_pending_since_ms` and the overdue flag."""
    pending = status is RegistrationStatus.PENDING_CONFIRMATION
    since = pending_since_ms if pending else None
    # Overdue once the bound has elapsed, at the bound itself. A sealing time
    # later than the clock means the clock stepped back and the time spent
    # pending cannot be measured. Reported overdue rather than not: the flag
    # exists to surface a stall, and `false` would hide one for as long as the
    # step was large.
    return {
        "registration_status": status.value,
        "registration_pending_since_ms": since,
        "registration_confirmation_overdue": bool(
            since is not None
            and (at_ms < since or at_ms - since >= CONFIRMATION_OVERDUE_MS)
        ),
    }


#: Stored on the action row when attestation is refused for good. A closed
#: value rather than free text, so an operator query can find every row in this
#: state without matching prose.
AUTHORITY_UNAVAILABLE_REASON = "authority_unavailable"


class AuthorityUnavailableError(Exception):
    """A row's licence cannot be recovered, so it must not be sealed.

    Raised rather than returning a payload without `authority`, because
    `evidence/v3` requires the field: a row emitted without it is one a verifier
    must treat as licensing-unknown and must not present as a protection action.
    Refusing to sign leaves the action row intact and the gap visible, which is
    the honest outcome for a row whose authority was never recorded.
    """


#: Exact field sets per authority kind, from `evidence/v3`. Every field is
#: required and no other is permitted, so there is no extension point.
_AUTHORITY_KINDS: dict[str, frozenset[str]] = {
    "tier_c_approval": frozenset({"proposal_id"}),
    "tier_d_profile": frozenset({"profile_id", "zone_id", "binding_seq"}),
    "tier_d_qualification": frozenset(
        {"profile_id", "zone_id", "binding_seq", "fixture_hash"}
    ),
    "tier_d_legacy_skill": frozenset({"skill_name", "skill_version", "trigger_name"}),
}

#: Which licence may stand for which tier. Tier C is an operator's scoped
#: approval; Tier D is a release-owned safety condition, in one of the three
#: forms the contract defines. No tier admits another's licence, and no other
#: tier reaches the evidence path at all.
_KINDS_BY_TIER: dict[str, frozenset[str]] = {
    "C": frozenset({"tier_c_approval"}),
    "D": frozenset({"tier_d_profile", "tier_d_qualification", "tier_d_legacy_skill"}),
}

_PROPOSAL_ID = re.compile(r"^[A-Z0-9]{8}\Z")
_PROFILE_ID = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\.v[1-9][0-9]*\Z")
_SKILL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_FIXTURE_HASH = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
_INTEGER_MAX = 9007199254740991


def _identity_clean(value: str) -> bool:
    return all(
        unicodedata.category(ch) not in _FORBIDDEN_CATEGORIES and ch != "\x7f"
        for ch in value
    )


def _authority_field_fault(field: str, value: Any) -> str | None:
    """Why *value* fails *field*'s grammar, or None when it holds.

    Presence is not enough. A snapshot naming the right fields with a null, an
    empty list and a string where an integer belongs satisfies a presence check
    and is refused by any conforming verifier, so it is refused here instead of
    being signed and discounted later.
    """
    if field == "binding_seq":
        if isinstance(value, bool) or not isinstance(value, int):
            return "binding_seq is not an integer"
        if not 1 <= value <= _INTEGER_MAX:
            return f"binding_seq {value} is outside 1..{_INTEGER_MAX}"
        return None
    if not isinstance(value, str):
        return f"{field} is not a string"
    if field == "proposal_id" and not _PROPOSAL_ID.match(value):
        return "proposal_id does not match ^[A-Z0-9]{8}$"
    if field == "profile_id" and not _PROFILE_ID.match(value):
        return "profile_id fails its owning grammar"
    if field == "fixture_hash" and not _FIXTURE_HASH.match(value):
        return "fixture_hash is not sha256: plus 64 lowercase hex"
    if field == "zone_id" and not value.strip():
        return "zone_id is empty after trimming"
    if field == "skill_name":
        if len(value) > 64:
            return "skill_name exceeds 64 characters"
        if not _SKILL_NAME.match(value):
            return "skill_name fails the manifest name charset"
    if field in {"skill_version", "trigger_name"}:
        if not value.strip():
            return f"{field} is empty"
        if field == "skill_version" and len(value) > 32:
            return "skill_version exceeds 32 characters"
        if not _identity_clean(value):
            return f"{field} carries a forbidden character category"
    return None


def _authority_grammar_fault(authority: dict[str, Any]) -> str | None:
    """The first rule this authority object breaks, in contract order."""
    kind = authority.get("kind")
    if not isinstance(kind, str) or kind not in _AUTHORITY_KINDS:
        return f"kind {kind!r} is absent, not a string, or outside the vocabulary"
    required = _AUTHORITY_KINDS[kind]
    present = set(authority) - {"kind"}
    missing = sorted(required - present)
    if missing:
        return f"kind {kind!r} is missing {missing}"
    for field in sorted(required):
        fault = _authority_field_fault(field, authority[field])
        if fault is not None:
            return fault
    foreign = sorted(present - required)
    if foreign:
        return f"kind {kind!r} carries fields it does not permit: {foreign}"
    return None


def _authority_snapshot(action_row: dict[str, Any]) -> dict[str, Any]:
    """The licence this action was dispatched under, replayed from the row.

    Never reconstructed. The skill, profile or binding loaded now may not be the
    one that licensed the action, and after a restart it frequently is not, so
    anything derived from present state would be a different claim wearing the
    same field name.
    """
    raw = action_row.get("authority_json")
    if raw in (None, ""):
        raise AuthorityUnavailableError(
            "the action row carries no authority snapshot, so the licence that "
            "permitted it cannot be recovered"
        )
    try:
        authority = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise AuthorityUnavailableError(
            f"the action row's authority snapshot is not readable JSON ({exc})"
        ) from exc
    if not isinstance(authority, dict):
        raise AuthorityUnavailableError(
            "the action row's authority snapshot is not an object"
        )
    fault = _authority_grammar_fault(authority)
    if fault is not None:
        raise AuthorityUnavailableError(
            f"the action row's authority snapshot is non-conforming: {fault}"
        )

    # A grammatically valid licence is not thereby the right licence. Without
    # this, a Tier D action carrying a well-formed `tier_c_approval` seals
    # cryptographic evidence that an operator approved a trip no operator was
    # ever asked about — a falsified attribution in the record that exists to
    # be trustworthy about exactly this.
    tier = str(action_row.get("tier", "")).upper()
    permitted = _KINDS_BY_TIER.get(tier)
    if permitted is None:
        raise AuthorityUnavailableError(
            f"tier {tier!r} carries no authority on the evidence path"
        )
    if authority["kind"] not in permitted:
        raise AuthorityUnavailableError(
            f"a Tier {tier} action cannot be licensed by {authority['kind']!r}; "
            f"that tier admits {sorted(permitted)}"
        )
    # `tier_c_approval` attests that an operator approved the proposal. A
    # proposal refused, unanswered or never delivered ran its safe default
    # under no approval, and sealing it under this kind would record the
    # opposite of the operator's decision.
    if authority["kind"] == "tier_c_approval" and action_row.get("approved") not in (
        True,
        1,
    ):
        raise AuthorityUnavailableError(
            "a Tier C action the operator did not approve has no licence: "
            "tier_c_approval attests an approval"
        )

    # Where the snapshot and a query column both name the same fact they must
    # agree. A disagreement means one of them was written from something other
    # than the decision being sealed, and sealing either would publish a licence
    # nothing in the row supports.
    for field, column in (
        ("proposal_id", "proposal_id"),
        ("binding_seq", "binding_seq"),
    ):
        if field in authority and action_row.get(column) not in (None, ""):
            if str(authority[field]) != str(action_row[column]):
                raise AuthorityUnavailableError(
                    f"the authority snapshot's {field} disagrees with the row's "
                    f"{column} column"
                )
    if "trigger_name" in authority and action_row.get("trigger_name"):
        if str(authority["trigger_name"]) != str(action_row["trigger_name"]):
            raise AuthorityUnavailableError(
                "the authority snapshot's trigger_name disagrees with the row's "
                "trigger_name column"
            )
    return authority


def _action_payload(action_row: dict[str, Any], *, reconciled: bool) -> dict[str, Any]:
    """Build the signed payload for one action row.

    Field names and spellings are what a verifier reads, so they are contract
    surface rather than internal detail.

    Raises:
        AuthorityUnavailableError: when the row's licence cannot be replayed.
    """
    payload: dict[str, Any] = {
        "kind": "runtime_action",
        "attestation": "reconciled_late" if reconciled else "at_emission",
        "action_log_id": int(action_row.get("id", 0)),
        "action_name": str(action_row.get("action_name", "")),
        "action_tier": str(action_row.get("tier", "")),
        "executed": bool(action_row.get("executed")),
        "approved": action_row.get("approved"),
        "action_taken": str(action_row.get("action_taken", "")),
        "trigger_name": str(action_row.get("trigger_name", "")),
        "proposal_id": str(action_row.get("proposal_id", "") or ""),
        "correlation_id": str(action_row.get("correlation_id", "") or ""),
        "sensor_id": str(action_row.get("sensor_id", "") or ""),
        "input_attestation_grade": str(
            action_row.get("input_attestation_grade", "unattested") or "unattested"
        ),
        "input_posture": str(action_row.get("input_posture", "") or ""),
        "authority": _authority_snapshot(action_row),
    }
    device_id = str(action_row.get("input_firmware_device_id", "") or "")
    boot_id = action_row.get("input_firmware_boot_id")
    seq = action_row.get("input_firmware_seq")
    if device_id and boot_id is not None and seq is not None:
        # Bound in the same signed payload as the action, so the freshness of
        # the reading that justified it cannot be separated from it later.
        payload["input_firmware_device_id"] = device_id
        payload["input_firmware_boot_id"] = int(boot_id)
        payload["input_firmware_seq"] = int(seq)
    return payload
