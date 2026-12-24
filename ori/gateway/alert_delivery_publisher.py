# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Sign alert-delivery/v1's queued reports and carry them to the gateway.

Each queued report is signed once under the report key, the evidence device
key, and published with exactly those bytes on
`ori/{device_id}/runtime/alert-delivery` at QoS 1, not retained, until the
gateway's authenticated `queued` acknowledgement on `.../ack` retires it.
PUBACK retires nothing. Republication backs off per record, within the pace
`paced_publisher` keeps.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Callable, Mapping
from typing import Any, Protocol, Unpack

from ori.gateway.paced_publisher import BrokerClient, PacedPublisher, PublisherRoute
from ori.gateway.payload_bounds import ALERT_DELIVERY, ALERT_DELIVERY_ACK
from ori.security.alert_delivery_record import (
    KIND_SUBMISSION,
    KIND_TALLY,
    V1,
    V3,
    AlertDeliveryRecordError,
    previous_month,
    report_month,
)
from ori.security.gateway_messages import (
    GatewayMessageAuthError,
)
from ori.security.payload_members import (
    ALERT_DELIVERY_ACK_MEMBERS,
    PayloadMemberError,
    admitted_text,
)
from ori.security.posture import key_identity
from ori.security.signing_clock import SigningClockUnavailableError
from ori.utils.coalesced_log import CoalescedWarning

logger = logging.getLogger(__name__)

ACK_MESSAGE_TYPE = "alert_delivery_ack"
#: Republication back-off: doubling from the base to the ceiling.
RETRY_BASE_S = 30.0
RETRY_MAX_S = 900.0
#: alert-delivery/v1 Withholding tallies: one snapshot per key per minute.
TALLY_INTERVAL_MS = 60_000
SIGN_BATCH = 32
PUBLISH_BATCH = 64
#: Refusals the gateway gives for the record itself; any other is retryable.
TERMINAL_REASONS = frozenset({"not_canonical", "malformed", "device_mismatch"})
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def record_digest(record: bytes) -> str:
    """`sha256:` and the hex SHA-256 of a record's exact bytes."""
    return "sha256:" + hashlib.sha256(record).hexdigest()


def retry_due(attempts: int, last_ms: int | None, at_ms: int) -> bool:
    """Whether a record's next publication is due under its back-off."""
    if attempts <= 0 or last_ms is None or at_ms < last_ms:
        return True
    delay_s = min(RETRY_BASE_S * (1 << min(attempts - 1, 16)), RETRY_MAX_S)
    return at_ms - last_ms >= delay_s * 1000


#: The first gateway release that takes a `v` 3 record; None while none does.
V3_GATEWAY_RELEASE: str | None = None


def report_version(floor: str | None) -> int:
    """The `v` every report is signed at under the gateway *floor*.

    alert-delivery/v3 *Versions*: 3 only where the named floor takes it.
    """
    if floor is None or V3_GATEWAY_RELEASE is None:
        return V1
    return V3 if _release(floor) >= _release(V3_GATEWAY_RELEASE) else V1


def _release(tag: str) -> tuple[int, ...]:
    """A release tag's order, `vMAJOR.MINOR.PATCH`."""
    return tuple(int(part) for part in tag.removeprefix("v").split("."))


class ReportSigner(Protocol):
    def posture_public_key(self) -> bytes | None:
        """The report key's raw 32 bytes, or None while it is not loaded."""

    def sign_alert_delivery_record(
        self, members: Mapping[str, object], version: int = 1
    ) -> bytes | None:
        """The signed record at *version*, or None while the key is not loaded."""


class AlertReportSigning:
    """Signs each queued report once, under the key of its own epoch."""

    def __init__(
        self,
        store: Any,
        *,
        device_id: str,
        signer: ReportSigner,
        issue_time: Callable[[], int],
        version: int = V1,
    ) -> None:
        self._store = store
        self._version = version
        self._device_id = str(device_id)
        self._signer = signer
        self._issue_time = issue_time
        self._skipped = CoalescedWarning(logger)

    def key_identity(self) -> str | None:
        """The loaded report key's identity, or None while none is loaded."""
        key = self._signer.posture_public_key()
        return None if key is None else key_identity(key)

    async def sign_pending(self) -> int:
        """Sign what is queued and due; how many records were signed."""
        identity = self.key_identity()
        if identity is None:
            self._skipped.warn("key", "[alert-delivery] the report key is not loaded")
            return 0
        if await self._store.refuse_after_reset():
            # alert-delivery/v1 *Destructive reset*: no key signs until the
            # re-commission act; a rotation does not end it.
            self._skipped.warn(
                "reset", "[alert-delivery] the store was reset; no report is signed"
            )
            return 0
        try:
            now = self._issue_time()
        except SigningClockUnavailableError:
            self._skipped.warn(
                "clock", "[alert-delivery] the signing clock is unavailable"
            )
            return 0
        # One month window for the pass: what it prunes to is what it signs.
        month = report_month(now)
        months = (month, previous_month(month))
        await self._store.prune_withheld_tallies(months)
        while await self._store.queue_alert_observations(identity, self._version):
            pass
        signed = 0
        for row in await self._store.unsigned_alert_reports(SIGN_BATCH):
            if row["key_identity"] not in (None, identity):
                # Its epoch's key is not the one loaded: never signed under it.
                await self._store.drop_unreported_alert_report(row["queue_id"])
                continue
            record = self._sign(_submission_members(self._device_id, row))
            if record is None:
                return signed
            if not record:
                await self._store.drop_unreported_alert_report(row["queue_id"])
                continue
            if await self._store.store_signed_alert_report(
                row["queue_id"],
                record=record,
                digest=record_digest(record),
                key_identity=identity,
            ):
                signed += 1
            else:
                await self._store.drop_unreported_alert_report(row["queue_id"])
        for tally in await self._store.due_tally_snapshots(
            identity, now, TALLY_INTERVAL_MS, months
        ):
            members = _tally_members(self._device_id, tally)
            record = self._sign(members)
            if record is None:
                return signed
            if not record:
                continue
            await self._store.store_tally_snapshot(
                key_identity=identity,
                channel=tally["channel"],
                alert_class=tally["class"] or None,
                reason=tally["reason"],
                month=tally["month"],
                count=int(tally["count"]),
                record=record,
                digest=record_digest(record),
                signed_at_ms=int(str(members["issued_at_ms"])),
            )
            signed += 1
        return signed

    def _sign(self, members: dict[str, object]) -> bytes | None:
        """The record; None when signing cannot happen now, b"" when never."""
        try:
            members["issued_at_ms"] = self._issue_time()
        except SigningClockUnavailableError:
            return None
        try:
            return self._signer.sign_alert_delivery_record(members, self._version)
        except AlertDeliveryRecordError as exc:
            self._skipped.warn(
                str(exc),
                "[alert-delivery] a record its version refuses is unreported: %s",
                exc,
            )
            return b""


def _submission_members(device_id: str, row: Mapping[str, Any]) -> dict[str, object]:
    return {
        "kind": KIND_SUBMISSION,
        "device_id": device_id,
        "alert_id": row["report_alert_id"],
        "notice": row["notice"],
        "class": row["alert_class"],
        "channel": row["channel"],
        "delivery_attempt_id": row["delivery_attempt_id"],
        "attempt_seq": int(row["attempt_seq"]),
        "attempted_at_ms": int(row["attempted_at_ms"]),
        "observation_seq": int(row["observation_seq"]),
        "prior_outcome": row["prior_outcome"],
        "outcome": row["outcome"],
        "detail": row["detail"],
    }


def _tally_members(device_id: str, row: Mapping[str, Any]) -> dict[str, object]:
    return {
        "kind": KIND_TALLY,
        "device_id": device_id,
        "channel": row["channel"],
        "class": row["class"] or None,
        "reason": row["reason"],
        "month": row["month"],
        "count": int(row["count"]),
    }


class AlertDeliveryPublisher(PacedPublisher):
    """Publish signed reports and apply the gateway's acknowledgements."""

    service = "alert-delivery"
    family = ALERT_DELIVERY
    ack_family = ALERT_DELIVERY_ACK

    def __init__(
        self, *, signing: AlertReportSigning, **route: Unpack[PublisherRoute]
    ) -> None:
        super().__init__(**route)
        self._signing = signing

    async def publish_due(self, client: BrokerClient) -> int:
        """Sign what is due, then publish what is due within the pace."""
        if self._monotonic() < self._ready_at:
            return 0
        await self._signing.sign_pending()
        published = 0
        at_ms = self._now()
        for row in await self._store.signed_alert_reports(PUBLISH_BATCH):
            if not retry_due(int(row["attempts"]), row["last_attempt_ms"], at_ms):
                continue
            if not self._pace_allows():
                break
            # Recorded before the bytes leave: an acknowledgement that overtakes
            # the call still finds the record held.
            await self._store.mark_alert_report_offered(row["id"], at_ms)
            accepted = await self._publish(client, bytes(row["record"]))
            published += 1
            if not accepted:
                break
        return published

    async def handle_ack(self, payload: bytes | str) -> str:
        try:
            decoded = admitted_text(payload, defined=ALERT_DELIVERY_ACK_MEMBERS)
        except PayloadMemberError as exc:
            return f"refused: {exc.reason}"
        try:
            claim = await self._auth.authenticate_async(
                decoded,
                message_type=ACK_MESSAGE_TYPE,
                expected_device_id=self._device_id,
                now_ms_value=self._now(),
            )
        except GatewayMessageAuthError as exc:
            return f"refused: unauthenticated ({exc})"
        members = claim.payload
        outcome = members.get("outcome")
        reason = members.get("reason", "")
        digest = members.get("record_digest")
        if not (
            isinstance(outcome, str)
            and isinstance(reason, str)
            and isinstance(digest, str)
            and _DIGEST.fullmatch(digest)
        ):
            return "ignored"
        if outcome not in ("queued", "refused") or (outcome == "queued" and reason):
            return "ignored"
        # An acknowledgement for nothing held adds no state, replay record
        # included (gateway-api/v2 Payload Volume).
        if not await self._store.holds_alert_report(digest):
            return "ignored"
        try:
            await self._auth.commit_async(claim)
        except GatewayMessageAuthError as exc:
            return f"refused: unauthenticated ({exc})"
        if outcome == "queued":
            await self._store.retire_alert_report(digest)
            return "retired"
        if reason in TERMINAL_REASONS:
            await self._store.drop_refused_alert_report(digest, reason)
            return "dropped"
        return "retained"
