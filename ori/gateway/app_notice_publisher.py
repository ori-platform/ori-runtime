# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Hand app-notice/v1's sealed records to the gateway and record what it answers.

Each open attempt is published on `ori/{device_id}/runtime/app-notice` in a
newly signed envelope around the one sealed record. It is published again only
after its silence is recorded `unconfirmed`, with back-off, until the
acknowledgement that ends it or 24 hours past its `created_at_ms`. While the
policy switch is off nothing is published or read, and only the 24 hours
running out is recorded. No outcome here is read by any other channel.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
from collections.abc import Callable
from typing import Any, Unpack

from ori.gateway.paced_publisher import (
    POLL_S,
    BrokerClient,
    PacedPublisher,
    PublisherRoute,
)
from ori.gateway.payload_bounds import APP_NOTICE, APP_NOTICE_ACK, fits
from ori.security.app_notice_record import ALERT_ID
from ori.security.gateway_messages import (
    GatewayMessageAuthError,
    canonical_gateway_json,
)
from ori.security.payload_members import (
    APP_NOTICE_ACK_MEMBERS,
    PayloadMemberError,
    admitted_text,
)
from ori.security.signing_clock import SigningClockUnavailableError

logger = logging.getLogger(__name__)

MESSAGE_TYPE = "app_notice"
ACK_MESSAGE_TYPE = "app_notice_ack"
#: How long a publication waits for its acknowledgement before the attempt is
#: `unconfirmed`, and the first republication's back-off.
ACK_WAIT_S = 60.0
RETRY_MAX_S = 900.0
#: app-notice/v1 *The handover*: past it the runtime publishes the notice no
#: more. Read on the runtime's clock, so a clock correction moves it.
HANDOVER_BOUND_MS = 24 * 60 * 60 * 1000


def retry_delay_s(publications: int) -> float:
    """The back-off after *publications*: doubling from the wait to the ceiling."""
    return min(ACK_WAIT_S * (1 << min(max(publications, 1) - 1, 16)), RETRY_MAX_S)


class AppNoticePublisher(PacedPublisher):
    """Publish open `app` attempts and apply the gateway's acknowledgements."""

    service = "app-notice"
    family = APP_NOTICE
    ack_family = APP_NOTICE_ACK

    def __init__(
        self, *, switch_on: Callable[[], bool], **route: Unpack[PublisherRoute]
    ) -> None:
        super().__init__(**route)
        self._switch_on = switch_on
        #: When each open attempt's wait began, on the monotonic clock: its
        #: last publication, or while none has left, when the session was last
        #: up. An attempt an earlier process published has waited already.
        self._waiting_from: dict[int, float] = {}

    async def record_silence_until(self, shutdown_event: asyncio.Event) -> None:
        """Record silence whether or not a broker session is up, until shutdown."""
        while not shutdown_event.is_set():
            try:
                await self.record_silence()
            except Exception:
                logger.exception("[app-notice] a silence pass failed")
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(shutdown_event.wait(), POLL_S)

    async def record_silence(self) -> None:
        """Record `unconfirmed` for each attempt whose wait has passed, and end
        each one past its 24 hours, `unconfirmed` where nothing is recorded.

        While the switch is off only the 24 hours are read.
        """
        switch_on = self._switch_on()
        rows = await self._open_rows()
        for row in rows:
            record_id = int(row["record_id"])
            if self._past_bound(row):
                await self._store.record_app_notice_silence(record_id, end=True)
            elif row["unconfirmed"] or not switch_on:
                continue
            elif not row["publications"] and self.connected:
                # Queued behind the pace, not unanswered.
                self._waiting_from[record_id] = self._monotonic()
            elif self._waited(row) >= ACK_WAIT_S:
                await self._store.record_app_notice_silence(record_id, end=False)

    async def publish_due(self, client: BrokerClient) -> int:
        """Publish first publications, oldest first, then due republications."""
        if self._monotonic() < self._ready_at:
            return 0
        rows = [row for row in await self._open_rows() if not self._past_bound(row)]
        due = [row for row in rows if not row["publications"]]
        due += sorted(
            (
                row
                for row in rows
                if row["publications"]
                and self._waited(row) >= retry_delay_s(int(row["publications"]))
            ),
            key=self._waited,
            reverse=True,
        )
        published = 0
        for row in due:
            # The switch is read at each publication, and the store refuses one
            # whose earlier publication is still answerable.
            if not self._pace_allows() or not self._switch_on():
                break
            try:
                payload = await self._payload(row)
            except SigningClockUnavailableError:
                self._log.warn("clock", "[app-notice] the signing clock is unavailable")
                break
            if payload is None:
                continue
            # Counted before the bytes leave, so an acknowledgement that
            # overtakes the call finds its publication.
            if not await self._store.count_app_notice_publication(row["record_id"]):
                continue
            self._waiting_from[int(row["record_id"])] = self._monotonic()
            accepted = await self._publish(client, payload)
            published += 1
            if not accepted:
                break
        return published

    async def _payload(self, row: dict[str, Any]) -> bytes | None:
        """The notice in a newly signed envelope, or None when it cannot leave.

        Raises `SigningClockUnavailableError` while there is no time to sign at.
        """
        record = await self._store.app_notice_record(row["record_id"])
        if record is None:
            return None
        signed = self._auth.sign(
            {
                "v": 1,
                "message_type": MESSAGE_TYPE,
                "device_id": self._device_id,
                "alert_id": row["alert_id"],
                "record_b64": base64.b64encode(record).decode("ascii"),
            },
            message_type=MESSAGE_TYPE,
        )
        payload = canonical_gateway_json(signed).encode("utf-8")
        if not fits(APP_NOTICE, payload):
            self._log.warn("size", "[app-notice] a notice is past the topic's maximum")
            return None
        return payload

    async def _open_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = await self._store.open_app_notices()
        # The two passes interleave, so this read can predate an attempt the
        # other one published: only ids older than its newest are known ended.
        known = {int(row["record_id"]) for row in rows}
        newest = max(known, default=0)
        for record_id in self._waiting_from.keys() - known:
            if record_id < newest:
                del self._waiting_from[record_id]
        now = self._monotonic()
        for row in rows:
            self._waiting_from.setdefault(
                int(row["record_id"]),
                float("-inf") if row["publications"] else now,
            )
        return rows

    def _waited(self, row: dict[str, Any]) -> float:
        now = self._monotonic()
        return now - self._waiting_from.get(int(row["record_id"]), now)

    def _past_bound(self, row: dict[str, Any]) -> bool:
        return self._now() - int(row["created_at_ms"]) >= HANDOVER_BOUND_MS

    async def handle_ack(self, payload: bytes | str) -> str:
        try:
            decoded = admitted_text(payload, defined=APP_NOTICE_ACK_MEMBERS)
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
        if not _well_formed(members) or not self._switch_on():
            return "ignored"
        alert_id = str(members["alert_id"])
        # An acknowledgement for nothing held adds no state, replay record
        # included (gateway-api/v2 Payload Volume).
        row = await self._store.awaited_app_notice(alert_id)
        if row is None or self._past_bound(row):
            return "ignored"
        try:
            await self._auth.commit_async(claim)
        except GatewayMessageAuthError as exc:
            return f"refused: unauthenticated ({exc})"
        recorded: str | None = await self._store.settle_app_notice(
            alert_id, accepted=members["outcome"] == "accepted"
        )
        return recorded or "ignored"


def _well_formed(members: dict[str, Any]) -> bool:
    """Whether an authenticated acknowledgement is one v1 lets the runtime read:
    a known outcome, and a refusal under any reason, known or not."""
    version, alert_id = members.get("v"), members.get("alert_id")
    outcome, reason = members.get("outcome"), members.get("reason")
    return (
        version == 1
        and isinstance(version, int)
        and not isinstance(version, bool)
        and members.get("message_type") == ACK_MESSAGE_TYPE
        and isinstance(alert_id, str)
        and ALERT_ID.fullmatch(alert_id) is not None
        and isinstance(reason, str)
        and (outcome == "refused" or (outcome == "accepted" and not reason))
    )
