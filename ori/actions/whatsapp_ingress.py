# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The runtime's WhatsApp poll as the authenticated `whatsapp` ingress.

tier-c-approvers/v2, *WhatsApp received through the provider poll*. Every
record reaching this ingress passed the provider's checks on its own fields
(`admitted_record`); its sender is checked again here. It is then routed on
its text, whether or not a proposal is open:

- a code alone, from a number with a candidate awaiting possession, goes to
  the approver registry;
- a registry text (`ORI-POSSESS-V1`, `ORI-ENROL-V1`) means nothing here, and a
  remote command is the approval listener's to judge;
- any other text is stored as an approval reply only from an active
  `whatsapp` approver, under the SMS ingresses' bounds, for the proposal
  listener to read. Nobody else's is kept.

One request asks for every sender at once, so none waits on another's turn.
When it comes back full, whatever filled it could hide an approver's reply, so
each active approver and each candidate is then asked for alone.

A reply past its sender's rate, or the ingress's, is not refused: a backlog
arrives in one read, however slowly it was sent. It waits for the rate to
refill, with its sender's later records behind it.

Each request reaches back past the newest record already handled by the clock
skew allowance; what it returns again is passed over by its provider ID.
Expiry is judged where a reply is admitted, never by a provider time.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any, Final

from ori.actions.alert_delivery import InboundWhatsAppMessage
from ori.actions.sms import (
    ALLOWLISTED_RATE,
    INBOUND_RETENTION_MS,
    MAX_UNCONSUMED_PER_SENDER,
    RATE_REFUSALS,
    ApprovalIngress,
)
from ori.actions.whatsapp import CLOCK_SKEW_MS, WhatsAppAction
from ori.security.approvers.forms import PhoneIngress, phone_address, whatsapp_number
from ori.security.approvers.registry import is_registry_text, whatsapp_code_in
from ori.security.remote_commands.commands import extract_remote_command_payload
from ori.utils.ascii_text import ASCII_WHITESPACE
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

CHANNEL: Final = PhoneIngress.WHATSAPP_POLL.channel
#: The pause between polls; the provider bounds its own request rate.
POLL_INTERVAL_S: Final = 5.0


class WhatsAppPollIngress:
    """Poll the provider and route each admitted record once per run."""

    def __init__(
        self,
        action: WhatsAppAction,
        store: Any,
        approvers: Callable[[], Any],
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.action = action
        self._store = store
        self._approvers = approvers
        # Every record dated before this is handled, or older than the run.
        self._floor_ms = now_ms() - CLOCK_SKEW_MS
        # Provider ID to the record's own time, while a request can return it.
        self._handled: dict[str, int] = {}
        self._replies = ApprovalIngress(frozenset(), clock=clock)
        self._clock = clock
        self._cut_logged_at = float("-inf")
        # Approvers the shared rate holds, in the order they are served next.
        self._waiting: dict[str, None] = {}

    async def serve_until(self, stop: asyncio.Event) -> None:
        """Poll until *stop* is set; a failed poll is logged and retried."""
        while not stop.is_set():
            try:
                await self.poll_once()
            except Exception as exc:
                logger.error(
                    "[whatsapp] a poll failed (%s); what it did not apply is read "
                    "again",
                    type(exc).__name__,
                )
            try:
                await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL_S)
            except asyncio.TimeoutError:
                pass

    async def poll_once(self) -> None:
        """Read what arrived since the last poll and route each new record.

        The floor stays behind every record still held, and stays put while a
        number could not be read, so both are read again. A record older than any
        listener could wait for is given up with what it holds back.
        """
        service = self._approvers()
        if service is None:
            return  # Nothing could be admitted; it stays with the provider.
        # Never ahead of this clock, which may have been set back since.
        since = min(self._floor_ms, now_ms() - CLOCK_SKEW_MS)
        self._handled = {sid: at for sid, at in self._handled.items() if at >= since}
        page = await self.action.read_inbound(since)
        if page is None:
            return
        read_all, held = True, list[int]()
        if not page.partial:
            held += await self._apply(page.records, since, service)
        else:
            numbers = frozenset().union(*await self._numbers(service))
            for number in sorted(sorted(numbers), key=self._turn()):
                own = await self.action.read_inbound(
                    since, phone_address(CHANNEL, number)
                )
                if own is None:
                    read_all = False
                    continue
                held += await self._apply(own.records, since, service)
                if own.partial and self._clock() - self._cut_logged_at >= 60.0:
                    self._cut_logged_at = self._clock()
                    logger.warning(
                        "[whatsapp] one sender filled a read; only its newest "
                        "messages were read"
                    )
        if page.newest_ms is None:
            return
        behind = page.newest_ms - INBOUND_RETENTION_MS
        if read_all:
            behind = max(behind, min((page.newest_ms, *held)))
        self._floor_ms = max(self._floor_ms, behind - CLOCK_SKEW_MS)

    def _turn(self) -> Callable[[str | None], int]:
        """A sort key: the senders waiting now, in their turn, then the rest."""
        places = {sender: place for place, sender in enumerate(self._waiting)}
        return lambda sender: places.get(sender or "", len(places))

    async def _numbers(self, service: Any) -> tuple[frozenset[str], frozenset[str]]:
        numbers: tuple[
            frozenset[str], frozenset[str]
        ] = await self._store.phone_channel_numbers(CHANNEL, service.registry)
        return numbers

    async def _apply(
        self,
        records: tuple[InboundWhatsAppMessage, ...],
        since: int,
        service: Any,
    ) -> list[int]:
        """Route each new record, oldest first; the times of those still held.

        One that fails, or that a rate holds, holds back only its own sender's
        later records, so they are never applied ahead of it. Those the shared
        rate holds are served first, in turn, so approvers who fill it at every
        poll do not keep another waiting.
        """
        held: dict[str, int] = {}
        approvers, pending = await self._numbers(service)
        turn = self._turn()
        for record in sorted(
            records, key=lambda r: turn(whatsapp_number(r.from_number))
        ):
            sid = record.provider_message_id
            sender = whatsapp_number(record.from_number)
            if record.received_at_ms < since or sid in self._handled or sender is None:
                continue
            if sender in held:
                continue
            try:
                if not await self._route(
                    service, sender, record.body, approvers, pending
                ):
                    held[sender] = record.received_at_ms
                    continue
            except Exception as exc:
                held[sender] = record.received_at_ms
                logger.error(
                    "[whatsapp] a message could not be applied (%s); it is read again",
                    type(exc).__name__,
                )
                continue
            self._handled[sid] = record.received_at_ms
            self._waiting.pop(sender, None)
        return list(held.values())

    async def _route(
        self,
        service: Any,
        sender: str,
        text: str,
        approvers: frozenset[str],
        pending: frozenset[str],
    ) -> bool:
        """Whether the message is dealt with; False while a rate holds it."""
        if whatsapp_code_in(text) is not None:
            if sender in pending:
                # Raw: the registry judges it exactly.
                await service.phone_text(CHANNEL, sender, text, authenticated=True)
            return True
        message = text.strip(ASCII_WHITESPACE)
        if not message or not _storable(message) or is_registry_text(message):
            return True
        if extract_remote_command_payload({"text": message}, channel=CHANNEL):
            return True
        refusal = self._replies.refusal(
            sender, message, PhoneIngress.WHATSAPP_POLL, approvers
        )
        held = refusal in RATE_REFUSALS
        if refusal == ALLOWLISTED_RATE:
            self._waiting.setdefault(sender)  # keeps a place it already has
        if refusal is not None:
            count = self._replies.take_log_line(refusal)
            if count and held:
                logger.warning(
                    "[whatsapp] approvers' messages are waiting for the rate limit "
                    "(%s); they are read again",
                    refusal,
                )
            elif count:
                logger.warning(
                    "[whatsapp] %d message(s) not kept as an approver's reply (%s) "
                    "since the last report",
                    count,
                    refusal,
                )
            return not held
        await self._store.store_incoming_message(
            channel=CHANNEL,
            from_number=sender,
            message=message,
            ingress=PhoneIngress.WHATSAPP_POLL,
            keep_unconsumed=MAX_UNCONSUMED_PER_SENDER,
            retain_ms=INBOUND_RETENTION_MS,
        )
        return True


def _storable(text: str) -> bool:
    """Whether UTF-8 carries *text*: a lone surrogate, which a provider's JSON
    can hold, decides nothing and no store takes it."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


__all__ = ["CHANNEL", "POLL_INTERVAL_S", "WhatsAppPollIngress"]
