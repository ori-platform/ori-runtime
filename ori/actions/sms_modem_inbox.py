# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The modem receive ingress: SMS read from the runtime's own GSM modem.

runtime-config/v2's `actions.sms.gsm.receive` and tier-c-approvers/v2's "SMS
received through the modem". Each poll lists and deletes what the modem holds,
then judges it: a part is decoded, its sender refused at once unless it is
E.164, and a concatenated message is handed on only once every part has been
read. The ingress is fixed by where the message was read, never by anything it
carries, and no replay record is kept: a repeat is decided as any reply is.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Final

from ori.actions.sms_pdu import (
    Concatenation,
    DeliverPart,
    ListedPdu,
    PduRefusedError,
    decode_deliver,
)
from ori.hal.base import HardwareCircuitBreaker
from ori.reasoning.approval_bounds import MAX_PROPOSAL_LIFETIME_S
from ori.security.approvers.forms import is_e164

logger = logging.getLogger(__name__)

POLL_INTERVAL_S: Final = 5.0
#: A message longer than an approval reply may be is refused downstream, so no
#: more parts than such a reply needs in UCS-2 (67 characters a part) are held.
MAX_PARTS: Final = 8
#: Incomplete messages held at once; the oldest is dropped to admit another.
MAX_PENDING_MESSAGES: Final = 32
#: Incomplete messages held from one sender; its own oldest is dropped first,
#: so one sender cannot flush the pool alone.
MAX_PENDING_PER_SENDER: Final = 4
#: A message still incomplete after a proposal's longest life can answer
#: nothing, so its parts are dropped.
PENDING_MAX_AGE_S: Final = float(MAX_PROPOSAL_LIFETIME_S)

#: (sender, text) for one complete message from the modem.
Deliver = Callable[[str, str], Awaitable[None]]
_Key = tuple[str, bool, int]


class _Pending:
    __slots__ = ("first_at", "parts", "total")

    def __init__(self, total: int, first_at: float) -> None:
        self.total = total
        self.first_at = first_at
        self.parts: dict[int, str] = {}


class Reassembler:
    """Concatenated parts held until every part of their message is read.

    Parts belong together when they share a sender and a concatenation
    reference. A part that contradicts its message, by another total or a
    sequence already held, drops the whole message: it is never judged.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._pending: dict[_Key, _Pending] = {}

    def add(self, part: DeliverPart) -> str | None:
        """The whole text once *part* completes its message, else None."""
        joined = part.concatenation
        if joined is None or joined.total == 1:
            return part.text
        if joined.total > MAX_PARTS:
            raise PduRefusedError("too_many_parts")
        now = self._clock()
        self._expire(now)
        key = (part.sender, joined.wide_reference, joined.reference)
        held = self._pending.get(key)
        if held is None:
            own = [k for k in self._pending if k[0] == part.sender]
            if len(own) >= MAX_PENDING_PER_SENDER:
                self._drop_oldest(own)
            elif len(self._pending) >= MAX_PENDING_MESSAGES:
                self._drop_oldest(list(self._pending))
            held = self._pending[key] = _Pending(joined.total, now)
        if not _fits(held, joined):
            del self._pending[key]
            raise PduRefusedError("parts_inconsistent")
        held.parts[joined.sequence] = part.text
        if len(held.parts) < held.total:
            return None
        del self._pending[key]
        return "".join(held.parts[n] for n in range(1, held.total + 1))

    @property
    def pending(self) -> int:
        return len(self._pending)

    def _drop_oldest(self, keys: list[_Key]) -> None:
        del self._pending[min(keys, key=lambda k: self._pending[k].first_at)]

    def _expire(self, now: float) -> None:
        for key in [
            k for k, p in self._pending.items() if now - p.first_at > PENDING_MAX_AGE_S
        ]:
            del self._pending[key]


def _fits(held: _Pending, joined: Concatenation) -> bool:
    return held.total == joined.total and joined.sequence not in held.parts


class ModemInbox:
    """Polls the modem and hands each complete message to *deliver*.

    *read* lists and deletes what the modem holds, off the event loop, inside
    the breaker. A message deleted and not stored, at a stop or by a refusal
    or failure downstream, is lost, which approves and enrols nothing.
    """

    def __init__(
        self,
        read: Callable[[], Awaitable[list[ListedPdu]]],
        deliver: Deliver,
        *,
        interval_s: float = POLL_INTERVAL_S,
        clock: Callable[[], float] = time.monotonic,
        breaker: HardwareCircuitBreaker | None = None,
    ) -> None:
        self._read = read
        self._deliver = deliver
        self._interval_s = interval_s
        self._parts = Reassembler(clock)
        self._breaker = breaker or HardwareCircuitBreaker("sms-modem-receive", {})
        self._clock = clock
        self._warned_at = float("-inf")
        self.refusals: Counter[str] = Counter()

    async def serve_until(self, shutdown: asyncio.Event) -> None:
        while not shutdown.is_set():
            await self.poll()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(shutdown.wait(), self._interval_s)

    async def poll(self) -> int:
        """Read once and deliver every message it completes; how many."""
        try:
            async with self._breaker:
                listed = await self._read()
        except Exception as exc:
            if self._clock() - self._warned_at >= 60.0:  # a dead modem, once a minute
                self._warned_at = self._clock()
                logger.warning(
                    "[sms-modem] the modem could not be read (%s); no SMS is "
                    "received until it can be",
                    type(exc).__name__,
                )
            return 0
        refused: Counter[str] = Counter()
        delivered = 0
        for entry in listed:
            try:
                part = decode_deliver(entry.pdu_hex, entry.tpdu_length)
                # The ingress refuses a sender before anything reads registry
                # state, and before its part is held.
                if not is_e164(part.sender):
                    raise PduRefusedError("sender_not_international")
                text = self._parts.add(part)
            except PduRefusedError as refusal:
                refused[refusal.reason] += 1
                continue
            if text is None:
                continue
            try:
                await self._deliver(part.sender, text)
                delivered += 1
            except Exception as exc:
                logger.error(
                    "[sms-modem] a received SMS could not be applied (%s); it "
                    "changes nothing",
                    type(exc).__name__,
                )
        for reason, count in sorted(refused.items()):
            # Never the text: it can carry a possession code.
            logger.warning("[sms-modem] %d received SMS refused (%s)", count, reason)
        self.refusals.update(refused)
        return delivered
