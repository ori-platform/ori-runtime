# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The ask of one open approval proposal, and its resend to each recipient
whose own send no provider accepted.

A resend carries the same alert, so the same `proposal_id` and expiry, and
goes only to recipients first asked, still enrolled and not yet sent an
accepted ask. It is bounded,
backs off, never starts past the deadline, and stops when the proposal
closes. It lives in memory only: a restart aborts the proposal and nothing
resurrects its ask. A resend confers no authority; every reply is still
admitted under the checks in force when it arrives.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any, Final, NamedTuple

from ori.actions.alert_delivery import AlertSendReceipt, coerce_alert_send_receipt
from ori.security.approvers.forms import address_channel

logger = logging.getLogger(__name__)

# Seconds before each resend: bounded, backing off, so a refused ask never
# floods an operator. The sum is beyond any approval window.
RESEND_DELAYS_S: Final[tuple[float, ...]] = (5.0, 15.0, 30.0, 60.0, 120.0, 240.0)


class SentAsk(NamedTuple):
    """One round of sends: the receipt that speaks for it, and the recipients
    whose own send was not accepted."""

    receipt: AlertSendReceipt
    refused: tuple[str, ...]


Send = Callable[[tuple[str, ...]], Awaitable[SentAsk]]
Recipients = Callable[[], Awaitable[str | tuple[str, ...]]]


def _as_tuple(recipients: str | tuple[str, ...]) -> tuple[str, ...]:
    if isinstance(recipients, str):
        return (recipients,) if recipients else ()
    return tuple(recipients)


async def submit_ask(
    sender: Any, alert: Any, to: tuple[str, ...], channel: str, action: str
) -> SentAsk:
    """Send the ask to each recipient; its receipt is accepted if any
    provider accepted it.

    A Tier C ask goes to each approver on that approver's own channel, never
    failing over to another: no reply of theirs could come back there, and its
    reply code would travel a path they never chose (tier-c-approvers/v2).
    """
    receipt = AlertSendReceipt.refused(channel=channel, error="approval_not_submitted")
    if sender is None:
        return SentAsk(receipt, to)
    refused: list[str] = []
    tier_c = getattr(alert, "tier_c_ask", False) is True
    exact = getattr(sender, "send_exact", None) if tier_c else None
    for to_number in to:
        try:
            sent = coerce_alert_send_receipt(
                await exact(
                    alert=alert,
                    to_number=to_number,
                    channel=address_channel(to_number),
                )
                if exact is not None
                else await sender.send(alert=alert, to_number=to_number),
                fallback_channel=channel,
            )
        except Exception:
            logger.exception("failed to send approval request for action=%r", action)
            sent = AlertSendReceipt.refused(channel=channel, error="sender_raised")
        if not sent.accepted:
            refused.append(to_number)
        receipt = receipt if receipt.accepted else sent
    return SentAsk(receipt, tuple(refused))


class ApprovalAsk:
    """A proposal's ask: the first accepted receipt, or the first ask's."""

    def __init__(self, sent: SentAsk) -> None:
        self.receipt, self._refused = sent
        self._task: asyncio.Task[None] | None = None

    def resend(
        self,
        send: Send,
        recipients: Recipients,
        deadline: float,
        clock: Callable[[], float],
    ) -> None:
        """Start resending to each refused recipient until theirs is accepted."""
        if self._task is not None or not self._refused:
            return
        self._task = asyncio.create_task(
            self._resend(send, recipients, deadline, clock),
            name="approval-ask-resend",
        )

    def stop(self) -> None:
        """The proposal closed: no further resend starts."""
        if self._task is not None and not self._task.done():
            self._task.cancel()

    async def _resend(
        self,
        send: Send,
        recipients: Recipients,
        deadline: float,
        clock: Callable[[], float],
    ) -> None:
        for delay in RESEND_DELAYS_S:
            await asyncio.sleep(delay)
            try:
                enrolled = _as_tuple(await recipients())
            except Exception:
                logger.exception("approval ask: the recipients could not be re-read")
                continue
            if clock() >= deadline:
                return
            # Only someone first asked and still enrolled: a revoked approver
            # is not asked again, and nobody new is asked mid-proposal.
            to = tuple(r for r in self._refused if r in enrolled)
            if not to:
                continue
            try:
                receipt, refused = await send(to)
            except Exception:
                logger.exception("approval ask: a resend raised")
                continue
            if receipt.accepted and not self.receipt.accepted and clock() < deadline:
                # A refused resend adds nothing to the first ask's receipt,
                # which may be the only one that is ambiguous; one accepted
                # only after the deadline asked nothing that could be answered.
                self.receipt = receipt
            self._refused = tuple(
                r for r in self._refused if r not in to or r in refused
            )
            if not self._refused:
                return
