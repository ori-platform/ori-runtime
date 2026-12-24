# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Failover alert transport wrapper used by approval workflows.

Primary usage:
- send Tier C approval requests via preferred channel
- fall back to the secondary channel on transport failure
- listen for operator responses on both channels concurrently
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from collections.abc import Awaitable, Callable, Collection
from typing import Any, cast

from ori.actions.alert_delivery import (
    AlertDeliveryReceipt,
    AlertSendReceipt,
    InboundApprovalResponse,
    OutboundAlert,
)
from ori.reasoning.capability_posture import CapabilityPosture

logger = logging.getLogger(__name__)

#: The refusal `send` returns when `may_use` allowed no channel: nothing was
#: submitted anywhere, so it is not a delivery failure.
CAP_SPENT = "cap_spent"


class AlertFailoverSender:
    """Wraps SMS and WhatsApp senders with primary/secondary failover.

    *enabled_channels* are the channels the deployment turned on. One it leaves
    out carries nothing, whatever the capability posture says or whether there
    is one yet.
    """

    def __init__(
        self,
        *,
        primary_channel: str,
        sms_sender: Any,
        whatsapp_sender: Any,
        enabled_channels: Collection[str] = ("sms", "whatsapp"),
    ) -> None:
        self._primary_channel = str(primary_channel or "sms").strip().lower()
        self._sms_sender = sms_sender
        self._whatsapp_sender = whatsapp_sender
        self._enabled_channels = frozenset(enabled_channels)
        self._capability_posture: CapabilityPosture | None = None

        if self._primary_channel not in {"sms", "whatsapp"}:
            logger.warning(
                "AlertFailoverSender: unknown primary channel %r; defaulting to sms",
                self._primary_channel,
            )
            self._primary_channel = "sms"

    def update_capability_posture(self, posture: CapabilityPosture | None) -> None:
        self._capability_posture = posture

    def _channel_available(self, channel: str) -> bool:
        if channel not in self._enabled_channels:
            return False
        posture = self._capability_posture
        if posture is None:
            return True
        if channel == "whatsapp":
            return bool(posture.whatsapp_available and posture.internet_available)
        if channel == "sms":
            return bool(posture.sms_available)
        return False

    def _ordered_senders(
        self,
        preferred_channel: str | None = None,
    ) -> list[tuple[str, Any]]:
        preferred = (
            str(preferred_channel).strip().lower()
            if preferred_channel
            else self._primary_channel
        )
        if preferred not in {"sms", "whatsapp"}:
            preferred = self._primary_channel

        primary = (
            ("sms", self._sms_sender)
            if preferred == "sms"
            else ("whatsapp", self._whatsapp_sender)
        )
        secondary = (
            ("whatsapp", self._whatsapp_sender)
            if primary[0] == "sms"
            else ("sms", self._sms_sender)
        )
        return [
            (channel, sender)
            for channel, sender in (primary, secondary)
            if sender is not None and self._channel_available(channel)
        ]

    @staticmethod
    def _normalize_for_channel(channel: str, contact: str) -> str:
        # Whitespace of any kind goes: a recipient retained in the outbox from
        # before contacts were stored without it still reaches a provider whole.
        raw = "".join(str(contact or "").split())
        if channel == "whatsapp":
            if raw.lower().startswith("whatsapp:"):
                return raw
            # Twilio expects whatsapp:+<E.164>; preserve leading '+' when present.
            normalized = raw if raw.startswith("+") else f"+{raw}"
            return f"whatsapp:{normalized}"
        if channel == "sms" and raw.lower().startswith("whatsapp:"):
            return raw.split(":", 1)[1].strip()
        return raw

    async def send(
        self,
        alert: OutboundAlert,
        to_number: str,
        *,
        preferred_channel: str | None = None,
        may_use: Callable[[str], Awaitable[bool]] | None = None,
    ) -> AlertSendReceipt:
        """Submit via the preferred transport; fail over on refusal.

        *may_use*, when given, is asked before each provider call whether that
        channel may carry the alert; a channel it refuses is skipped. When it
        refuses every channel, nothing is submitted and the refusal is
        :data:`CAP_SPENT`.
        """
        tried = blocked = False
        for channel_name, sender in self._ordered_senders(preferred_channel):
            if may_use is not None and not await may_use(channel_name):
                blocked = True
                continue
            tried = True
            channel_contact = self._normalize_for_channel(channel_name, to_number)
            try:
                receipt = cast(
                    AlertSendReceipt,
                    await sender.submit(alert=alert, to_number=channel_contact),
                )
            except Exception:
                logger.exception(
                    "AlertFailoverSender: send failed on channel=%s",
                    channel_name,
                )
                receipt = AlertSendReceipt.refused(
                    channel=channel_name, error="sender_raised"
                )
            if receipt.accepted:
                return receipt
        return AlertSendReceipt.refused(
            channel=str(preferred_channel or self._primary_channel),
            error=CAP_SPENT if blocked and not tried else "all_channels_refused",
        )

    async def send_exact(
        self,
        alert: OutboundAlert,
        to_number: str,
        *,
        channel: str,
    ) -> AlertSendReceipt:
        """Submit on exactly one channel without failover."""
        channel_name = str(channel or "").strip().lower()
        if channel_name not in {"sms", "whatsapp"}:
            logger.warning("AlertFailoverSender: unknown exact channel=%r", channel)
            return AlertSendReceipt.refused(
                channel=channel_name, error="unknown_channel"
            )
        if not self._channel_available(channel_name):
            return AlertSendReceipt.refused(
                channel=channel_name, error="channel_unavailable"
            )

        sender = self._sms_sender if channel_name == "sms" else self._whatsapp_sender
        if sender is None:
            return AlertSendReceipt.refused(
                channel=channel_name, error="sender_unavailable"
            )

        channel_contact = self._normalize_for_channel(channel_name, to_number)
        try:
            return cast(
                AlertSendReceipt,
                await sender.submit(alert=alert, to_number=channel_contact),
            )
        except Exception:
            logger.exception(
                "AlertFailoverSender: exact send failed on channel=%s",
                channel_name,
            )
            return AlertSendReceipt.refused(channel=channel_name, error="sender_raised")

    async def get_delivery_receipt(
        self,
        *,
        channel: str,
        provider_message_id: str,
    ) -> AlertDeliveryReceipt | None:
        """Fetch a later provider status when the selected sender supports it."""

        channel_name = str(channel or "").strip().lower()
        sender = self._sms_sender if channel_name == "sms" else self._whatsapp_sender
        getter = getattr(sender, "get_delivery_receipt", None)
        if not callable(getter):
            return None
        receipt_getter = cast(
            Callable[[str], Awaitable[AlertDeliveryReceipt | None]], getter
        )
        try:
            return await receipt_getter(provider_message_id)
        except Exception:
            logger.exception(
                "AlertFailoverSender: delivery receipt fetch failed channel=%s sid=%s",
                channel_name,
                provider_message_id,
            )
            return None

    async def listen_for_response(
        self,
        from_number: str,
        timeout_seconds: int,
        *,
        preferred_channel: str | None = None,
        proposal_id: str | None = None,
        since_ms: int | None = None,
    ) -> str | InboundApprovalResponse | None:
        """Wait for first response from either transport listener, naming no
        proposal other than *proposal_id*, received since *since_ms* (each
        listener's own now when not given)."""
        listeners: list[tuple[str, Any]] = []
        for channel_name, sender in self._ordered_senders(preferred_channel):
            provenance_listener = inspect.getattr_static(
                sender, "listen_for_approval_response", None
            )
            listener = (
                getattr(sender, "listen_for_approval_response")
                if callable(provenance_listener)
                else getattr(sender, "listen_for_response", None)
            )
            if callable(listener):
                listeners.append((channel_name, listener))

        if not listeners:
            return None

        deadline = time.monotonic() + max(1, int(timeout_seconds))
        pending: set[asyncio.Task[str | InboundApprovalResponse | None]] = set()
        for channel_name, listener in listeners:
            channel_contact = self._normalize_for_channel(channel_name, from_number)
            pending.add(
                asyncio.create_task(
                    self._listen_safe(
                        channel_name=channel_name,
                        listener=listener,
                        from_number=channel_contact,
                        timeout_seconds=timeout_seconds,
                        proposal_id=proposal_id,
                        since_ms=since_ms,
                    ),
                    name=f"approval-listen:{channel_name}",
                )
            )

        try:
            while pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break

                done, pending = await asyncio.wait(
                    pending,
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    break

                for task in done:
                    response = task.result()
                    if response is not None:
                        for other in pending:
                            other.cancel()
                        await asyncio.gather(*pending, return_exceptions=True)
                        return response
        finally:
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        return None

    async def _listen_safe(
        self,
        *,
        channel_name: str,
        listener: Any,
        from_number: str,
        timeout_seconds: int,
        proposal_id: str | None,
        since_ms: int | None,
    ) -> str | InboundApprovalResponse | None:
        # cast rather than coerce: the listener is caller-supplied and untyped,
        # and this is a typing correction, not a behaviour change.
        try:
            return cast(
                "str | InboundApprovalResponse | None",
                await listener(
                    from_number=from_number,
                    timeout_seconds=timeout_seconds,
                    proposal_id=proposal_id,
                    since_ms=since_ms,
                ),
            )
        except TypeError:
            try:
                return cast(
                    "str | InboundApprovalResponse | None",
                    await listener(from_number, timeout_seconds),
                )
            except Exception:
                logger.exception(
                    "AlertFailoverSender: %s listener failed",
                    channel_name,
                )
                return None
        except Exception:
            logger.exception(
                "AlertFailoverSender: %s listener failed",
                channel_name,
            )
            return None
