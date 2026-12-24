# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""SMS action transport with IP (Africa's Talking) and GSM modem support.

Works across all major Nigerian networks: MTN, Airtel, Glo, 9mobile.

SMS is the primary alert channel because:
- WhatsApp requires internet; SMS works on 2G/EDGE everywhere in Nigeria.
- Africa's Talking has direct carrier integrations, reducing delivery
  latency and failure rates compared to international aggregators.

Approval workflow note
----------------------
Inbound SMS reach StateStore through the Africa's Talking webhook
(:meth:`ingest_incoming_webhook`) and, while ``actions.sms.gsm.receive`` is
true, through the modem (:meth:`read_modem_inbox`, then
:meth:`ingest_modem_message`). Each stored reply is marked with its ingress.
The modem's are authenticated, and the webhook's only while it signs every
request with a mandatory nonce; it stores no other (tier-c-approvers/v2).
While receive is true, a text whose reply returns to the modem goes from the
modem only (runtime-config/v2).

Usage
-----
    action = SMSAction()                 # reads env vars / config at construction time
    ok = await action.send("Alert: overcurrent detected.", "+234XXXXXXXXXX")
"""

import asyncio
import logging
import os
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any, Protocol, cast

from ori.actions.alert_delivery import AlertSendReceipt, OutboundAlert
from ori.actions.attempt_observation import begin_attempt, bool_receipt, settle_attempt
from ori.actions.sms_pdu import ListedPdu, parse_listing
from ori.hal.base import AdapterConnectionError, AdapterTimeoutError
from ori.reasoning.approval_bounds import MAX_PROPOSAL_LIFETIME_S
from ori.reasoning.approval_replies import names_another_proposal
from ori.reasoning.tier_c_approvers import approver_registry
from ori.security.approvers.forms import PhoneIngress, is_e164
from ori.security.remote_commands.commands import (
    RemoteCommand,
    RemoteCommandVerifier,
    normalize_configured_sender,
    normalize_remote_command_sender,
    verify_inbound_remote_command,
)
from ori.security.remote_commands.responses import (
    format_remote_command_execution_response,
    format_remote_command_rejection_response,
)
from ori.security.remote_commands.throttle import (
    RemoteCommandThrottleDecision,
    evaluate_rejection_feedback,
)
from ori.utils.ascii_text import ASCII_WHITESPACE
from ori.utils.bool_utils import is_truthy
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

#: An approval reply is a scoped YES/NO and a proposal ID; three SMS segments
#: is generous. Longer is refused, never truncated, since a cut reply could
#: read as a different answer.
MAX_APPROVAL_MESSAGE_CHARS = 480
#: Unread replies kept per sender: a listener reads the earliest it has not
#: consumed since it began, so only the newest can still answer.
MAX_UNCONSUMED_PER_SENDER = 16
#: No listener waits longer than one proposal's lifetime, so a reply older
#: than that, with a margin, can never be read.
INBOUND_RETENTION_MS = (MAX_PROPOSAL_LIFETIME_S + 600) * 1000
#: Per allowlisted sender: an operator answering several proposals a minute.
SENDER_RATE_PER_MINUTE = 10.0
SENDER_BURST = 5
#: Across every allowlisted sender: a backstop for the store, not a share.
ALLOWLISTED_RATE_PER_MINUTE = 30.0
ALLOWLISTED_BURST = 10
SENDER_RATE = "sender_rate_exceeded"

#: A PDU-mode listing of a full SIM or modem store, with room to spare; a
#: longer one is not read past this.
MAX_INBOX_LISTING_CHARS = 128 * 1024
#: Long enough to read that bound at 115200 baud.
LISTING_TIMEOUT_S = 30.0
_LISTING_CHUNK = 4096

_DELIVERED_REPORT_STATUSES = frozenset({"delivered", "success"})
_TERMINAL_FAILURE_REPORT_STATUSES = frozenset({"failed", "rejected", "undelivered"})

try:
    import serial as _serial_module

    _PYSERIAL_AVAILABLE = True
except Exception:
    _serial_module = None
    _PYSERIAL_AVAILABLE = False


class _Port(Protocol):
    """The part of a pyserial port the modem sessions use."""

    @property
    def in_waiting(self) -> int:
        """Bytes received and not yet read."""
        raise NotImplementedError

    def read(self, size: int = 1, /) -> bytes:
        """Up to *size* bytes, fewer when the read timeout passes."""
        raise NotImplementedError

    def write(self, data: bytes, /) -> int | None:
        """Queue *data* for the modem."""
        raise NotImplementedError

    def flush(self) -> None:
        """Wait until everything written has been sent."""
        raise NotImplementedError

    def reset_input_buffer(self) -> None:
        """Discard bytes received and not yet read."""
        raise NotImplementedError


class _Bucket:
    """A token bucket on the monotonic clock."""

    __slots__ = ("_burst", "_last", "_per_second", "_tokens")

    def __init__(self, per_minute: float, burst: int, now: float) -> None:
        self._per_second = per_minute / 60.0
        self._burst = float(burst)
        self._tokens = float(burst)
        self._last = now

    def has_token(self, now: float) -> bool:
        """Refill to *now*, then whether a token is there; takes none."""
        self._tokens = min(
            self._burst, self._tokens + max(0.0, now - self._last) * self._per_second
        )
        self._last = now
        return self._tokens >= 1.0

    def spend(self) -> None:
        self._tokens -= 1.0


class ApprovalIngress:
    """Who may leave an approval reply, and how fast.

    The allowlist is decided first, so a refused sender costs a set lookup and
    holds no state: the configured contacts, and the enrolled Tier C approvers
    read when the reply arrives. Each allowlisted sender then has its own
    bucket, and one bucket over all of them backs the store; buckets exist only
    for senders that were allowlisted, so the state is bounded by the contacts
    and the registry. Both are held per ingress, as the store's eviction is,
    so no webhook traffic spends the modem's allowance for a Tier C reply. With
    *shared_rate* off, one sender's rate never refuses another's reply.
    Every refusal is counted by reason.
    """

    def __init__(
        self,
        allowed: frozenset[str],
        *,
        clock: Callable[[], float] = time.monotonic,
        shared_rate: bool = True,
    ) -> None:
        self._allowed = allowed
        self._shared_rate = shared_rate
        self._clock = clock
        now = clock()
        self._senders = {
            (ingress, sender): _Bucket(SENDER_RATE_PER_MINUTE, SENDER_BURST, now)
            for ingress in PhoneIngress
            for sender in allowed
        }
        self._all = {
            ingress: _Bucket(ALLOWLISTED_RATE_PER_MINUTE, ALLOWLISTED_BURST, now)
            for ingress in PhoneIngress
        }
        self.refusals: dict[str, int] = {
            "ingress_unauthenticated": 0,
            "unlisted_sender": 0,
            "message_too_long": 0,
            SENDER_RATE: 0,
            "allowlisted_rate_exceeded": 0,
        }
        self._logged_at: dict[str, float] = {}
        self._unlogged: dict[str, int] = dict.fromkeys(self.refusals, 0)

    def take_log_line(self, reason: str) -> int:
        """How many *reason* refusals to report now, or 0 to stay quiet.

        At most one line a minute per reason, carrying the count since the
        last, so a flood cannot push earlier lines out of a rotating log.
        """
        self._unlogged[reason] += 1
        now = self._clock()
        if now - self._logged_at.get(reason, float("-inf")) < 60.0:
            return 0
        self._logged_at[reason] = now
        count, self._unlogged[reason] = self._unlogged[reason], 0
        return count

    def refusal(
        self,
        from_number: str,
        message: str,
        ingress: PhoneIngress,
        approvers: frozenset[str] = frozenset(),
    ) -> str | None:
        """None when the reply from *ingress* may be stored; otherwise why it
        is refused."""
        if from_number not in self._allowed and from_number not in approvers:
            reason = "unlisted_sender"
        elif len(message) > MAX_APPROVAL_MESSAGE_CHARS:
            reason = "message_too_long"
        else:
            now = self._clock()
            sender = self._senders.setdefault(
                (ingress, from_number),
                _Bucket(SENDER_RATE_PER_MINUTE, SENDER_BURST, now),
            )
            shared = self._all[ingress]
            # Both are checked before either is spent, so a reply refused by
            # one bucket costs nothing from the other: an operator retrying
            # while the shared bucket is empty keeps their own allowance.
            if not sender.has_token(now):
                reason = SENDER_RATE
            elif self._shared_rate and not shared.has_token(now):
                reason = "allowlisted_rate_exceeded"
            else:
                sender.spend()
                shared.spend()
                return None
        self.refusals[reason] += 1
        return reason


class SMSAction:
    """SMS sender with pluggable transport: ``ip`` | ``gsm`` | ``hybrid``.

    IP transport credentials are read from config first, then environment:

    - ``AT_API_KEY``    — Africa's Talking API key (required)
    - ``AT_USERNAME``   — Africa's Talking username (default: ``"sandbox"``)
    - ``AT_SENDER_ID``  — Alphanumeric sender ID shown to the recipient
                          (default: ``"ORI"``).  **Must be pre-registered with
                          Africa's Talking before production use** — unregistered
                          sender IDs are silently replaced by a short code.

    GSM transport config is read from ``actions.sms.gsm``:

    - ``enabled`` (bool)
    - ``port`` (e.g. ``/dev/ttyUSB0``)
    - ``baud`` (default: ``115200``)
    - ``sim_pin`` (optional)
    - ``timeout_s`` (default: ``5.0``)
    """

    _POLL_INTERVAL_SECONDS: int = 5
    _DEFAULT_GSM_BAUD: int = 115200
    _DEFAULT_GSM_TIMEOUT_S: float = 5.0
    _DEFAULT_GSM_COMMAND_TIMEOUT_S: float = 3.0
    _DEFAULT_GSM_WRITE_TIMEOUT_S: float = 3.0

    def __init__(
        self,
        state_store: Any = None,
        poll_interval_seconds: int = _POLL_INTERVAL_SECONDS,
        config: dict[str, Any] | None = None,
        remote_command_verifier: RemoteCommandVerifier | None = None,
        remote_command_handler: Callable[[RemoteCommand], Awaitable[Any]] | None = None,
        remote_command_incident_handler: Callable[
            [RemoteCommandThrottleDecision], Awaitable[Any]
        ]
        | None = None,
        allowed_senders: set[str] | frozenset[str] | None = None,
        approvers: Callable[[], Any] | None = None,
    ) -> None:
        sms_cfg = config if isinstance(config, dict) else {}
        # The run's approver registry, once prepared; none admits no approver.
        self._approvers = approvers

        self._transport = str(sms_cfg.get("transport", "hybrid")).strip().lower()
        if self._transport not in {"ip", "gsm", "hybrid"}:
            logger.warning(
                "SMSAction: unknown transport=%r; disabling SMS transport (fail-closed).",
                self._transport,
            )
            self._transport = "invalid"

        self._hybrid_order = (
            str(sms_cfg.get("hybrid_order", "gsm_first")).strip().lower()
        )
        if self._hybrid_order not in {"ip_first", "gsm_first"}:
            logger.warning(
                "SMSAction: unknown hybrid_order=%r; defaulting to 'gsm_first'",
                self._hybrid_order,
            )
            self._hybrid_order = "gsm_first"

        self._api_key = str(
            sms_cfg.get("AT_API_KEY") or os.environ.get("AT_API_KEY", "")
        )
        self._username = str(
            sms_cfg.get("AT_USERNAME") or os.environ.get("AT_USERNAME", "sandbox")
        )
        self._sender_id = str(
            sms_cfg.get("AT_SENDER_ID") or os.environ.get("AT_SENDER_ID", "ORI")
        )
        self._state_store = state_store
        self._remote_command_verifier = remote_command_verifier
        self._remote_command_handler = remote_command_handler
        self._remote_command_incident_handler = remote_command_incident_handler
        self._poll_interval_seconds = max(1, int(poll_interval_seconds))
        # Empty admits nobody: no configured contact means no approver.
        self._allowed_senders: frozenset[str] = (
            frozenset(allowed_senders) if allowed_senders else frozenset()
        )
        self._approval_ingress = ApprovalIngress(self._allowed_senders)
        self._ip_ready = bool(self._api_key)

        raw_gsm_cfg = sms_cfg.get("gsm")
        gsm_cfg: dict[str, Any] = raw_gsm_cfg if isinstance(raw_gsm_cfg, dict) else {}
        self._gsm_enabled = is_truthy(gsm_cfg.get("enabled", False))
        self._gsm_port = str(gsm_cfg.get("port", "")).strip()
        self._gsm_baud = int(gsm_cfg.get("baud", self._DEFAULT_GSM_BAUD))
        self._gsm_sim_pin = str(gsm_cfg.get("sim_pin", "")).strip()
        self._gsm_timeout_s = max(
            0.2, float(gsm_cfg.get("timeout_s", self._DEFAULT_GSM_TIMEOUT_S))
        )
        self._gsm_command_timeout_s = max(
            0.2,
            float(
                gsm_cfg.get(
                    "command_timeout_s",
                    self._DEFAULT_GSM_COMMAND_TIMEOUT_S,
                )
            ),
        )
        self._gsm_write_timeout_s = max(
            0.2,
            float(
                gsm_cfg.get(
                    "write_timeout_s",
                    self._DEFAULT_GSM_WRITE_TIMEOUT_S,
                )
            ),
        )
        self._gsm_ready = bool(
            self._gsm_enabled and self._gsm_port and _PYSERIAL_AVAILABLE
        )
        # Validated a boolean at load; nothing else turns receive on.
        self._gsm_receive = gsm_cfg.get("receive") is True
        # One serial session at a time, whether a send or a read, held by the
        # worker thread so a cancelled caller never releases it early.
        self._modem_session = threading.Lock()

        if self._ip_ready and self._transport in {"ip", "hybrid"}:
            try:
                import africastalking

                africastalking.initialize(self._username, self._api_key)
            except Exception:
                logger.exception("SMSAction: failed to initialise AT SDK")
                self._ip_ready = False

        if self._transport in {"ip", "hybrid"} and not self._ip_ready:
            logger.warning(
                "SMSAction: IP transport unavailable (AT_API_KEY missing or SDK init failed)."
            )
        if self._transport in {"gsm", "hybrid"}:
            if not self._gsm_enabled:
                logger.warning("SMSAction: GSM transport is not enabled in config.")
            elif not self._gsm_port:
                logger.warning(
                    "SMSAction: GSM transport enabled but no serial port configured."
                )
            elif not _PYSERIAL_AVAILABLE:
                logger.warning(
                    "SMSAction: pyserial not available — GSM modem transport disabled."
                )

    async def send(self, message: str, to_number: str) -> bool:
        """Send *message* to *to_number* via configured SMS transport.

        Args:
            message: Plain-text message body (max 160 chars per SMS segment).
            to_number: Recipient phone number in international format
                (e.g. ``"+234XXXXXXXXXX"``).

        Returns:
            ``True`` if Africa's Talking accepted the message, ``False``
            on any failure.  Never raises.
        """
        return await self._send_over(
            self._resolve_transport_order(), message, to_number
        )

    async def send_awaiting_reply(self, message: str, to_number: str) -> bool:
        """Send a text whose reply the runtime reads, such as ``ORI-POSSESS-V1``.

        While ``gsm.receive`` is true it goes from the modem only, so the reply
        returns to the modem; one the modem cannot send is sent no other way.
        """
        return await self._send_over(self._reply_transport_order(), message, to_number)

    @property
    def modem_receive(self) -> bool:
        """Whether ``actions.sms.gsm.receive`` is true for this run."""
        return self._gsm_receive

    @property
    def modem_ready(self) -> bool:
        """Whether the modem is enabled, has a port and pyserial is present."""
        return self._gsm_ready

    async def _send_over(
        self, transport_order: list[str], message: str, to_number: str
    ) -> bool:
        if not transport_order:
            logger.warning(
                "SMSAction.send: skipped (no available SMS transport). to=%r",
                to_number,
            )
            return False

        for transport in transport_order:
            if transport == "ip":
                begun = await begin_attempt("sms")
                sent = await self._send_ip(message=message, to_number=to_number)
                settle_attempt(begun, bool_receipt(sent, "sms"))
                if sent:
                    return True
                continue
            if transport == "gsm":
                begun = await begin_attempt("sms")
                sent = await self._send_gsm(message=message, to_number=to_number)
                settle_attempt(begun, bool_receipt(sent, "sms"))
                if sent:
                    return True
                continue

        return False

    async def submit(
        self,
        alert: OutboundAlert,
        to_number: str,
    ) -> AlertSendReceipt:
        """Submit the detailed SMS form and report provider acceptance only.

        A Tier C ask goes as :meth:`send_awaiting_reply` sends."""
        order = (
            self._reply_transport_order()
            if alert.tier_c_ask
            else self._resolve_transport_order()
        )
        for transport in order:
            if transport == "ip":
                begun = await begin_attempt("sms")
                receipt = await self._submit_ip(alert.sms_body, to_number)
                settle_attempt(begun, receipt)
                if receipt.accepted:
                    return receipt
                continue
            if transport == "gsm":
                begun = await begin_attempt("sms")
                sent = await self._send_gsm(alert.sms_body, to_number)
                settle_attempt(begun, bool_receipt(sent, "sms"))
                if sent:
                    return AlertSendReceipt.accepted_without_provider_receipt(
                        channel="sms", provider_status="accepted_by_modem"
                    )
        return AlertSendReceipt.refused(
            channel="sms", error="provider_submission_failed"
        )

    def _reply_transport_order(self) -> list[str]:
        if not self._gsm_receive:
            return self._resolve_transport_order()
        if self._transport == "invalid":
            return []
        return ["gsm"] if self._gsm_ready else []

    def _resolve_transport_order(self) -> list[str]:
        if self._transport == "invalid":
            return []
        if self._transport == "ip":
            return ["ip"] if self._ip_ready else []
        if self._transport == "gsm":
            return ["gsm"] if self._gsm_ready else []

        if self._hybrid_order == "gsm_first":
            order = ["gsm", "ip"]
        else:
            order = ["ip", "gsm"]

        resolved: list[str] = []
        for candidate in order:
            if candidate == "ip" and self._ip_ready:
                resolved.append("ip")
            if candidate == "gsm" and self._gsm_ready:
                resolved.append("gsm")
        return resolved

    async def _send_ip(self, message: str, to_number: str) -> bool:
        """Send through Africa's Talking (synchronous SDK offloaded to thread)."""
        return (await self._submit_ip(message, to_number)).accepted

    async def _submit_ip(self, message: str, to_number: str) -> AlertSendReceipt:
        """Submit through Africa's Talking and retain its reconciliation ID."""
        if not self._ip_ready:
            return AlertSendReceipt.refused(channel="sms", error="provider_not_ready")

        try:
            import africastalking

            # Africa's Talking SDK is synchronous — offload to thread.
            def _send_sync() -> dict[Any, Any]:
                sms = cast(Any, africastalking.SMS)
                return cast(
                    dict[Any, Any], sms.send(message, [to_number], self._sender_id)
                )

            response = await asyncio.to_thread(_send_sync)

            # AT returns a dict with a "SMSMessageData" key containing
            # a "Recipients" list.  Each recipient has a "status" field.
            recipients = response.get("SMSMessageData", {}).get("Recipients") or []
            if recipients:
                recipient = recipients[0]
                status = str(recipient.get("status", "") or "")
                if status == "Success":
                    provider_message_id = str(
                        recipient.get("messageId")
                        or recipient.get("message_id")
                        or recipient.get("id")
                        or ""
                    ).strip()
                    if not provider_message_id:
                        logger.warning(
                            "SMSAction._submit_ip: provider accepted message without "
                            "a messageId; delivery cannot be reconciled to=%r",
                            to_number,
                        )
                    logger.info(
                        "SMSAction._send_ip: provider accepted message to %r (status=%r)",
                        to_number,
                        status,
                    )
                    return AlertSendReceipt(
                        accepted=True,
                        channel="sms",
                        provider_message_id=provider_message_id,
                        provider_status=status.lower(),
                        accepted_at_ms=now_ms(),
                    )
                logger.warning(
                    "SMSAction._send_ip: provider did not accept message for %r (status=%r)",
                    to_number,
                    status,
                )
                return AlertSendReceipt.refused(
                    channel="sms", error=f"provider_status:{status or 'unknown'}"
                )

            logger.warning(
                "SMSAction._send_ip: empty recipients list in AT response for %r",
                to_number,
            )
            return AlertSendReceipt.refused(
                channel="sms", error="provider_empty_recipients"
            )

        except Exception:
            logger.exception(
                "SMSAction._send_ip: unexpected error sending to %r", to_number
            )
            return AlertSendReceipt.refused(channel="sms", error="provider_raised")

    async def ingest_delivery_report(self, payload: dict[str, Any]) -> bool:
        """Apply one authenticated provider delivery report to the alert outbox."""

        if self._state_store is None:
            logger.warning("SMSAction.ingest_delivery_report: no StateStore configured")
            return False
        provider_message_id = str(
            payload.get("id")
            or payload.get("messageId")
            or payload.get("message_id")
            or ""
        ).strip()
        provider_status = str(payload.get("status") or "").strip().lower()
        if not provider_message_id or not provider_status:
            logger.warning(
                "SMSAction.ingest_delivery_report: missing provider id/status"
            )
            return False
        delivered_at_ms = (
            now_ms() if provider_status in _DELIVERED_REPORT_STATUSES else None
        )
        terminal_failure = provider_status in _TERMINAL_FAILURE_REPORT_STATUSES
        try:
            updated = (
                await self._state_store.record_alert_delivery_status_by_provider_id(
                    channel="sms",
                    provider_message_id=provider_message_id,
                    provider_status=provider_status,
                    observed_at_ms=now_ms(),
                    delivered_at_ms=delivered_at_ms,
                    terminal_failure=terminal_failure,
                )
            )
        except Exception:
            logger.exception(
                "SMSAction.ingest_delivery_report: failed to persist sid=%s",
                provider_message_id,
            )
            return False
        if not updated:
            logger.warning(
                "SMSAction.ingest_delivery_report: unknown provider id=%s",
                provider_message_id,
            )
        return bool(updated)

    async def _send_gsm(self, message: str, to_number: str) -> bool:
        """Send through GSM modem AT commands (all serial I/O offloaded)."""
        if not self._gsm_ready:
            return False
        return await asyncio.to_thread(self._send_gsm_sync, message, to_number)

    def _send_gsm_sync(self, message: str, to_number: str) -> bool:
        with self._modem_session:
            return self._send_gsm_session(message, to_number)

    def _send_gsm_session(self, message: str, to_number: str) -> bool:
        if not _PYSERIAL_AVAILABLE or _serial_module is None:
            return False

        number = normalize_configured_sender("sms", to_number)
        if not number:
            logger.warning("SMSAction._send_gsm_sync: invalid recipient %r", to_number)
            return False

        try:
            modem = _serial_module.Serial(
                port=self._gsm_port,
                baudrate=self._gsm_baud,
                timeout=self._gsm_timeout_s,
                write_timeout=self._gsm_write_timeout_s,
            )
        except Exception:
            logger.exception(
                "SMSAction._send_gsm_sync: failed to open modem port=%r",
                self._gsm_port,
            )
            return False

        try:
            if not self._gsm_command(modem, "AT", expect="OK"):
                return False
            if not self._gsm_command(modem, "ATE0", expect="OK"):
                return False
            if not self._gsm_command(modem, "AT+CMGF=1", expect="OK"):
                return False
            if not self._gsm_unlock(modem):
                return False

            prompt = self._gsm_command(
                modem,
                f'AT+CMGS="{number}"',
                expect=">",
                timeout_s=self._gsm_command_timeout_s,
            )
            if prompt is None:
                return False

            modem.write(message.encode("utf-8", errors="ignore") + bytes([26]))
            modem.flush()
            response = self._gsm_read_until(
                modem,
                expect="OK",
                timeout_s=max(5.0, self._gsm_command_timeout_s),
            )
            if response is None or "+CMGS" not in response:
                logger.warning(
                    "SMSAction._send_gsm_sync: modem did not confirm send to %r",
                    number,
                )
                return False
            logger.info(
                "SMSAction._send_gsm_sync: message handed off to modem for %r",
                number,
            )
            return True
        except Exception:
            logger.exception("SMSAction._send_gsm_sync: send failed")
            return False
        finally:
            try:
                modem.close()
            except Exception:
                logger.warning("SMSAction._send_gsm_sync: modem close failed")

    def _gsm_unlock(self, modem: _Port) -> bool:
        """Enter the SIM PIN only when the SIM asks for it; False if refused."""
        cpin = self._gsm_command(
            modem, "AT+CPIN?", expect="OK", timeout_s=self._gsm_command_timeout_s
        )
        if cpin and "SIM PIN" in cpin and self._gsm_sim_pin:
            return (
                self._gsm_command(
                    modem,
                    f'AT+CPIN="{self._gsm_sim_pin}"',
                    expect="OK",
                    timeout_s=self._gsm_command_timeout_s,
                )
                is not None
            )
        return True

    def _gsm_command(
        self,
        modem: Any,
        command: str,
        *,
        expect: str,
        timeout_s: float | None = None,
    ) -> str | None:
        modem.reset_input_buffer()
        modem.write((command + "\r").encode("ascii", errors="ignore"))
        modem.flush()
        return self._gsm_read_until(
            modem,
            expect=expect,
            timeout_s=self._gsm_command_timeout_s if timeout_s is None else timeout_s,
        )

    def _gsm_read_until(
        self, modem: Any, *, expect: str, timeout_s: float
    ) -> str | None:
        deadline = time.monotonic() + max(0.2, timeout_s)
        output = ""
        expected = expect.upper()
        while time.monotonic() < deadline:
            chunk = modem.read(modem.in_waiting or 1)
            if chunk:
                text = chunk.decode("utf-8", errors="ignore")
                output += text
                upper = output.upper()
                if expected in upper:
                    return str(output)
                if "ERROR" in upper or "+CMS ERROR" in upper:
                    logger.warning("SMSAction._gsm_read_until: modem error: %s", output)
                    return None
            else:
                time.sleep(0.05)

        logger.warning(
            "SMSAction._gsm_read_until: timeout waiting for %r (buffer=%r)",
            expect,
            output,
        )
        return None

    async def read_modem_inbox(self) -> list[ListedPdu]:
        """List and delete every SMS the modem holds, off the event loop.

        Raises AdapterConnectionError or AdapterTimeoutError when the modem
        cannot be read; nothing is deleted then.
        """
        if not self._gsm_ready:
            raise AdapterConnectionError("the modem is not ready")
        return await asyncio.to_thread(self._read_inbox_sync)

    def _read_inbox_sync(self) -> list[ListedPdu]:
        with self._modem_session:
            return self._read_inbox_session()

    def _read_inbox_session(self) -> list[ListedPdu]:
        if _serial_module is None:
            raise AdapterConnectionError("pyserial is not available")
        try:
            modem = _serial_module.Serial(
                port=self._gsm_port,
                baudrate=self._gsm_baud,
                timeout=self._gsm_timeout_s,
                write_timeout=self._gsm_write_timeout_s,
            )
        except Exception as exc:
            raise AdapterConnectionError("the modem port could not be opened") from exc
        try:
            for command in ("AT", "ATE0", "AT+CMGF=0"):
                if self._gsm_command(modem, command, expect="OK") is None:
                    raise AdapterTimeoutError(f"the modem did not answer {command}")
            if not self._gsm_unlock(modem):
                raise AdapterConnectionError("the SIM PIN was refused")
            modem.reset_input_buffer()
            modem.write(b"AT+CMGL=4\r")
            modem.flush()
            listing = self._gsm_read_listing(modem)
            listed = parse_listing(listing)
            # Deleted before any is judged: a message lost to a stop between
            # the two approves and enrols nothing; one judged twice would be
            # decided again as any repeat is.
            for index in sorted({entry.index for entry in listed}):
                if self._gsm_command(modem, f"AT+CMGD={index}", expect="OK") is None:
                    logger.warning(
                        "SMSAction: the modem did not delete message %d; it is "
                        "read again and decided as a repeat",
                        index,
                    )
            return listed
        finally:
            try:
                modem.close()
            except Exception:
                logger.warning("SMSAction._read_inbox_session: modem close failed")

    def _gsm_read_listing(self, modem: _Port) -> str:
        """The listing up to its final result, bounded before it is held."""
        deadline = time.monotonic() + LISTING_TIMEOUT_S
        raw = b""
        while time.monotonic() < deadline:
            chunk = modem.read(min(modem.in_waiting or 1, _LISTING_CHUNK))
            if not chunk:
                continue
            raw += chunk
            if len(raw) > MAX_INBOX_LISTING_CHARS:
                raise AdapterConnectionError("the modem listing is over its bound")
            if not raw.endswith(b"\r\n"):
                continue
            last = raw[:-2].rsplit(b"\r\n", 1)[-1]
            if last == b"OK":
                return raw.decode("ascii", errors="replace")
            if last == b"ERROR" or last.startswith((b"+CMS ERROR", b"+CME ERROR")):
                raise AdapterConnectionError("the modem refused the listing")
        raise AdapterTimeoutError("the modem listing did not complete")

    @property
    def approval_refusals(self) -> dict[str, int]:
        """Approval replies refused before storage, by reason.

        Logged only: runtime-health names no field for them yet.
        """
        return dict(self._approval_ingress.refusals)

    async def ingest_incoming_webhook(
        self, payload: dict[str, Any], *, authenticated: bool = False
    ) -> bool:
        """Apply one Africa's Talking callback in StateStore.

        Delivery reports carry ``id`` and ``status``. Inbound messages carry:
            - ``from`` (or ``from_number``)
            - ``text`` (or ``message``)

        *authenticated* is the webhook's own verdict: true only while it signs
        every request with a mandatory nonce. A reply it did not authenticate
        is never stored, so it answers no ask (tier-c-approvers/v2).

        Returns ``True`` when the message is persisted, otherwise ``False``.
        """
        if self._state_store is None:
            logger.warning(
                "SMSAction.ingest_incoming_webhook: no StateStore configured"
            )
            return False

        if (
            (payload.get("id") or payload.get("messageId") or payload.get("message_id"))
            and payload.get("status")
            and not (payload.get("text") or payload.get("message"))
        ):
            return await self.ingest_delivery_report(payload)

        raw_from = str(payload.get("from") or payload.get("from_number") or "")
        raw_text = str(payload.get("text") or payload.get("message") or "")
        from_number = _normalize_phone(raw_from)
        message = raw_text.strip(ASCII_WHITESPACE)
        if not from_number or not message:
            # Never the text: a reply can carry an ask's reply code.
            logger.warning(
                "SMSAction.ingest_incoming_webhook: invalid payload (sender %s, "
                "text %s)",
                "present" if from_number else "absent or not a number",
                "present" if message else "empty",
            )
            return False

        try:
            command_result = await verify_inbound_remote_command(
                payload,
                channel="sms",
                from_number=from_number,
                state_store=self._state_store,
                verifier=self._remote_command_verifier,
            )
            if command_result is not None:
                if not command_result.accepted:
                    logger.warning(
                        "SMSAction.ingest_incoming_webhook: rejected remote command reason=%s",
                        command_result.reason,
                    )
                    throttle_decision = await evaluate_rejection_feedback(
                        state_store=self._state_store,
                        channel="sms",
                        from_number=from_number,
                    )
                    if throttle_decision.incident_logged:
                        await self._notify_remote_command_incident(throttle_decision)
                    # Only a configured contact is told: an unlisted sender
                    # must not make the runtime spend SMS or hold the modem.
                    if (
                        throttle_decision.send_feedback
                        and from_number in self._allowed_senders
                    ):
                        await self._send_remote_command_feedback(
                            to_number=from_number,
                            message=format_remote_command_rejection_response(),
                        )
                    return False
                logger.info(
                    "SMSAction.ingest_incoming_webhook: accepted remote command command_id=%s command=%s",
                    command_result.command.command_id if command_result.command else "",
                    command_result.command.command if command_result.command else "",
                )
                if self._remote_command_handler is not None and command_result.command:
                    execution_result = await self._remote_command_handler(
                        command_result.command
                    )
                    await self._send_remote_command_feedback(
                        to_number=from_number,
                        message=format_remote_command_execution_response(
                            execution_result
                        ),
                    )
                return True

            if not authenticated:
                self._approval_ingress.refusals["ingress_unauthenticated"] += 1
                self._report_refusal("ingress_unauthenticated", from_number)
                return False
            return await self._store_approval_reply(
                from_number, raw_from, message, PhoneIngress.WEBHOOK
            )
        except Exception:
            logger.exception(
                "SMSAction.ingest_incoming_webhook: failed to store inbound SMS"
            )
            return False

    async def ingest_modem_message(self, sender: str, text: str) -> bool:
        """Store one SMS read from the modem as an approval reply.

        *sender* is the E.164 address the modem reported, and *text* the whole
        decoded message. It meets the webhook's allowlist, size and rate
        checks and is stored as the modem's; it carries no remote command.
        """
        message = text.strip(ASCII_WHITESPACE)
        if self._state_store is None or not is_e164(sender) or not message:
            return False
        try:
            return await self._store_approval_reply(
                sender, sender, message, PhoneIngress.MODEM
            )
        except Exception:
            logger.exception("SMSAction.ingest_modem_message: failed to store SMS")
            return False

    async def _store_approval_reply(
        self, from_number: str, raw_from: str, message: str, ingress: PhoneIngress
    ) -> bool:
        """Store *message* for an approval listener, marked with the *ingress*
        that received it, or refuse it; True if stored."""
        assert self._state_store is not None
        approvers = await self._enrolled_approvers()
        if from_number in approvers and not is_e164(raw_from):
            # An approver's number counts only as sent: never coerced from
            # another channel's prefix or punctuation (tier-c-approvers/v1).
            self._approval_ingress.refusals["unlisted_sender"] += 1
            refusal: str | None = "unlisted_sender"
        else:
            refusal = self._approval_ingress.refusal(
                from_number, message, ingress, approvers
            )
        if refusal is not None:
            self._report_refusal(refusal, from_number)
            return False
        await self._state_store.store_incoming_message(
            channel="sms",
            from_number=from_number,
            message=message,
            ingress=ingress,
            keep_unconsumed=MAX_UNCONSUMED_PER_SENDER,
            retain_ms=INBOUND_RETENTION_MS,
        )
        return True

    def _report_refusal(self, reason: str, from_number: str) -> None:
        """Report a counted refusal of a reply before storage, rate-limited."""
        count = self._approval_ingress.take_log_line(reason)
        if count:
            # The sender is named only once it is a configured contact.
            logger.warning(
                "SMSAction: %d approval message(s) refused (%s) since the "
                "last report%s",
                count,
                reason,
                f", latest from {from_number!r}"
                if reason not in ("unlisted_sender", "ingress_unauthenticated")
                else "",
            )

    async def _enrolled_approvers(self) -> frozenset[str]:
        """The active `sms` approvers, whose replies may be stored; none when
        the registry cannot be read (tier-c-approvers/v1)."""
        reader = getattr(self._state_store, "active_approver_values", None)
        if reader is None:
            return frozenset()
        try:
            return frozenset(await reader("sms", approver_registry(self._approvers)))
        except Exception:
            logger.exception("SMSAction: the enrolled approvers could not be read")
            return frozenset()

    async def listen_for_response(
        self,
        from_number: str,
        timeout_seconds: int,
        proposal_id: str | None = None,
        since_ms: int | None = None,
    ) -> str | None:
        """Poll StateStore for inbound SMS approval responses received since
        *since_ms*, now when not given. A reply naming an identifier other
        than *proposal_id*, which for a phone ask is its reply code, is left
        unread for its own listener. Every stored reply came from an
        authenticated ingress: the webhook stores none it did not authenticate
        (tier-c-approvers/v2).

        Returns:
            The first matching SMS body, or ``None`` on timeout / misconfig.
        """
        if self._state_store is None:
            logger.info(
                "SMSAction.listen_for_response: no StateStore configured; "
                "cannot listen for SMS replies"
            )
            return None

        normalized_from = normalize_configured_sender("sms", from_number)
        if not normalized_from:
            return None

        since_ms = now_ms() if since_ms is None else since_ms
        deadline = time.monotonic() + timeout_seconds

        while time.monotonic() < deadline:
            try:
                message = await self._state_store.consume_incoming_message(
                    channel="sms",
                    from_number=normalized_from,
                    since_ms=since_ms,
                    leave=lambda reply: names_another_proposal(reply, proposal_id),
                )
            except Exception:
                logger.exception(
                    "SMSAction.listen_for_response: StateStore lookup failed"
                )
                return None

            if message:
                return str(message)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(self._poll_interval_seconds, remaining))

        return None

    async def _send_remote_command_feedback(
        self,
        *,
        to_number: str,
        message: str,
    ) -> bool:
        try:
            sent = await self.send(message, to_number)
        except Exception:
            logger.exception(
                "SMSAction: remote command feedback send raised for to=%r",
                to_number,
            )
            return False
        if not sent:
            logger.warning(
                "SMSAction: failed to send remote command feedback to %r",
                to_number,
            )
        return bool(sent)

    async def _notify_remote_command_incident(
        self,
        decision: RemoteCommandThrottleDecision,
    ) -> None:
        if self._remote_command_incident_handler is None:
            return
        try:
            await self._remote_command_incident_handler(decision)
        except Exception:
            logger.exception("SMSAction: remote command incident handler failed")


def _normalize_phone(value: str) -> str:
    """Normalize a phone number for stable matching; empty when not ASCII."""
    return normalize_remote_command_sender("sms", value)
