# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""WhatsApp action executor and approval-response listener.

Provider abstraction
--------------------
All Twilio-specific code lives in :class:`TwilioProvider`, which implements
:class:`WhatsAppProvider`.  :class:`WhatsAppAction` holds a reference to a
provider instance and never calls Twilio directly.  Migrating to another
backend (e.g. Meta Cloud API) in Phase 2 requires only:

    action = WhatsAppAction(provider=MetaCloudProvider())

Nothing in the approval workflow logic changes.

Every message goes through a pre-approved provider template, never as
free-form or session-window text (tier-c-approvers/v2, *What it sends*): a
typed alert, or an enrolment candidate's possession code. Every record read is
admitted only on its own fields (:func:`admitted_record`).
"""

import asyncio
import datetime
import json
import logging
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable

from ori.actions.alert_delivery import (
    AlertDeliveryReceipt,
    AlertSendReceipt,
    InboundApprovalResponse,
    InboundWhatsAppMessage,
    OutboundAlert,
)
from ori.actions.attempt_observation import begin_attempt, settle_attempt
from ori.reasoning.approval_replies import (
    classifiable_reply,
    classify_approval_response,
    names_another_proposal,
)
from ori.security.approvers.forms import PhoneIngress, phone_address, whatsapp_number
from ori.security.approvers.registry import is_registry_text, whatsapp_code_in
from ori.security.remote_commands.commands import (
    RemoteCommand,
    RemoteCommandVerifier,
    extract_remote_command_payload,
    normalize_configured_sender,
    normalize_remote_command_sender,
    verify_extracted_remote_command,
)
from ori.security.remote_commands.throttle import (
    RemoteCommandThrottleDecision,
    evaluate_rejection_feedback,
)
from ori.utils.time_utils import now_ms

if TYPE_CHECKING:
    from twilio.rest import Client

logger = logging.getLogger(__name__)

# Both log each request's URL, whose query names the number asked for.
logging.getLogger("twilio.http_client").setLevel(logging.WARNING)
logging.getLogger("urllib3.connectionpool").setLevel(logging.INFO)

#: How far the provider's clock may stand from this one: a request reaches back
#: this much further than the time it is for.
CLOCK_SKEW_MS: Final = 5 * 60 * 1000
#: Records in one read, newest first. A read that returns this many is partial.
INBOUND_PAGE: Final = 100
_POSSESSION_INTENT: Final = "enrolment_possession"
_DELIVERED_STATUSES = frozenset({"delivered", "read"})
_TERMINAL_FAILURE_STATUSES = frozenset({"failed", "undelivered", "canceled"})


@dataclass(frozen=True)
class InboundPage:
    """One read of the provider's message list."""

    #: The records that passed every check, oldest first.
    records: tuple[InboundWhatsAppMessage, ...]
    #: The provider's time of the newest record read, refused ones included.
    newest_ms: int | None
    #: The read returned as many records as it asked for, so older ones may
    #: be unread.
    partial: bool


def admitted_record(
    message: object, recipient: str
) -> tuple[InboundWhatsAppMessage | None, str]:
    """A provider *message* as an inbound record, or None and why it is refused.

    Only the record's own fields decide: neither the request's filters nor the
    number it asked for stands in for one (tier-c-approvers/v2).
    """
    if getattr(message, "direction", None) != "inbound":
        return None, "not_inbound"
    if getattr(message, "to", None) != recipient:
        return None, "other_recipient"
    sender = getattr(message, "from_", None)
    if not isinstance(sender, str) or whatsapp_number(sender) is None:
        return None, "sender_refused"
    body = getattr(message, "body", None)
    if not isinstance(body, str) or not body:
        return None, "no_text"
    sid, sent_ms = getattr(message, "sid", None), _sent_ms(message)
    if not isinstance(sid, str) or not sid or sent_ms is None:
        return None, "incomplete"
    return InboundWhatsAppMessage(sid, sender, body, sent_ms), ""


# ── Provider protocol ─────────────────────────────────────────────────────────


@runtime_checkable
class WhatsAppProvider(Protocol):
    """Interface every WhatsApp backend must satisfy."""

    async def send_template(
        self,
        to: str,
        template_id: str,
        variables: tuple[str, ...],
    ) -> AlertSendReceipt:
        """Submit one approved business template."""
        raise NotImplementedError

    async def get_incoming(
        self,
        from_number: str,
        since_ms: int,
    ) -> list[InboundWhatsAppMessage]:
        """Return provider-backed messages received after *since_ms*.

        *since_ms* is a Unix timestamp in milliseconds (UTC).
        Returns an empty list when there are no matching messages.
        """
        raise NotImplementedError

    @property
    def can_read(self) -> bool:
        """Whether an inbound record could be addressed to this sender."""
        raise NotImplementedError

    async def read_inbound(
        self, since_ms: int, from_number: str | None = None
    ) -> InboundPage | None:
        """The newest records since *since_ms*, from every sender or one;
        None when nothing could be read."""
        raise NotImplementedError

    async def get_delivery_receipt(
        self,
        provider_message_id: str,
    ) -> AlertDeliveryReceipt | None:
        """Return the provider's latest status for an accepted message."""
        raise NotImplementedError


# ── Twilio provider ───────────────────────────────────────────────────────────


class TwilioProvider:
    """Concrete :class:`WhatsAppProvider` backed by the Twilio REST API.

    Credentials are read from environment variables at construction time:

    - ``TWILIO_ACCOUNT_SID``
    - ``TWILIO_AUTH_TOKEN``
    - ``TWILIO_WHATSAPP_FROM``  (e.g. ``whatsapp:+14155238886``)

    If any credential is missing the provider enters *degraded mode*: all
    calls log a warning and return safe empty/False values without raising.
    """

    def __init__(self) -> None:
        self._sid = os.environ.get("TWILIO_ACCOUNT_SID", "")
        self._token = os.environ.get("TWILIO_AUTH_TOKEN", "")
        self._from = os.environ.get("TWILIO_WHATSAPP_FROM", "")
        self._request_timeout_s = max(
            1.0, float(os.environ.get("TWILIO_REQUEST_TIMEOUT_S", "5.0"))
        )
        self._min_incoming_poll_interval_s = max(
            1.0, float(os.environ.get("TWILIO_INCOMING_MIN_POLL_INTERVAL_S", "5.0"))
        )
        self._rate_limit_cooldown_s = max(
            5.0, float(os.environ.get("TWILIO_RATE_LIMIT_COOLDOWN_S", "30.0"))
        )
        # Reads take turns in the order they were asked for, so a rate bound or
        # a 429 backoff delays every reader alike and starves none.
        self._read_turn = asyncio.Lock()
        self._next_read_monotonic = 0.0
        self._backoff_until_monotonic = 0.0
        self._logged_at: dict[str, float] = {}
        self._ready = bool(
            self._sid and self._token and self._from.lower().startswith("whatsapp:+")
        )
        # Sending keeps the provider's own reading of the address.
        self._can_read = self._ready and whatsapp_number(self._from) is not None
        if self._ready and not self._can_read:
            logger.error(
                "TwilioProvider: no WhatsApp message can be received; "
                "TWILIO_WHATSAPP_FROM must be 'whatsapp:+' and an international "
                "number, with nothing else"
            )
        if not self._ready:
            logger.warning(
                "TwilioProvider: TWILIO_ACCOUNT_SID / TWILIO_AUTH_TOKEN / "
                "TWILIO_WHATSAPP_FROM (whatsapp:+...) are not set — WhatsApp "
                "delivery disabled."
            )

    # ------------------------------------------------------------------
    # WhatsAppProvider interface
    # ------------------------------------------------------------------

    async def send_template(
        self,
        to: str,
        template_id: str,
        variables: tuple[str, ...],
    ) -> AlertSendReceipt:
        return await self._send(
            to=to,
            content_sid=template_id,
            content_variables=json.dumps(
                {str(index): value for index, value in enumerate(variables, start=1)},
                separators=(",", ":"),
            ),
        )

    def _client(self) -> "Client":
        """A provider client whose requests end by themselves: a wait cut by
        `wait_for` leaves its thread running, and the threads are shared."""
        from twilio.http.http_client import TwilioHttpClient
        from twilio.rest import Client

        return Client(
            self._sid,
            self._token,
            http_client=TwilioHttpClient(timeout=self._request_timeout_s),
        )

    async def _send(self, *, to: str, **message_fields: str) -> AlertSendReceipt:
        if not self._ready:
            logger.warning("TwilioProvider: skipped send (credentials not configured)")
            return AlertSendReceipt.refused(
                channel="whatsapp", error="credentials_not_configured"
            )
        if not str(to).lower().startswith("whatsapp:+"):
            logger.error("TwilioProvider: destination must start with 'whatsapp:+'")
            return AlertSendReceipt.refused(
                channel="whatsapp", error="invalid_destination"
            )

        try:
            client = self._client()
            # Twilio's Python SDK is synchronous — run in executor to avoid
            # blocking the event loop.
            provider_message = await asyncio.wait_for(
                asyncio.to_thread(
                    client.messages.create,
                    from_=self._from,
                    to=to,
                    **message_fields,
                ),
                timeout=self._request_timeout_s,
            )
            provider_message_id = str(getattr(provider_message, "sid", "") or "")
            provider_status = str(
                getattr(provider_message, "status", "accepted") or "accepted"
            ).lower()
            accepted_at_ms = now_ms()
            delivered_at_ms = None
            if provider_status in _DELIVERED_STATUSES:
                delivered_at_ms = (
                    _provider_datetime_ms(
                        getattr(provider_message, "date_updated", None)
                    )
                    or accepted_at_ms
                )
            logger.info(
                "TwilioProvider: message accepted sid=%s status=%s",
                provider_message_id,
                provider_status,
            )
            return AlertSendReceipt(
                accepted=True,
                channel="whatsapp",
                provider_message_id=provider_message_id,
                provider_status=provider_status,
                accepted_at_ms=accepted_at_ms,
                delivered_at_ms=delivered_at_ms,
            )
        except Exception as exc:
            logger.error(
                "TwilioProvider: message submission failed (%s)", _provider_error(exc)
            )
            return AlertSendReceipt.refused(
                channel="whatsapp", error="provider_submission_failed"
            )

    @property
    def can_read(self) -> bool:
        return self._can_read

    async def get_incoming(
        self,
        from_number: str,
        since_ms: int,
    ) -> list[InboundWhatsAppMessage]:
        """The admitted records since *since_ms*, asking for *from_number*'s.

        Returns typed provider records in chronological order.
        """
        if not str(from_number).lower().startswith("whatsapp:+"):
            logger.error(
                "TwilioProvider.get_incoming: source number must start with "
                "'whatsapp:+'"
            )
            return []
        page = await self.read_inbound(since_ms, from_number)
        return [] if page is None else list(page.records)

    async def read_inbound(
        self, since_ms: int, from_number: str | None = None
    ) -> InboundPage | None:
        """One bounded request, made on this caller's turn."""
        if not self._can_read:
            return None
        await self._take_read_turn()
        try:
            since = datetime.datetime.fromtimestamp(
                since_ms / 1000.0, tz=datetime.timezone.utc
            )
            client = self._client()
            sender = {} if from_number is None else {"from_": from_number}
            messages = await asyncio.wait_for(
                asyncio.to_thread(
                    client.messages.list,
                    to=self._from,
                    date_sent_after=since,
                    limit=INBOUND_PAGE,
                    page_size=INBOUND_PAGE,
                    **sender,
                ),
                timeout=self._request_timeout_s,
            )
            return self._admitted_page(messages)
        except Exception as exc:
            if (
                getattr(exc, "status", None) == 429
                or getattr(exc, "code", None) == 20429
            ):
                self._backoff_until_monotonic = (
                    time.monotonic() + self._rate_limit_cooldown_s
                )
                logger.warning(
                    "TwilioProvider: rate-limited; no message is read for %.1fs",
                    self._rate_limit_cooldown_s,
                )
            elif self._log_due("read_failed"):
                logger.error(
                    "TwilioProvider: inbound messages could not be read (%s)",
                    _provider_error(exc),
                )
            return None

    async def _take_read_turn(self) -> None:
        async with self._read_turn:
            while True:
                wait = (
                    max(self._next_read_monotonic, self._backoff_until_monotonic)
                    - time.monotonic()
                )
                if wait <= 0:
                    break
                await asyncio.sleep(wait)
            self._next_read_monotonic = (
                time.monotonic() + self._min_incoming_poll_interval_s
            )

    def _admitted_page(self, messages: list[Any]) -> InboundPage:
        records: list[InboundWhatsAppMessage] = []
        times: list[int] = []
        refused: dict[str, int] = {}
        for message in messages:
            sent_ms = _sent_ms(message)
            if sent_ms is not None:
                times.append(sent_ms)
            record, reason = admitted_record(message, self._from)
            if record is None:
                refused[reason] = refused.get(reason, 0) + 1
            else:
                records.append(record)
        for reason, count in sorted(refused.items()):
            if self._log_due(reason):
                logger.warning(
                    "TwilioProvider: %d inbound record(s) in one read refused (%s)",
                    count,
                    reason,
                )
        records.sort(key=lambda item: (item.received_at_ms, item.provider_message_id))
        return InboundPage(
            records=tuple(records),
            newest_ms=max(times, default=None),
            partial=len(messages) >= INBOUND_PAGE,
        )

    def _log_due(self, reason: str) -> bool:
        """At most one line a minute for each *reason*: a window is read again
        and again, and an outage fails every read."""
        now = time.monotonic()
        if now - self._logged_at.get(reason, float("-inf")) < 60.0:
            return False
        self._logged_at[reason] = now
        return True

    async def get_delivery_receipt(
        self,
        provider_message_id: str,
    ) -> AlertDeliveryReceipt | None:
        if not self._ready or not provider_message_id:
            return None
        try:
            client = self._client()
            provider_message = await asyncio.wait_for(
                asyncio.to_thread(client.messages(provider_message_id).fetch),
                timeout=self._request_timeout_s,
            )
            status = str(getattr(provider_message, "status", "") or "").lower()
            if not status:
                return None
            observed_at_ms = now_ms()
            delivered_at_ms = None
            if status in _DELIVERED_STATUSES:
                delivered_at_ms = (
                    _provider_datetime_ms(
                        getattr(provider_message, "date_updated", None)
                    )
                    or observed_at_ms
                )
            return AlertDeliveryReceipt(
                provider_message_id=provider_message_id,
                provider_status=status,
                observed_at_ms=observed_at_ms,
                delivered_at_ms=delivered_at_ms,
                terminal_failure=status in _TERMINAL_FAILURE_STATUSES,
            )
        except Exception as exc:
            logger.error(
                "TwilioProvider.get_delivery_receipt: failed for sid=%s (%s)",
                provider_message_id,
                _provider_error(exc),
            )
            return None


# ── WhatsAppAction ────────────────────────────────────────────────────────────


class WhatsAppAction:
    """Sends WhatsApp messages and listens for operator approval responses.

    Args:
        provider: A :class:`WhatsAppProvider` implementation.  Defaults to a
            :class:`TwilioProvider` instance constructed from environment
            variables.

    Tier C approval orchestration lives in ``ActionDispatcher`` via
    ``AlertFailoverSender``. This class provides the transport primitives
    used there (``send`` and ``listen_for_response``).
    """

    _POLL_INTERVAL_SECONDS: int = 5

    def __init__(
        self,
        provider: WhatsAppProvider | None = None,
        *,
        templates: Mapping[str, str] | None = None,
        state_store: Any = None,
        remote_command_verifier: RemoteCommandVerifier | None = None,
        remote_command_handler: Callable[[RemoteCommand], Awaitable[Any]] | None = None,
        remote_command_incident_handler: Callable[
            [RemoteCommandThrottleDecision], Awaitable[Any]
        ]
        | None = None,
    ) -> None:
        self._provider: WhatsAppProvider = provider or TwilioProvider()
        self._templates = {
            str(key).strip(): str(value).strip()
            for key, value in (templates or {}).items()
        }
        self._state_store = state_store
        self._remote_command_verifier = remote_command_verifier
        self._remote_command_handler = remote_command_handler
        self._remote_command_incident_handler = remote_command_incident_handler

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def submit(
        self,
        alert: OutboundAlert,
        to_number: str,
    ) -> AlertSendReceipt:
        """Submit a business-initiated alert through an approved template."""

        begun = await begin_attempt("whatsapp")
        if alert.sms_only:
            logger.warning(
                "WhatsAppAction.submit: the approval template cannot name the "
                "whole target; not sent on WhatsApp"
            )
            refusal = AlertSendReceipt.refused(
                channel="whatsapp", error="target_not_shown_whole"
            )
            settle_attempt(begun, refusal)
            return refusal
        template_id = self._templates.get(alert.intent.value, "")
        if not template_id:
            logger.error(
                "WhatsAppAction.submit: no template configured for intent=%s",
                alert.intent.value,
            )
            refusal = AlertSendReceipt.refused(
                channel="whatsapp", error="template_not_configured"
            )
            settle_attempt(begun, refusal)
            return refusal
        try:
            receipt = await self._provider.send_template(
                to_number,
                template_id,
                alert.template_variables,
            )
        except Exception as exc:
            logger.error(
                "WhatsAppAction.submit: provider raised unexpectedly (%s)",
                _provider_error(exc),
            )
            settle_attempt(begun, None)
            return AlertSendReceipt.refused(channel="whatsapp", error="provider_raised")
        settle_attempt(begun, receipt)
        return receipt

    @property
    def can_receive(self) -> bool:
        """Whether this run's provider can be polled."""
        return self._provider.can_read

    @property
    def can_send_possession(self) -> bool:
        """Whether a template for a candidate's possession code is configured."""
        return bool(self._templates.get(_POSSESSION_INTENT))

    async def send_possession_code(self, code: str, to_number: str) -> bool:
        """Send *code* under the `enrolment_possession` template, whose one
        variable it is; True when the provider accepted it."""
        template_id = self._templates.get(_POSSESSION_INTENT, "")
        if not template_id:
            return False
        receipt = await self._provider.send_template(
            phone_address("whatsapp", to_number), template_id, (code,)
        )
        return bool(receipt.accepted)

    async def read_inbound(
        self, since_ms: int, from_number: str | None = None
    ) -> InboundPage | None:
        """One page of the provider's records (:class:`WhatsAppProvider`)."""
        return await self._provider.read_inbound(since_ms, from_number)

    async def get_delivery_receipt(
        self,
        provider_message_id: str,
    ) -> AlertDeliveryReceipt | None:
        try:
            return await self._provider.get_delivery_receipt(provider_message_id)
        except Exception as exc:
            logger.error(
                "WhatsAppAction.get_delivery_receipt: provider raised for sid=%s (%s)",
                provider_message_id,
                _provider_error(exc),
            )
            return None

    async def listen_for_approval_response(
        self,
        from_number: str,
        timeout_seconds: int,
        since_ms: int | None = None,
        proposal_id: str | None = None,
    ) -> InboundApprovalResponse | None:
        """Poll for an inbound reply and retain its provider provenance.

        Polls every :attr:`_POLL_INTERVAL_SECONDS` seconds until a message
        arrives or *timeout_seconds* elapses.

        Args:
            from_number: The operator's WhatsApp number to listen for
                (e.g. ``"whatsapp:+234XXXXXXXXXX"``).
            timeout_seconds: Maximum seconds to wait before returning None.
            proposal_id: The ask listened for, by its reply code; a reply
                naming another is that ask's, and is passed over. So is one
                naming no code: the provider keeps it, so a listener started
                again from the same *since_ms* would only read it again.
            since_ms: Only consider messages received at or after this Unix
                timestamp (milliseconds, UTC).  Defaults to the current time
                at the moment the method is called.  Pass a timestamp captured
                *before* the approval request was sent to catch replies that
                arrive in the window between sending and starting to listen.

        Returns:
            The first provider-backed response, or None on timeout.
        """
        since_ms = since_ms if since_ms is not None else now_ms()
        deadline = time.monotonic() + timeout_seconds
        seen_remote_command_ids: set[str] = set()
        refused_ids: set[str] = set()
        # The configured contact is the sender identity of what is fetched here.
        sender = normalize_configured_sender("whatsapp", from_number)

        while time.monotonic() < deadline:
            messages = await self._provider.get_incoming(
                from_number, since_ms - CLOCK_SKEW_MS
            )
            if time.monotonic() >= deadline:
                break  # Judged now, after the fetch: a late reply answers nothing.
            for inbound in messages:
                if (
                    normalize_remote_command_sender("whatsapp", inbound.from_number)
                    != sender
                ):
                    continue
                reply = inbound.body
                if is_registry_text(reply) or whatsapp_code_in(reply) is not None:
                    continue  # The approver registry's, read by its own poll.
                extracted_command = extract_remote_command_payload(
                    {"text": reply},
                    channel="whatsapp",
                    from_number=sender,
                )
                if extracted_command is not None:
                    # An earlier listen judged one dated before this listen.
                    if inbound.received_at_ms >= since_ms:
                        await self._judge_remote_command(
                            extracted_command, sender, seen_remote_command_ids
                        )
                    continue
                if _passed_over(inbound, proposal_id, since_ms, refused_ids):
                    continue
                logger.info(
                    "WhatsAppAction.listen_for_approval_response: received a reply "
                    "sid=%s",
                    inbound.provider_message_id,
                )
                return InboundApprovalResponse(
                    body=reply,
                    channel="whatsapp",
                    from_number=inbound.from_number,
                    received_at_ms=inbound.received_at_ms,
                    provider_message_id=inbound.provider_message_id,
                    ingress=PhoneIngress.WHATSAPP_POLL,
                )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(self._POLL_INTERVAL_SECONDS, remaining))

        logger.warning(
            "WhatsAppAction.listen_for_response: timed out after %ds waiting "
            "for a reply",
            timeout_seconds,
        )
        return None

    async def listen_for_response(
        self,
        from_number: str,
        timeout_seconds: int,
        since_ms: int | None = None,
        proposal_id: str | None = None,
    ) -> str | None:
        """Backward-compatible body-only approval listener."""

        response = await self.listen_for_approval_response(
            from_number=from_number,
            timeout_seconds=timeout_seconds,
            since_ms=since_ms,
            proposal_id=proposal_id,
        )
        return response.body if response is not None else None

    async def _judge_remote_command(
        self, command: dict[str, Any], sender: str, seen: set[str]
    ) -> None:
        """Verify one structured command and run it. Its outcome is logged and
        never answered: no approved template carries it."""
        command_id = str(command.get("command_id", "") or "")
        if command_id and command_id in seen:
            return
        if command_id:
            seen.add(command_id)
        verdict = await verify_extracted_remote_command(
            command,
            channel="whatsapp",
            state_store=self._state_store,
            verifier=self._remote_command_verifier,
        )
        if verdict.accepted:
            logger.info(
                "WhatsAppAction.listen_for_response: accepted remote command "
                "command_id=%s command=%s",
                verdict.command.command_id if verdict.command else "",
                verdict.command.command if verdict.command else "",
            )
            if self._remote_command_handler is not None and verdict.command:
                await self._remote_command_handler(verdict.command)
            return
        logger.warning(
            "WhatsAppAction.listen_for_response: rejected remote command reason=%s",
            verdict.reason,
        )
        throttle = await evaluate_rejection_feedback(
            state_store=self._state_store,
            channel="whatsapp",
            from_number=sender,
        )
        if throttle.incident_logged:
            await self._notify_remote_command_incident(throttle)

    async def _notify_remote_command_incident(
        self,
        decision: RemoteCommandThrottleDecision,
    ) -> None:
        if self._remote_command_incident_handler is None:
            return
        try:
            await self._remote_command_incident_handler(decision)
        except Exception:
            logger.exception("WhatsAppAction: remote command incident handler failed")


def _passed_over(
    inbound: InboundWhatsAppMessage,
    code: str | None,
    since_ms: int,
    refused: set[str],
) -> bool:
    """Whether the listener for the ask with *code* leaves *inbound* unread.

    A reply naming another ask is that ask's. A reply that names no code is one
    the dispatcher would refuse; the provider keeps it, so a listen started
    again would only read it again. It is reported once per listen (*refused*,
    its provider IDs), and not at all when it is dated before the ask.
    """
    if names_another_proposal(inbound.body, code):
        return True
    if not code:
        return False
    heard = classify_approval_response(
        classifiable_reply(inbound.body), reply_code=code
    )
    if heard != "invalid":
        return False
    if (
        inbound.received_at_ms >= since_ms
        and inbound.provider_message_id not in refused
    ):
        refused.add(inbound.provider_message_id)
        logger.warning(
            "WhatsAppAction.listen_for_approval_response: a reply sid=%s named "
            "no code of its ask; it changes nothing",
            inbound.provider_message_id,
        )
    return True


def _provider_error(exc: BaseException) -> str:
    """What a provider's failure may say in a log: its type and numbers. Its
    text can carry a recipient, a body or an account's request URL."""
    parts = [type(exc).__name__]
    for name in ("status", "code"):
        value = getattr(exc, name, None)
        if type(value) is int:
            parts.append(f"{name}={value}")
    return " ".join(parts)


def _sent_ms(message: object) -> int | None:
    return _provider_datetime_ms(
        getattr(message, "date_sent", None) or getattr(message, "date_created", None)
    )


def _provider_datetime_ms(value: object) -> int | None:
    if not isinstance(value, datetime.datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return int(value.timestamp() * 1000)
