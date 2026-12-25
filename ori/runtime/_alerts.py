# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Alert delivery: send or queue, alert policy, the setup notice, and the outbox."""

import asyncio
import contextlib
import functools
import json
import logging
import secrets
from collections.abc import Awaitable, Callable, Generator
from dataclasses import dataclass
from typing import Any, cast

from ori.actions.alert_delivery import (
    AlertIntent,
    AlertSendReceipt,
    NoticeDelivery,
    NoticeKind,
    OutboundAlert,
    build_outbound_alert,
    notice_is_mandatory,
)
from ori.actions.alert_failover import CAP_SPENT, AlertFailoverSender
from ori.actions.attempt_observation import (
    AttemptObserver,
    observing_attempts,
)
from ori.config import Config
from ori.policy.alert_classes import alert_class_for_trigger
from ori.reasoning.action_taken import SUPPRESSED
from ori.reasoning.tier_d_failure_notice import (
    FAILURE_NOTICE_TRIGGER,
    direct_failure_notice,
    failure_notice_text,
)
from ori.runtime._alert_text import (
    alert_policy_count_key,
    build_alert_id,
    coerce_alert_send_receipt,
    count_active_triggers,
    format_alert_timestamp,
    resolve_setup_notification_channels,
    setup_success_message,
    withheld_tally_key,
)
from ori.runtime._core import RuntimeCore
from ori.utils.bool_utils import is_truthy
from ori.utils.time_utils import now_ms

logger = logging.getLogger("ori.runtime")

# The recorded cause of each kind of withheld optional notice.
_WITHHELD_REASONS = {"disabled": "customer_preference", "capped": "monthly_cap"}


@dataclass
class _FirstAttempt:
    """What a first send settled: whether it was accepted, and recorded if so."""

    accepted: bool = False
    recorded: bool = False


class AlertDelivery(RuntimeCore):
    """Sending or queueing alerts under alert policy, and draining the durable outbox."""

    def _configure_alert_outbox(self, alert_outbox_cfg: dict[str, Any]) -> None:
        cfg = alert_outbox_cfg if isinstance(alert_outbox_cfg, dict) else {}
        self._alert_outbox_retry_interval_s = (
            float(cfg.get("retry_interval_minutes", 0.5)) * 60.0
        )
        self._alert_outbox_batch_size = int(cfg.get("batch_size", 50))
        self._alert_outbox_max_non_tier_d_attempts = int(
            cfg.get("max_non_tier_d_attempts", 10)
        )
        self._alert_outbox_tier_d_critical_threshold = int(
            cfg.get("tier_d_critical_warning_threshold", 3)
        )

    def _notice_attempts(
        self,
        *,
        alert_id: str,
        report_alert_id: object,
        notice_kind: object,
        alert_class: object,
        intent: object,
    ) -> AttemptObserver | None:
        """The observer of one reported notice's provider calls, or None.

        Reported notices are the operator notices alert-delivery/v1 names: the
        startup notice and Tier C approval traffic are not among them.
        """
        reporter = self._alert_reporter
        if (
            reporter is None
            or str(intent) != AlertIntent.TIER_A_ALERT.value
            or not report_alert_id
        ):
            return None
        return reporter.observer(
            alert_id=alert_id,
            report_alert_id=str(report_alert_id),
            notice=str(notice_kind),
            alert_class=None if alert_class is None else str(alert_class),
        )

    def _raise_on_app(
        self,
        *,
        text: str,
        notice_kind: str,
        alert_class: str | None = None,
        intent: str = AlertIntent.TIER_A_ALERT.value,
        alert_id: str | None = None,
        notice_key: str = "",
    ) -> None:
        """Raise one operator notice on `app`, whatever its other channels do.

        The notices are `_notice_attempts`'s. Nothing is awaited or returned.
        """
        if self._app_notices is None or intent != AlertIntent.TIER_A_ALERT.value:
            return
        self._app_notices.raise_notice(
            notice=notice_kind,
            alert_class=alert_class,
            text=text,
            alert_id=alert_id,
            notice_key=notice_key,
        )

    def _row_attempts(self, row: dict[str, Any]) -> AttemptObserver | None:
        """The observer of a queued row's retry."""
        return self._notice_attempts(
            alert_id=str(row["alert_id"]),
            report_alert_id=row.get("report_alert_id"),
            notice_kind=row.get("notice_kind"),
            alert_class=row.get("alert_class"),
            intent=row.get("intent", AlertIntent.TIER_A_ALERT.value),
        )

    @contextlib.contextmanager
    def _first_attempt(self, alert_id: str) -> Generator[_FirstAttempt, None, None]:
        """Keep *alert_id*'s row out of the retry loop while its first send runs.

        Each send holds the row once, so an overlapping send of the same alert
        keeps it held. The hold ends with the send unless an acceptance was
        observed and not recorded: the row then stays out of this process's
        retries, and is sent again after a restart. A send cancelled before its
        receipt returned is released, as a refusal is.
        """
        attempt = _FirstAttempt()
        holds = self._alert_first_attempts
        holds[alert_id] += 1
        try:
            yield attempt
        finally:
            if attempt.recorded or not attempt.accepted:
                holds[alert_id] -= 1
                if holds[alert_id] <= 0:
                    del holds[alert_id]

    async def _send_or_queue_alert(
        self,
        *,
        channel: str,
        message: str,
        recipient: str,
        action_tier: str,
        trigger_name: str,
        original_ts: int,
        received_at_ms: int,
        alert_sender: AlertFailoverSender,
        allow_failover: bool = True,
        outbound_alert: OutboundAlert | None = None,
        skill_name: str = "",
        skill_is_first_party: bool = False,
        notice_kind: str = NoticeKind.OPTIONAL.value,
        delivery: NoticeDelivery = NoticeDelivery.SEND_NOW,
        notice_key: str = "",
        app_text: str | None = None,
        proposal_id: str = "",
    ) -> bool | str:
        """Durably record an alert, then attempt provider acceptance.

        ``original_ts`` is the event's own account of when it happened and is
        kept raw; ``received_at_ms`` is the runtime's clock when it saw the
        event, and it is what the provider template's "detected at" slot shows.

        Returns True if the provider accepted it or a durable retry obligation
        exists, False if neither holds, or `SUPPRESSED` when a customer
        preference withheld the notice. Suppression is deliberate non-action,
        not a failed attempt. Provider acceptance is not handset delivery.

        *notice_kind* is the caller's, decided when the notice is created and
        stored on the row: a mandatory notice passes no preference or cap and
        is never abandoned. Under `NoticeDelivery.QUEUE_ONLY` no attempt is made
        here: True only once the row is committed, and the outbox loop makes
        the first attempt. *proposal_id* names the Tier C proposal a
        ``protection_degraded`` safe-default notice is held once for.

        The notice is raised on `app` too, once per *notice_key*, as *app_text*
        where the message can hold text the runtime did not write. A cap or a missing recipient
        withholds nothing there, and nothing there changes what this returns.
        """
        alert_class = (
            None
            if notice_is_mandatory(notice_kind)
            else alert_class_for_trigger(
                skill_name,
                trigger_name,
                first_party=skill_is_first_party,
                loaded_skills=self._loaded_skills,
            )
        )
        raise_on_app = functools.partial(
            self._raise_on_app,
            text=message if app_text is None else app_text,
            notice_kind=notice_kind,
            alert_class=alert_class,
            intent=(
                AlertIntent.TIER_A_ALERT
                if outbound_alert is None
                else outbound_alert.intent
            ).value,
            notice_key=notice_key,
        )
        if await self._withheld_by_preference(
            channel,
            skill_name,
            skill_is_first_party,
            trigger_name,
            action_tier,
            notice_kind,
        ):
            if self._app_notices is not None:
                self._app_notices.withheld(
                    alert_class=alert_class, notice_key=notice_key
                )
            return SUPPRESSED

        if await self._withheld_by_cap(
            channel,
            skill_name,
            skill_is_first_party,
            trigger_name,
            action_tier,
            notice_kind,
        ):
            raise_on_app()
            return False

        if not recipient:
            # Checked after the preference and the cap, because a notice either
            # withheld was not going to be sent to anyone. Reporting it as a
            # missing recipient would record a configuration fault the
            # deployment does not have.
            logger.warning(
                "[runtime] %s alert skipped: operator_contact not configured", channel
            )
            raise_on_app()
            return False

        if received_at_ms <= 0:
            logger.warning(
                "[runtime] alert trigger=%s arrived with no receipt; using now",
                trigger_name,
            )
            received_at_ms = now_ms()
        alert = outbound_alert or build_outbound_alert(
            intent=AlertIntent.TIER_A_ALERT,
            sms_body=message,
            template_variables=(
                trigger_name or "configured risk",
                self._device_location or self._device_id or "site",
                format_alert_timestamp(received_at_ms, self._device_timezone),
            ),
        )
        alert_id = build_alert_id(
            channel=channel,
            recipient=recipient,
            alert=alert,
            action_tier=action_tier,
            trigger_name=trigger_name,
            original_ts=original_ts,
            notice_kind=notice_kind,
            proposal_id=proposal_id,
        )
        with self._first_attempt(alert_id) as attempt:
            return await self._first_send(
                attempt,
                alert_id,
                alert,
                channel=channel,
                recipient=recipient,
                action_tier=action_tier,
                trigger_name=trigger_name,
                original_ts=original_ts,
                alert_sender=alert_sender,
                allow_failover=allow_failover,
                notice_kind=notice_kind,
                alert_class=alert_class,
                delivery=delivery,
                raise_on_app=raise_on_app,
            )

    async def _first_send(
        self,
        attempt: _FirstAttempt,
        alert_id: str,
        alert: OutboundAlert,
        *,
        channel: str,
        recipient: str,
        action_tier: str,
        trigger_name: str,
        original_ts: int,
        alert_sender: AlertFailoverSender,
        allow_failover: bool,
        notice_kind: str,
        alert_class: str | None = None,
        delivery: NoticeDelivery = NoticeDelivery.SEND_NOW,
        raise_on_app: Callable[..., None] | None = None,
    ) -> bool:
        """Queue the row, then make the first attempt: `_send_or_queue_alert`'s send."""
        inserted = False
        report_alert_id = secrets.token_hex(16)
        if self._state_store is not None:
            inserted = await self._state_store.enqueue_alert(
                alert_id=alert_id,
                channel=channel,
                recipient=recipient,
                message=alert.sms_body,
                intent=alert.intent.value,
                template_variables=alert.template_variables,
                action_tier=action_tier,
                trigger_name=trigger_name,
                original_ts=original_ts,
                notice_kind=notice_kind,
                report_alert_id=report_alert_id,
                alert_class=alert_class,
            )
            if not inserted:
                logger.debug(
                    "[runtime] alert already recorded id=%s channel=%s",
                    alert_id,
                    channel,
                )
                return True
        if raise_on_app is not None:
            raise_on_app(alert_id=report_alert_id)

        if delivery is NoticeDelivery.QUEUE_ONLY:
            if not inserted:
                logger.error(
                    "[runtime] %s alert id=%s not queued: StateStore is unavailable",
                    channel,
                    alert_id,
                )
                return False
            logger.info(
                "[runtime] queued %s alert id=%s for the outbox loop's first attempt",
                channel,
                alert_id,
            )
            return True

        # Stamped only once a send is actually attempted. These timestamps are
        # published in the health snapshot, and a customer preference or a cap
        # that stopped the alert would otherwise report activity that never
        # happened.
        alert_ts = now_ms()
        self._last_alert_timestamps_by_channel[channel] = alert_ts
        if trigger_name:
            self._last_alert_timestamps_by_trigger[trigger_name] = alert_ts

        observer = self._notice_attempts(
            alert_id=alert_id,
            report_alert_id=report_alert_id if inserted else None,
            notice_kind=notice_kind,
            alert_class=alert_class,
            intent=alert.intent.value,
        )
        with observing_attempts(observer):
            receipt = await self._submit(
                alert_sender,
                alert,
                recipient,
                channel,
                allow_failover=allow_failover,
                budget=self._budget_check(notice_kind, action_tier),
            )

        attempt.accepted = receipt.accepted
        if receipt.accepted:
            await self._record_first_acceptance(attempt, alert_id, receipt)
            await self._record_policy_counted_alert(
                receipt.channel, action_tier=action_tier, notice_kind=notice_kind
            )
            logger.info(
                "[runtime] provider accepted alert id=%s channel=%s status=%s sid=%s",
                alert_id,
                receipt.channel,
                receipt.provider_status,
                receipt.provider_message_id,
            )
            return True

        if inserted:
            # Not counted against the cap: nothing was delivered. The retry
            # that a provider accepts is counted then.
            logger.info(
                "[runtime] queued refused %s alert id=%s tier=%s trigger=%s original_ts=%d",
                channel,
                alert_id,
                action_tier,
                trigger_name,
                original_ts,
            )
            return True

        logger.error(
            "[runtime] alert provider refused submission and StateStore is unavailable; dropping alert"
        )
        return False

    async def _send_or_queue_safety_alert(
        self,
        *,
        message: str,
        trigger_name: str,
        alert_sender: AlertFailoverSender,
        recipient: str = "",
        notice_key: str = "",
    ) -> bool:
        """Mandatory notices: acceptance or durable queue, structurally outside
        DevicePolicy — no external-alert gate is consulted and no
        policy-counted counter moves.

        Two callers, admitted by one rule: a notice that a protection is
        absent or failed must not be suppressed by an entitlement cap, because
        suppressing it leaves an operator believing something is being watched
        that is not. The safety registry's sink is one. A configured sensor
        that never connected is the other, and it qualifies for the same
        reason — the runtime cannot measure what it was told to measure. A
        persistent measurement loss is the third, and its escalation is why
        `recipient` exists: from the second stage the notice is addressed to
        the secondary contact, and it must stay on this route to get there.
        An entitlement cap that silenced the escalation would leave exactly
        the operator who has not acted still not knowing.
        Never reachable from skills or ordinary action execution.

        *notice_key* names a notice the caller tries again until this returns
        True, so it is raised on `app` once however many tries it takes."""
        recipient = recipient or self._operator_contact
        if not recipient:
            logger.warning(
                "[safety] notice not sent: operator_contact is not configured"
            )
            self._raise_on_app(
                text=message,
                notice_kind=NoticeKind.PROTECTION_DEGRADED.value,
                notice_key=notice_key,
            )
            return False
        channel = self._primary_alert_channel
        alert_ts = now_ms()
        alert = build_outbound_alert(
            intent=AlertIntent.TIER_A_ALERT,
            sms_body=message,
            template_variables=(
                trigger_name or "configured risk",
                self._device_location or self._device_id or "site",
                format_alert_timestamp(alert_ts, self._device_timezone),
            ),
        )
        alert_id = build_alert_id(
            channel=channel,
            recipient=recipient,
            alert=alert,
            action_tier="A",
            trigger_name=trigger_name,
            original_ts=alert_ts,
            notice_kind=NoticeKind.PROTECTION_DEGRADED.value,
        )
        with self._first_attempt(alert_id) as attempt:
            return await self._first_safety_send(
                attempt,
                alert_id,
                alert,
                channel=channel,
                recipient=recipient,
                trigger_name=trigger_name,
                alert_ts=alert_ts,
                alert_sender=alert_sender,
                notice_key=notice_key,
            )

    async def _first_safety_send(
        self,
        attempt: _FirstAttempt,
        alert_id: str,
        alert: OutboundAlert,
        *,
        channel: str,
        recipient: str,
        trigger_name: str,
        alert_ts: int,
        alert_sender: AlertFailoverSender,
        notice_key: str = "",
    ) -> bool:
        """Queue the row, then make the first attempt: the safety notice's send."""
        inserted = False
        report_alert_id = secrets.token_hex(16)
        if self._state_store is not None:
            inserted = await self._state_store.enqueue_alert(
                alert_id=alert_id,
                channel=channel,
                recipient=recipient,
                message=alert.sms_body,
                intent=alert.intent.value,
                template_variables=alert.template_variables,
                action_tier="A",
                trigger_name=trigger_name,
                original_ts=alert_ts,
                notice_kind=NoticeKind.PROTECTION_DEGRADED.value,
                report_alert_id=report_alert_id,
            )
            if not inserted:
                return True
        self._raise_on_app(
            text=alert.sms_body,
            notice_kind=NoticeKind.PROTECTION_DEGRADED.value,
            alert_id=report_alert_id,
            notice_key=notice_key,
        )

        self._last_alert_timestamps_by_channel[channel] = alert_ts
        self._last_alert_timestamps_by_trigger[trigger_name] = alert_ts
        observer = self._notice_attempts(
            alert_id=alert_id,
            report_alert_id=report_alert_id if inserted else None,
            notice_kind=NoticeKind.PROTECTION_DEGRADED.value,
            alert_class=None,
            intent=alert.intent.value,
        )
        try:
            with observing_attempts(observer):
                receipt = coerce_alert_send_receipt(
                    await alert_sender.send(
                        alert=alert,
                        to_number=recipient,
                        preferred_channel=channel,
                    ),
                    fallback_channel=channel,
                )
        except Exception:
            logger.exception(
                "[safety] %s notice send failed; falling back to outbox", channel
            )
            receipt = AlertSendReceipt.refused(channel=channel, error="sender_raised")
        attempt.accepted = receipt.accepted
        if receipt.accepted:
            await self._record_first_acceptance(attempt, alert_id, receipt)
            return True
        if inserted:
            return True
        logger.error("[safety] notice submission failed and StateStore is unavailable")
        return False

    async def _record_first_acceptance(
        self, attempt: _FirstAttempt, alert_id: str, receipt: AlertSendReceipt
    ) -> None:
        """Record a first send's acceptance; a failure to record it is raised."""
        if self._state_store is not None:
            await self._state_store.mark_alert_accepted(
                alert_id,
                accepted_channel=receipt.channel,
                provider_message_id=receipt.provider_message_id,
                provider_status=receipt.provider_status or "accepted",
                accepted_at_ms=receipt.accepted_at_ms or now_ms(),
                delivered_at_ms=receipt.delivered_at_ms,
            )
        attempt.recorded = True

    def _tier_d_failure_notice_route(
        self, context: Any
    ) -> Callable[[str, str], Awaitable[None]]:
        """The dispatcher's route for the notice that a Tier D act failed."""
        alert_sender = context.alert_sender
        sms_action = context.sms_action
        self._tier_d_last_resort = sms_action

        async def route(action: str, device_id: str) -> None:
            if alert_sender is None:
                # No outbox route: the direct SMS alone, as before it existed.
                self._raise_on_app(
                    text=failure_notice_text(action, device_id),
                    notice_kind=NoticeKind.TIER_D.value,
                )
                contact = self._operator_contact
                await direct_failure_notice(sms_action, contact, action, device_id)
                return
            await self._send_tier_d_failure_notice(
                action, device_id, alert_sender=alert_sender, last_resort=sms_action
            )

        return route

    async def _send_tier_d_failure_notice(
        self,
        action: str,
        device_id: str,
        *,
        alert_sender: AlertFailoverSender,
        last_resort: Any,
    ) -> None:
        """Notify the operator that a Tier D act failed: sent at once, queued beside.

        The first attempt waits on no store: the failover sender, then the
        direct SMS as last resort, whatever channel configuration or posture
        would exclude. Its `tier_d` row is written beside it, and the retry
        loop leaves the row alone until that attempt is settled: refused, or
        accepted and recorded. An acceptance that cannot be recorded keeps the
        row out of this process's retries; after a restart it is sent again.
        Until the row commits there is no durable retry obligation: a crash
        before then loses the notice. A shutdown that finds the primary channel
        hung can end its drain before the SMS is tried, and so lose an
        uncommitted notice.
        """
        recipient = self._operator_contact
        if not recipient:
            self._raise_on_app(
                text=failure_notice_text(action, device_id),
                notice_kind=NoticeKind.TIER_D.value,
            )
            await direct_failure_notice(last_resort, recipient, action, device_id)
            return
        channel = self._primary_alert_channel
        alert_ts = now_ms()
        alert = build_outbound_alert(
            intent=AlertIntent.TIER_A_ALERT,
            sms_body=failure_notice_text(action, device_id),
            template_variables=(
                f"{action} may not have run"[:64],
                self._device_location or self._device_id or "site",
                format_alert_timestamp(alert_ts, self._device_timezone),
            ),
        )
        trigger_name = f"{FAILURE_NOTICE_TRIGGER}{action}"
        # Random, not derived from the clock or the text: every failure is its
        # own notice, whatever the clock reads, before or after a restart.
        alert_id = secrets.token_hex(32)
        report_alert_id = secrets.token_hex(16)
        with self._first_attempt(alert_id) as attempt:
            queued = (
                None
                if self._state_store is None
                else asyncio.ensure_future(
                    self._state_store.enqueue_alert(
                        alert_id=alert_id,
                        channel=channel,
                        recipient=recipient,
                        message=alert.sms_body,
                        intent=alert.intent.value,
                        template_variables=alert.template_variables,
                        action_tier="A",
                        trigger_name=trigger_name,
                        original_ts=alert_ts,
                        notice_kind=NoticeKind.TIER_D.value,
                        report_alert_id=report_alert_id,
                    )
                )
            )
            self._raise_on_app(
                text=alert.sms_body,
                notice_kind=NoticeKind.TIER_D.value,
                alert_id=report_alert_id,
            )
            # Reported only when its row exists: the attempt names its notice.
            observer = (
                None
                if queued is None
                else self._notice_attempts(
                    alert_id=alert_id,
                    report_alert_id=report_alert_id,
                    notice_kind=NoticeKind.TIER_D.value,
                    alert_class=None,
                    intent=alert.intent.value,
                )
            )
            with observing_attempts(observer):
                receipt = await self._submit(
                    alert_sender,
                    alert,
                    recipient,
                    channel,
                    allow_failover=True,
                    budget=self._budget_check(NoticeKind.TIER_D.value, "A"),
                )
                if not receipt.accepted and await direct_failure_notice(
                    last_resort, recipient, action, device_id
                ):
                    receipt = AlertSendReceipt.accepted_without_provider_receipt(
                        channel="sms"
                    )
            attempt.accepted = receipt.accepted
            attempt.recorded = await self._record_tier_d_failure_notice(
                queued, alert_id, receipt
            )

    async def _record_tier_d_failure_notice(
        self,
        queued: asyncio.Future[bool] | None,
        alert_id: str,
        receipt: AlertSendReceipt,
    ) -> bool:
        """Settle the first attempt's row: accepted, or left for the retry loop.

        False only when the send was accepted and that could not be recorded.
        """
        inserted = False
        if queued is not None:
            try:
                inserted = await queued
            except Exception:
                logger.exception("[runtime] the Tier D failure notice was not queued")
        if receipt.accepted and inserted and self._state_store is not None:
            try:
                await self._state_store.mark_alert_accepted(
                    alert_id,
                    accepted_channel=receipt.channel,
                    provider_message_id=receipt.provider_message_id,
                    provider_status=receipt.provider_status or "accepted",
                    accepted_at_ms=receipt.accepted_at_ms or now_ms(),
                    delivered_at_ms=receipt.delivered_at_ms,
                )
            except Exception:
                logger.exception(
                    "[runtime] an accepted Tier D failure notice was not recorded "
                    "(alert id %s); it is sent again after a restart",
                    alert_id,
                )
                return False
        elif not receipt.accepted and not inserted:
            logger.critical(
                "[runtime] the notice that a Tier D act is not confirmed was neither accepted "
                "nor queued: nothing will retry it (alert id %s)",
                alert_id,
            )
        return True

    async def _submit(
        self,
        alert_sender: AlertFailoverSender,
        alert: OutboundAlert,
        recipient: str,
        channel: str,
        *,
        allow_failover: bool,
        budget: dict[str, Any],
    ) -> AlertSendReceipt:
        """One submission of a first send, under *budget*'s per-channel cap check."""
        try:
            if allow_failover:
                receipt = coerce_alert_send_receipt(
                    await alert_sender.send(
                        alert=alert,
                        to_number=recipient,
                        preferred_channel=channel,
                        **budget,
                    ),
                    fallback_channel=channel,
                )
            elif budget and not await budget["may_use"](channel):
                receipt = AlertSendReceipt.refused(channel=channel, error=CAP_SPENT)
            else:
                exact_sender = getattr(alert_sender, "send_exact", None)
                if callable(exact_sender):
                    # `callable()` narrows to a callable returning `object`,
                    # which is not awaitable. The cast names the contract a
                    # duck-typed sender must satisfy; the guard is unchanged,
                    # so a non-callable attribute still falls through to
                    # `send()` rather than being invoked.
                    send_exact = cast(Callable[..., Awaitable[object]], exact_sender)
                    receipt = coerce_alert_send_receipt(
                        await send_exact(
                            alert=alert,
                            to_number=recipient,
                            channel=channel,
                        ),
                        fallback_channel=channel,
                    )
                else:
                    receipt = coerce_alert_send_receipt(
                        await alert_sender.send(
                            alert=alert,
                            to_number=recipient,
                            preferred_channel=channel,
                            **budget,
                        ),
                        fallback_channel=channel,
                    )
        except Exception:
            logger.exception(
                "[runtime] unexpected %s send failure; falling back to outbox queue",
                channel,
            )
            receipt = AlertSendReceipt.refused(channel=channel, error="sender_raised")
        return receipt

    def _budget_check(self, notice_kind: object, action_tier: str) -> dict[str, Any]:
        """``may_use`` for an optional notice's send: the cap, judged per channel.

        Empty for a mandatory notice, and wherever no cap can apply, so those
        sends are unchanged.
        """
        if notice_is_mandatory(notice_kind):
            return {}
        if self._dispatcher is None or self._state_store is None:
            return {}

        async def may_use(channel: str) -> bool:
            return await self._policy_permits_external_alert(
                channel=channel, action_tier=action_tier, notice_kind=str(notice_kind)
            )

        return {"may_use": may_use}

    async def _withheld_by_cap(
        self,
        channel: str,
        skill_name: str,
        first_party: bool,
        trigger_name: str,
        action_tier: str,
        notice_kind: str,
    ) -> bool:
        """Whether the channel's monthly cap withholds this notice; tally it if so."""
        if await self._policy_permits_external_alert(
            channel=channel, action_tier=action_tier, notice_kind=notice_kind
        ):
            return False
        logger.info(
            "[runtime] %s alert suppressed by DevicePolicy monthly cap tier=%s trigger=%s",
            channel,
            action_tier,
            trigger_name,
        )
        await self._record_withheld_alert(
            "capped",
            channel=channel,
            alert_class=alert_class_for_trigger(
                skill_name,
                trigger_name,
                first_party=first_party,
                loaded_skills=self._loaded_skills,
            ),
            trigger_name=trigger_name,
            action_tier=action_tier,
        )
        return True

    async def _withheld_by_preference(
        self,
        channel: str,
        skill_name: str,
        first_party: bool,
        trigger_name: str,
        action_tier: str,
        notice_kind: str,
    ) -> bool:
        """Whether a customer preference withholds this notice; record it if so."""
        if self._policy_permits_alert_class(
            skill_name,
            trigger_name,
            action_tier=action_tier,
            first_party=first_party,
            notice_kind=notice_kind,
        ):
            return False
        alert_class = alert_class_for_trigger(
            skill_name,
            trigger_name,
            first_party=first_party,
            loaded_skills=self._loaded_skills,
        )
        logger.info(
            "[runtime] %s alert suppressed by customer preference "
            "skill=%s trigger=%s class=%s",
            channel,
            skill_name,
            trigger_name,
            alert_class,
        )
        await self._record_withheld_alert(
            "disabled",
            channel=channel,
            alert_class=alert_class,
            trigger_name=trigger_name,
            action_tier=action_tier,
        )
        return True

    def _policy_permits_alert_class(
        self,
        skill_name: str,
        trigger_name: str,
        *,
        action_tier: str = "A",
        first_party: bool = False,
        notice_kind: str = NoticeKind.OPTIONAL.value,
    ) -> bool:
        """Whether a customer preference leaves this trigger's notice on.

        Reached only from `_send_or_queue_alert`. Mandatory notices travel
        `_send_or_queue_safety_alert`, which does not call this and must not.
        No policy means no preference, so the notice stands.
        """
        if notice_is_mandatory(notice_kind):
            return True
        alert_class = alert_class_for_trigger(
            skill_name,
            trigger_name,
            first_party=first_party,
            loaded_skills=self._loaded_skills,
        )
        if alert_class is None:
            return True
        if self._dispatcher is None:
            return True
        return self._dispatcher.permits_alert_class(
            alert_class, action_tier=action_tier
        )

    async def _record_withheld_alert(
        self,
        reason: str,
        *,
        channel: str,
        alert_class: str | None,
        trigger_name: str,
        action_tier: str,
    ) -> None:
        """Tally an optional notice withheld by preference (``disabled``) or cap (``capped``).

        One row per reason, channel, class and month, like the cap counter
        beside it, so a trigger withheld at the poll rate adds no rows within a
        month. Earlier months are not pruned. The month is the runtime's clock
        at the decision, never the event's own time.
        """
        if self._state_store is None:
            return
        key = withheld_tally_key(reason, channel, alert_class, now_ms())
        try:
            raw = await self._state_store.get_skill_state(
                "__runtime_alert_preferences__", key
            )
            try:
                previous = json.loads(raw) if raw else {}
            except ValueError:
                previous = {}
            count = int(previous.get("count", 0) or 0) + 1
            await self._state_store.set_skill_state(
                "__runtime_alert_preferences__",
                key,
                json.dumps(
                    {
                        "outcome": reason,
                        "reason": _WITHHELD_REASONS[reason],
                        "channel": channel,
                        "alert_class": alert_class,
                        "action_tier": action_tier,
                        "count": count,
                        "last_trigger_name": trigger_name,
                        "last_suppressed_ms": now_ms(),
                    },
                    sort_keys=True,
                ),
            )
        except Exception:
            logger.exception("[runtime] failed to record a withheld alert outcome")
        if self._alert_reporter is not None:
            self._alert_reporter.withheld(
                channel=channel, alert_class=alert_class, reason=reason
            )

    async def _policy_permits_external_alert(
        self,
        *,
        channel: str,
        action_tier: str,
        notice_kind: str = NoticeKind.OPTIONAL.value,
    ) -> bool:
        if notice_is_mandatory(notice_kind):
            return True
        if self._dispatcher is None or self._state_store is None:
            return True
        count = await self._current_policy_counted_alerts(channel)
        return self._dispatcher.permits_external_alert(
            channel=channel,
            action_tier=action_tier,
            current_month_count=count,
        )

    async def _current_policy_counted_alerts(self, channel: str) -> int:
        if self._state_store is None:
            return 0
        raw = await self._state_store.get_skill_state(
            "__runtime_alert_policy__",
            alert_policy_count_key(channel, now_ms()),
        )
        try:
            return max(0, int(raw or "0"))
        except (TypeError, ValueError):
            return 0

    async def _record_policy_counted_alert(
        self,
        channel: str,
        *,
        action_tier: str,
        notice_kind: str = NoticeKind.OPTIONAL.value,
    ) -> None:
        if notice_is_mandatory(notice_kind):
            return
        if self._state_store is None:
            return
        observed_at = now_ms()  # one sample: the key's month is the recorded one
        try:
            await self._state_store.increment_skill_counter(
                "__runtime_alert_policy__",
                alert_policy_count_key(channel, observed_at),
                observed_at,
            )
        except Exception:
            logger.error(
                "[runtime] an observed %s provider acceptance was not recorded; "
                "this month's alert usage now undercounts it",
                channel,
                exc_info=True,
            )

    async def _send_setup_success_notifications(
        self,
        config: Config,
        alert_sender: AlertFailoverSender,
    ) -> None:
        setup_cfg = (
            config.actions.setup_notifications
            if isinstance(config.actions.setup_notifications, dict)
            else {}
        )
        if not is_truthy(setup_cfg.get("enabled", False)):
            return

        if not self._operator_contact:
            logger.warning(
                "[runtime] setup notification skipped: operator_contact not configured"
            )
            return

        channels = resolve_setup_notification_channels(
            setup_cfg.get("channels", ["primary"]),
            config.actions.primary_alert_channel,
        )
        if not channels:
            logger.warning("[runtime] setup notification skipped: no valid channels")
            return

        channel_enabled = {
            "sms": is_truthy(config.actions.sms.get("enabled", False)),
            "whatsapp": is_truthy(config.actions.whatsapp.get("enabled", False)),
        }
        connected_sensor_count = len(self._connected_sensor_ids)
        active_trigger_count = count_active_triggers(
            configured_sensors=config.sensors,
            connected_sensor_ids=self._connected_sensor_ids,
            loaded_skills=self._loaded_skills,
        )
        message = setup_success_message(
            config=config,
            connected_sensor_count=connected_sensor_count,
            active_trigger_count=active_trigger_count,
        )
        original_ts = self._runtime_started_at_ms or now_ms()
        startup_alert = build_outbound_alert(
            intent=AlertIntent.STARTUP,
            sms_body=message,
            template_variables=(
                config.device.location or "site",
                connected_sensor_count,
                active_trigger_count,
            ),
        )
        for channel in channels:
            if not channel_enabled.get(channel, False):
                logger.info(
                    "[runtime] setup notification skipped for disabled channel=%s",
                    channel,
                )
                continue
            try:
                await self._send_or_queue_alert(
                    channel=channel,
                    message=message,
                    recipient=self._operator_contact,
                    action_tier="A",
                    trigger_name="runtime_setup_complete",
                    original_ts=original_ts,
                    received_at_ms=original_ts,
                    alert_sender=alert_sender,
                    allow_failover=False,
                    outbound_alert=startup_alert,
                )
            except Exception:
                logger.exception(
                    "[runtime] setup notification failed unexpectedly on channel=%s",
                    channel,
                )

    async def _alert_delivery_loop(
        self,
        alert_sender: AlertFailoverSender,
    ) -> None:
        """Retry refused alerts and reconcile accepted provider receipts."""
        while not self._shutdown_event.is_set():
            try:
                await asyncio.wait_for(
                    self._shutdown_event.wait(),
                    timeout=self._alert_outbox_retry_interval_s,
                )
                break
            except asyncio.TimeoutError:
                pass  # the retry interval elapsed: drain the outbox again

            if self._state_store is None:
                continue

            try:
                await self._reconcile_alert_delivery_receipts(alert_sender)
            except Exception:
                # As a failed fetch: logged, and the retries below still run.
                logger.exception("[runtime] alert receipt reconcile failed")

            try:
                pending = await self._next_retry_batch(self._alert_outbox_batch_size)
            except Exception:
                logger.exception("[runtime] alert outbox fetch failed")
                continue

            for alert in pending:
                try:
                    channel = str(alert["channel"])
                    message = str(alert["message"])
                    recipient = str(alert["recipient"])
                    action_tier = str(alert["action_tier"]).upper()
                    mandatory = notice_is_mandatory(alert.get("notice_kind"))
                    trigger_name = str(alert.get("trigger_name", "") or "")
                    attempt_count = int(alert.get("attempt_count", 0))
                    alert_id = str(alert["alert_id"])
                    intent = AlertIntent(str(alert.get("intent", "tier_a_alert")))
                    template_variables = tuple(alert.get("template_variables") or ())
                    if not template_variables:
                        # A row queued before template variables were stored:
                        # the "detected at" slot takes the queue receipt, never
                        # the event's producer time.
                        queued_at = int(alert.get("queued_at_ms", 0) or 0)
                        template_variables = (
                            trigger_name or "configured risk",
                            self._device_location or self._device_id or "site",
                            format_alert_timestamp(
                                queued_at if queued_at > 0 else now_ms(),
                                self._device_timezone,
                            ),
                        )
                    outbound_alert = OutboundAlert(
                        intent=intent,
                        sms_body=message,
                        template_variables=template_variables,
                    )
                except Exception:
                    logger.exception("[runtime] malformed outbox row: %r", alert)
                    continue

                # A store error on one row is logged, and the loop goes on:
                # a loop ended by one row would leave every row unsent.
                try:
                    # Re-read just before the send: the batch is a snapshot, and a
                    # first attempt may have taken the row, or settled it, since.
                    if not await self._state_store.alert_is_retryable(alert_id):
                        continue
                    if alert_id in self._alert_first_attempts:
                        continue
                    with observing_attempts(self._row_attempts(alert)):
                        receipt = await self._retry_submit(
                            alert_sender,
                            outbound_alert,
                            alert,
                            recipient=recipient,
                            channel=channel,
                            attempt_count=attempt_count,
                            action_tier=action_tier,
                        )

                    if receipt.accepted:
                        accepted_ts = receipt.accepted_at_ms or now_ms()
                        self._last_alert_timestamps_by_channel[receipt.channel] = (
                            accepted_ts
                        )
                        if trigger_name:
                            self._last_alert_timestamps_by_trigger[trigger_name] = (
                                accepted_ts
                            )
                        try:
                            await self._state_store.mark_alert_accepted(
                                alert_id,
                                accepted_channel=receipt.channel,
                                provider_message_id=receipt.provider_message_id,
                                provider_status=receipt.provider_status or "accepted",
                                accepted_at_ms=accepted_ts,
                                delivered_at_ms=receipt.delivered_at_ms,
                            )
                        except (Exception, asyncio.CancelledError):
                            # Accepted but not recorded, cancellation included:
                            # kept out of this process's retries, as a first
                            # attempt's is.
                            self._alert_first_attempts[alert_id] += 1
                            raise
                        if not mandatory:  # accepted now, so counted now
                            await self._record_policy_counted_alert(
                                receipt.channel, action_tier=action_tier
                            )
                        logger.info(
                            "[runtime] provider accepted queued alert id=%s channel=%s "
                            "status=%s sid=%s after %d attempt(s)",
                            alert_id,
                            receipt.channel,
                            receipt.provider_status,
                            receipt.provider_message_id,
                            attempt_count + 1,
                        )
                        continue

                    if receipt.error == CAP_SPENT:
                        # Nothing was submitted: behind other eligible work, with
                        # no attempt charged, until a channel has budget again.
                        await self._state_store.defer_alert(alert_id)
                        continue
                    await self._state_store.mark_alert_attempt_failed(alert_id)
                    failed_ts = now_ms()
                    self._last_alert_timestamps_by_channel[channel] = failed_ts
                    if trigger_name:
                        self._last_alert_timestamps_by_trigger[trigger_name] = failed_ts
                    attempts_after = attempt_count + 1
                    logger.warning(
                        "[runtime] retry failed for queued alert id=%s channel=%s tier=%s attempt=%d",
                        alert_id,
                        channel,
                        action_tier,
                        attempts_after,
                    )

                    await self._settle_failed_retry(
                        alert_id, channel, attempts_after, mandatory=mandatory
                    )
                except Exception:
                    logger.exception(
                        "[runtime] alert outbox retry of id=%s failed",
                        alert_id,
                    )

    async def _retry_submit(
        self,
        alert_sender: AlertFailoverSender,
        outbound_alert: OutboundAlert,
        alert: dict[str, Any],
        *,
        recipient: str,
        channel: str,
        attempt_count: int,
        action_tier: str,
    ) -> AlertSendReceipt:
        """One retry of a queued row; a failure notice keeps its direct SMS."""
        alert_id = str(alert["alert_id"])
        receipt = AlertSendReceipt.refused(
            channel=channel, error="submission_not_attempted"
        )
        try:
            preferred_channel = channel
            if channel not in {"sms", "whatsapp"}:
                logger.error(
                    "[runtime] alert outbox has unknown channel=%r id=%s",
                    channel,
                    alert_id,
                )
                preferred_channel = "sms"
            elif attempt_count >= 1:
                # On retries, switch first attempt preference to the other
                # channel so a persistent single-channel outage does not
                # stall notification delivery.
                preferred_channel = "whatsapp" if channel == "sms" else "sms"
            receipt = coerce_alert_send_receipt(
                await alert_sender.send(
                    alert=outbound_alert,
                    to_number=recipient,
                    preferred_channel=preferred_channel,
                    **self._budget_check(alert.get("notice_kind"), action_tier),
                ),
                fallback_channel=preferred_channel,
            )
        except Exception:
            logger.exception(
                "[runtime] alert outbox send failed for id=%s channel=%s",
                alert_id,
                channel,
            )
        trigger_name = str(alert.get("trigger_name") or "")
        last_resort = self._tier_d_last_resort
        # The kind as well as the name: a sensor id can spell the prefix, and an
        # optional notice gains no last resort past its cap or its channels.
        if (
            not receipt.accepted
            and alert.get("notice_kind") == NoticeKind.TIER_D.value
            and trigger_name.startswith(FAILURE_NOTICE_TRIGGER)
            and last_resort is not None
        ):
            try:
                if await last_resort.send(outbound_alert.sms_body, to_number=recipient):
                    return AlertSendReceipt.accepted_without_provider_receipt(
                        channel="sms"
                    )
            except Exception:
                logger.exception(
                    "[runtime] the direct SMS retry of failure notice id=%s failed",
                    alert_id,
                )
        return receipt

    async def _next_retry_batch(self, size: int) -> list[dict[str, Any]]:
        """A batch from two lanes, mandatory and optional, each first in first out.

        Each lane gets at least half the batch, rounded down, and an odd batch's
        spare slot alternates between them, so neither lane's traffic can keep
        the other's rows waiting for ever. Room one lane leaves goes to the
        other.
        """
        assert self._state_store is not None
        # Rows whose first attempt is in flight are left out before the limit,
        # so they hold no slot another notice could use.
        exclude = frozenset(self._alert_first_attempts)
        mandatory = await self._state_store.get_retryable_alerts(
            size, mandatory=True, exclude=exclude
        )
        optional = await self._state_store.get_retryable_alerts(
            size, mandatory=False, exclude=exclude
        )
        share = (size + int(self._mandatory_takes_spare_slot)) // 2
        self._mandatory_takes_spare_slot = not self._mandatory_takes_spare_slot
        take = min(len(mandatory), max(share, size - len(optional)))
        return mandatory[:take] + optional[: size - take]

    async def _settle_failed_retry(
        self, alert_id: str, channel: str, attempts_after: int, *, mandatory: bool
    ) -> None:
        """Keep a mandatory notice queued, warning past the threshold; abandon an
        optional one at its limit. The store abandons only an optional row."""
        assert self._state_store is not None
        if mandatory:
            if attempts_after >= self._alert_outbox_tier_d_critical_threshold:
                logger.critical(
                    "[runtime] mandatory notification delivery still failing "
                    "id=%s channel=%s attempts=%d (will keep retrying)",
                    alert_id,
                    channel,
                    attempts_after,
                )
            return
        if attempts_after < self._alert_outbox_max_non_tier_d_attempts:
            return
        if await self._state_store.mark_alert_abandoned(alert_id):
            logger.warning(
                "[runtime] abandoning queued alert id=%s channel=%s after %d attempts",
                alert_id,
                channel,
                attempts_after,
            )

    async def _reconcile_alert_delivery_receipts(
        self,
        alert_sender: AlertFailoverSender,
    ) -> None:
        """Advance accepted messages only from later provider observations."""

        if self._state_store is None:
            return
        try:
            awaiting = await self._state_store.get_alerts_awaiting_delivery_receipt(
                self._alert_outbox_batch_size
            )
        except Exception:
            logger.exception("[runtime] alert delivery receipt fetch failed")
            return

        for alert in awaiting:
            alert_id = str(alert.get("alert_id", "") or "")
            channel = str(alert.get("accepted_channel", "") or "")
            provider_message_id = str(alert.get("provider_message_id", "") or "")
            if not alert_id or not channel or not provider_message_id:
                continue
            receipt = await alert_sender.get_delivery_receipt(
                channel=channel,
                provider_message_id=provider_message_id,
            )
            if receipt is None or (
                receipt.delivered_at_ms is None and not receipt.terminal_failure
            ):
                # Nothing settled: behind every other awaiting row, so rows the
                # provider never reports on cannot hold the batch.
                await self._state_store.requeue_alert_receipt_poll(alert_id)
            if receipt is None:
                continue
            await self._state_store.record_alert_delivery_status(
                alert_id,
                provider_status=receipt.provider_status,
                observed_at_ms=receipt.observed_at_ms,
                delivered_at_ms=receipt.delivered_at_ms,
                terminal_failure=receipt.terminal_failure,
            )
            if receipt.terminal_failure and self._alert_reporter is not None:
                self._alert_reporter.provider_failure(
                    alert_id=alert_id,
                    channel=channel,
                    provider_message_id=provider_message_id,
                )
            if receipt.delivered_at_ms is not None:
                logger.info(
                    "[runtime] provider confirmed handset delivery id=%s channel=%s "
                    "status=%s sid=%s",
                    alert_id,
                    channel,
                    receipt.provider_status,
                    provider_message_id,
                )
            elif receipt.terminal_failure:
                mandatory = notice_is_mandatory(alert.get("notice_kind"))
                attempts_after = int(alert.get("attempt_count", 0) or 0) + 1
                logger.warning(
                    "[runtime] provider reported terminal delivery failure id=%s "
                    "channel=%s status=%s sid=%s attempt=%d",
                    alert_id,
                    channel,
                    receipt.provider_status,
                    provider_message_id,
                    attempts_after,
                )
                if mandatory:
                    if attempts_after >= self._alert_outbox_tier_d_critical_threshold:
                        logger.critical(
                            "[runtime] mandatory notification reached terminal "
                            "provider failure id=%s channel=%s attempts=%d "
                            "(will keep retrying)",
                            alert_id,
                            channel,
                            attempts_after,
                        )
                elif attempts_after >= self._alert_outbox_max_non_tier_d_attempts:
                    if not await self._state_store.mark_alert_abandoned(alert_id):
                        continue
                    logger.warning(
                        "[runtime] abandoning alert id=%s channel=%s after %d "
                        "terminal provider failures",
                        alert_id,
                        channel,
                        attempts_after,
                    )
