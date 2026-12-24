# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The runtime's half of alert-delivery/v1 on the notice path.

Each provider call of a reported notice becomes an attempt whose identity is
written beside the outbox, and each answer an observation of it; a withheld
optional notice is counted in its tally. None of it gates a notice: an
optional notice's call waits at most `OPTIONAL_DURABLE_WAIT_S` for its
attempt's identity, a mandatory notice's call waits for nothing, and every
write after the call runs off the notice's path. A write that fails leaves
the outbox and the notice as they would be with no report, and is counted.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
from collections.abc import Callable, Coroutine
from typing import Any

from ori.actions.attempt_observation import AttemptObserver, Observation
from ori.security.alert_delivery_record import (
    NOTICES,
    V1,
    V3,
    AlertDeliveryRecordError,
    checked_tally,
    report_month,
)
from ori.security.signing_clock import SigningClockUnavailableError
from ori.state._alert_reports import (
    UNREPORTED_ATTEMPTS,
    UNREPORTED_OBSERVATIONS,
    UNREPORTED_WITHHOLDINGS,
)

logger = logging.getLogger(__name__)

#: How long an optional notice's call waits for its attempt to be durable;
#: within alert-delivery/v1's 100 ms. A mandatory notice's call waits for none.
OPTIONAL_DURABLE_WAIT_S = 0.05
#: How long an attempt waits for its call to answer before it is observed
#: `unconfirmed`, `timeout_after_submit`; a later answer is its next observation.
OBSERVATION_BOUND_S = 60.0
#: How often derivation at start asks again for a signing clock that has not
#: yet claimed its first range.
CLOCK_RETRY_S = 1.0


def _tally_allowed(
    channel: str, alert_class: str | None, reason: str, month: str, version: int
) -> bool:
    """Whether *version* can carry a tally of this key; one it cannot is never counted."""
    try:
        checked_tally(
            {
                "device_id": "d",
                "channel": channel,
                "class": alert_class,
                "reason": reason,
                "month": month,
                "count": 1,
                "issued_at_ms": 1,
            },
            version,
        )
    except AlertDeliveryRecordError:
        return False
    return True


class _Attempt:
    """One provider call's identity and the writes about it, in order."""

    def __init__(self, delivery_attempt_id: str) -> None:
        self.delivery_attempt_id = delivery_attempt_id
        self.durable: asyncio.Future[Any] | None = None
        self.chain: asyncio.Future[Any] | None = None
        self.timer: asyncio.TimerHandle | None = None
        self.settled = False
        self.timed_out = False


class AlertReporter:
    """Attempts, observations and tallies for one runtime's store."""

    def __init__(
        self,
        store: Any,
        *,
        issue_time: Callable[[], int],
        key_identity: Callable[[], str | None],
        observation_bound_s: float = OBSERVATION_BOUND_S,
        version: int = V1,
    ) -> None:
        self._store = store
        self._clock = issue_time
        #: The first signing time this process issued here: every attempt of
        #: this process is stamped at or after it, every earlier one before.
        self._first_issued_ms: int | None = None
        self.key_identity = key_identity
        self._version = version
        self._observation_bound_s = observation_bound_s
        self._tasks: set[asyncio.Future[Any]] = set()
        #: Losses whose durable count itself failed, by name.
        self.unreported_in_memory: dict[str, int] = {}

    def observer(
        self,
        *,
        alert_id: str,
        report_alert_id: str,
        notice: str,
        alert_class: str | None,
    ) -> AttemptObserver:
        """The observer of one notice's provider calls."""
        return _NoticeAttempts(
            self,
            alert_id=alert_id,
            report_alert_id=report_alert_id,
            notice=notice,
            alert_class=None if notice != "optional" else alert_class,
        )

    @property
    def reports_app(self) -> bool:
        """Whether the `v` reports are signed at names the `app` channel."""
        return self._version == V3

    def app_attempt_time(self) -> int | None:
        """The signing time an `app` attempt is reported under; None for one
        that is not. One lost to the clock is counted, as on any channel."""
        if not self.reports_app:
            return None
        try:
            return self._issue_time()
        except SigningClockUnavailableError:
            self.spawn(self._count(UNREPORTED_ATTEMPTS))
            return None

    def _issue_time(self) -> int:
        value = self._clock()
        if self._first_issued_ms is None:
            self._first_issued_ms = value
        return value

    def start(self) -> asyncio.Task[None]:
        """Derive what a stop between two writes left behind, off the startup
        path: the task returned is the caller's to track, cancel and join.

        Only attempts stamped before this process's first signing time are
        observed `unconfirmed`, so an attempt of this process, which may still
        be in flight, is never taken for one an earlier process left.
        """
        with contextlib.suppress(SigningClockUnavailableError):
            self._issue_time()
        return asyncio.create_task(self._recover(), name="alert-report-recovery")

    async def _recover(self) -> None:
        try:
            while self._first_issued_ms is None:
                try:
                    self._issue_time()
                except SigningClockUnavailableError:
                    await asyncio.sleep(CLOCK_RETRY_S)
            await self._store.observe_unobserved_attempts(self._first_issued_ms)
            await self._queue()
        except Exception:
            logger.exception("[alert-delivery] reports were not derived at start")

    def withheld(self, *, channel: str, alert_class: str | None, reason: str) -> None:
        """Count one optional notice withheld at the policy decision point.

        The month is read now, at the decision; the count is written off the
        path of every notice.
        """
        key = self.key_identity()
        try:
            month: str | None = report_month(self._issue_time())
        except SigningClockUnavailableError:
            month = None
        if (
            key is None
            or month is None
            or not _tally_allowed(channel, alert_class, reason, month, self._version)
        ):
            self.spawn(self._count(UNREPORTED_WITHHOLDINGS))
            return

        async def count() -> None:
            try:
                await self._store.count_withheld_notice(
                    key_identity=key,
                    channel=channel,
                    alert_class=alert_class,
                    reason=reason,
                    month=month,
                )
            except Exception:
                logger.exception("[alert-delivery] a withheld notice was not counted")
                await self._count(UNREPORTED_WITHHOLDINGS)

        self.spawn(count())

    def provider_failure(
        self, *, alert_id: str, channel: str, provider_message_id: str
    ) -> None:
        """A provider's later failure of an accepted message, recorded off-path."""

        async def record() -> None:
            if await self._store.record_alert_provider_failure(
                alert_id=alert_id,
                channel=channel,
                provider_message_id=provider_message_id,
            ):
                await self._queue()

        self.spawn(record())

    async def drain(self, timeout_s: float) -> None:
        """Wait up to *timeout_s* for the writes in flight."""
        pending = [task for task in self._tasks if not task.done()]
        if pending:
            await asyncio.wait(pending, timeout=timeout_s)

    def spawn(self, coroutine: Coroutine[Any, Any, Any]) -> asyncio.Future[Any]:
        """Run one write off the notice's path, tracked for `drain`."""
        task = asyncio.ensure_future(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._settled)
        return task

    def _settled(self, task: asyncio.Future[Any]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            logger.error(
                "[alert-delivery] a report write failed",
                exc_info=task.exception(),
            )

    async def _queue(self) -> None:
        while await self._store.queue_alert_observations(
            self.key_identity(), self._version
        ):
            pass

    async def _count(self, name: str) -> None:
        try:
            await self._store.count_unreported(name)
        except Exception:
            self.unreported_in_memory[name] = self.unreported_in_memory.get(name, 0) + 1
            logger.exception("[alert-delivery] a loss was not counted durably")


class _NoticeAttempts:
    """The attempts of one notice's send."""

    def __init__(
        self,
        reporter: AlertReporter,
        *,
        alert_id: str,
        report_alert_id: str,
        notice: str,
        alert_class: str | None,
    ) -> None:
        self._reporter = reporter
        self._alert_id = alert_id
        self._report_alert_id = report_alert_id
        self._notice = notice
        self._alert_class = alert_class

    async def begin(self, channel: str) -> object | None:
        reporter = self._reporter
        if (
            not self._report_alert_id
            or self._notice not in NOTICES
            or channel not in ("sms", "whatsapp")
        ):
            reporter.spawn(reporter._count(UNREPORTED_ATTEMPTS))
            return None
        try:
            attempted_at_ms = reporter._issue_time()
        except SigningClockUnavailableError:
            reporter.spawn(reporter._count(UNREPORTED_ATTEMPTS))
            return None
        attempt = _Attempt(secrets.token_hex(16))
        attempt.durable = attempt.chain = reporter.spawn(
            self._make_durable(attempt.delivery_attempt_id, channel, attempted_at_ms)
        )
        if self._notice == "optional":
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.shield(attempt.durable), OPTIONAL_DURABLE_WAIT_S
                )
        attempt.timer = asyncio.get_running_loop().call_later(
            reporter._observation_bound_s, self._timed_out, attempt
        )
        return attempt

    def settle(self, token: object | None, observation: Observation) -> None:
        if not isinstance(token, _Attempt) or token.settled:
            return
        token.settled = True
        if token.timer is not None:
            token.timer.cancel()
        if token.timed_out and observation.outcome == "unconfirmed":
            return
        self._observe(token, observation)

    def _timed_out(self, attempt: _Attempt) -> None:
        if attempt.settled:
            return
        attempt.timed_out = True
        self._observe(attempt, Observation("unconfirmed", "timeout_after_submit"))

    def _observe(self, attempt: _Attempt, observation: Observation) -> None:
        reporter = self._reporter
        before, durable = attempt.chain, attempt.durable

        async def record() -> None:
            # In order: after the attempt's identity and every earlier
            # observation of it, however those writes ended.
            if before is not None:
                with contextlib.suppress(Exception):
                    await asyncio.shield(before)
            if durable is None or durable.cancelled() or durable.exception():
                return  # the attempt itself is unreported, and counted
            try:
                recorded = await reporter._store.record_alert_observation(
                    attempt.delivery_attempt_id,
                    outcome=observation.outcome,
                    detail=observation.detail,
                    provider_message_id=observation.provider_message_id,
                )
            except Exception:
                logger.exception("[alert-delivery] an observation was not recorded")
                await reporter._count(UNREPORTED_OBSERVATIONS)
                return
            if recorded:
                await reporter._queue()

        attempt.chain = reporter.spawn(record())

    async def _make_durable(
        self, delivery_attempt_id: str, channel: str, attempted_at_ms: int
    ) -> int:
        try:
            return int(
                await self._reporter._store.record_alert_attempt(
                    delivery_attempt_id=delivery_attempt_id,
                    alert_id=self._alert_id,
                    report_alert_id=self._report_alert_id,
                    notice=self._notice,
                    alert_class=self._alert_class,
                    channel=channel,
                    attempted_at_ms=attempted_at_ms,
                    key_identity=self._reporter.key_identity(),
                )
            )
        except Exception:
            await self._reporter._count(UNREPORTED_ATTEMPTS)
            raise
