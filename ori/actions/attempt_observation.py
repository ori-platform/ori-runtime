# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Each provider call of an operator notice, as alert-delivery/v1 observes it.

The runtime sets an observer around one notice's send; every provider call
the channel adapters make under it is one attempt, begun before the call and
settled with what the call returned. Outside a notice's send no observer is
set and the adapters make their calls exactly as before. An observer never
raises into a send and never changes what a send returns.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Generator
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Protocol

from ori.actions.alert_delivery import AlertSendReceipt

logger = logging.getLogger(__name__)

#: Refusals the adapters return before any request leaves the runtime.
NOT_SUBMITTED_ERRORS = frozenset(
    {
        "credentials_not_configured",
        "invalid_destination",
        "template_not_configured",
        "provider_not_ready",
    }
)
#: A refusal whose error starts so carries the provider's own refusal status.
PROVIDER_REFUSAL_PREFIX = "provider_status:"
#: A provider answer the adapter could not read as accepting anything.
UNREADABLE_RESPONSE_ERRORS = frozenset({"provider_empty_recipients"})


@dataclass(frozen=True)
class Observation:
    """One outcome, its detail code, and the provider's message id, if any."""

    outcome: str
    detail: str | None = None
    provider_message_id: str = ""


def observed(receipt: AlertSendReceipt | None) -> Observation:
    """What a provider call's answer shows; *receipt* None when the call raised.

    No acceptance observed is never `failed` alone: only a call known never to
    have left the runtime, or a provider's own refusal, is.
    """
    if receipt is None:
        return Observation("unconfirmed")
    if receipt.accepted:
        return Observation("accepted", provider_message_id=receipt.provider_message_id)
    error = str(receipt.error or "")
    if error in NOT_SUBMITTED_ERRORS:
        return Observation("failed", "not_submitted")
    if error.startswith(PROVIDER_REFUSAL_PREFIX):
        return Observation("failed", "provider_refused")
    if error in UNREADABLE_RESPONSE_ERRORS:
        return Observation("unconfirmed", "response_unreadable")
    return Observation("unconfirmed")


def bool_receipt(sent: object, channel: str) -> AlertSendReceipt:
    """A transport's bare yes or no as a receipt: no says nothing more."""
    if sent:
        return AlertSendReceipt.accepted_without_provider_receipt(channel=channel)
    return AlertSendReceipt.refused(channel=channel)


class AttemptObserver(Protocol):
    """Records one notice's provider calls; never raises into the send."""

    async def begin(self, channel: str) -> object | None:
        """An attempt's token, taken before its call; None when unreported."""

    def settle(self, token: object | None, observation: Observation) -> None:
        """What the call returned; schedules its recording and returns at once."""


_OBSERVER: ContextVar[AttemptObserver | None] = ContextVar(
    "ori_alert_attempt_observer", default=None
)


@contextlib.contextmanager
def observing_attempts(observer: AttemptObserver | None) -> Generator[None, None, None]:
    """Observe the provider calls made inside this block, in this task."""
    token = _OBSERVER.set(observer)
    try:
        yield
    finally:
        _OBSERVER.reset(token)


async def begin_attempt(channel: str) -> tuple[AttemptObserver, object | None] | None:
    """Begin an attempt on *channel* under the current observer, if one is set."""
    observer = _OBSERVER.get()
    if observer is None:
        return None
    try:
        return observer, await observer.begin(channel)
    except Exception:
        logger.exception("[alert-delivery] an attempt was not begun; it is unreported")
        return None


def settle_attempt(
    begun: tuple[AttemptObserver, object | None] | None,
    receipt: AlertSendReceipt | None,
) -> None:
    """Settle *begun* with *receipt*; None when the call raised."""
    if begun is None:
        return
    observer, token = begun
    try:
        observer.settle(token, observed(receipt))
    except Exception:
        logger.exception("[alert-delivery] an observation was not recorded")
