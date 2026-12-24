# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Who is asked to approve a governed Tier C proposal, and whose reply is heard.

Under tier-c-approvers/v1 only an active registry credential may approve, so
the ask goes to every active phone approver on their own channel, `sms` or
`whatsapp`, and the reply is read from them on that channel as an
authenticated ingress stored it (tier-c-approvers/v2), and, while
the LAN relay runs, from relayed LAN replies that pass
lan-app-api/v2's pre-admission. `operator_contact` is an alert recipient,
never an approver. The registry, not this module, decides admission: these
helpers only route.
"""

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.network.events import ActionTier
from ori.reasoning.approval_replies import names_another_proposal
from ori.security.approvers.forms import (
    PHONE_CHANNELS,
    PhoneIngress,
    address_channel,
    phone_address,
)
from ori.security.approvers.lan_reply import LAN_CHANNEL
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

#: How often an approver's reply is read from the store.
REPLY_POLL_S = 0.25


async def phone_approvers(
    store: Any, provider: Callable[[], Any] | None
) -> tuple[str, ...]:
    """Every active phone approver by their channel's address (`phone_address`),
    in a stable order; empty when none can be read or the registry is locked,
    and then nobody is asked and no reply is heard."""
    reader = getattr(store, "active_approver_values", None)
    if reader is None:
        return ()
    try:
        registry = approver_registry(provider)
        found: list[str] = []
        for channel in sorted(PHONE_CHANNELS):
            values = sorted(await reader(channel, registry))
            found.extend(phone_address(channel, value) for value in values)
        return tuple(found)
    except Exception:
        logger.exception("[tier-c] the enrolled approvers could not be read")
        return ()


def approver_registry(provider: Callable[[], Any] | None) -> Any:
    """The run's ApproverRegistry, or None: a proposal opened without one
    records no cutoff, so only an offline token can approve it."""
    service = provider() if provider is not None else None
    return getattr(service, "registry", None) if service is not None else None


def lan_reply_source(
    provider: Callable[[], Any] | None,
) -> Callable[[], Any]:
    """Reads the run's ApproverRegistry while the LAN reply relay runs, else
    None: with no relay, no relayed reply can arrive to be heard. Read when
    called, so a listener opened before the relay starts hears it after."""

    def registry() -> Any:
        service = provider() if provider is not None else None
        if not getattr(service, "lan_replies", False):
            return None
        return approver_registry(provider)

    return registry


def authenticated_ingresses(
    provider: Callable[[], Any] | None,
) -> frozenset[PhoneIngress]:
    """The phone ingresses this run's registry counts as authenticated: the
    modem, an SMS webhook that signs every request, and the WhatsApp poll
    (tier-c-approvers/v2)."""
    context = getattr(approver_registry(provider), "context", None)
    return frozenset(getattr(context, "authenticated_ingresses", ()))


def from_authenticated_ingress(
    inbound: InboundApprovalResponse, provider: Callable[[], Any] | None
) -> bool:
    """Whether a reply came from an ingress that may answer an ask: any reply
    off the phone channels, and on them only what an ingress of that channel
    this run authenticates stored."""
    if inbound.channel not in PHONE_CHANNELS:
        return True
    ingress = inbound.ingress
    return (
        ingress is not None
        and ingress.channel == inbound.channel
        and ingress in authenticated_ingresses(provider)
    )


async def approval_contacts(
    tier: str,
    config: dict[str, Any],
    store: Any,
    provider: Callable[[], Any] | None,
) -> str | tuple[str, ...]:
    """Who a legacy-workflow ask goes to: for Tier C the enrolled approvers,
    never `operator_contact`; for Tier B, `operator_contact`."""
    if tier != ActionTier.HARD_PHYSICAL:
        return str(config.get("operator_contact", "") or "")
    return await phone_approvers(store, provider)


async def may_approve(
    tier: str,
    console: bool,
    inbound: InboundApprovalResponse | None,
    provider: Callable[[], Any] | None,
    store: Any,
) -> bool:
    """Whether a legacy-workflow affirmative reply may approve. A Tier C one
    must be an enrolled approver's text on an authenticated channel; the
    console presents no enrolled key, so it cannot (tier-c-approvers/v1)."""
    if tier != ActionTier.HARD_PHYSICAL:
        return True
    if console or inbound is None or inbound.channel not in PHONE_CHANNELS:
        return False
    if not from_authenticated_ingress(inbound, provider):
        return False
    return phone_address(inbound.channel, inbound.from_number) in (
        await phone_approvers(store, provider)
    )


def admitted_as(
    provider: Callable[[], Any] | None, inbound: InboundApprovalResponse | None
) -> dict[str, Any]:
    """What admission checks a reply against: the registry, and who sent it.

    Only a stored reply is attributed; anything else presents nobody, and
    the registry refuses it unless it is an offline token. A phone reply no
    authenticated ingress stored is unauthenticated.
    """
    return {
        "registry": approver_registry(provider),
        "presented": inbound.from_number if inbound is not None else "",
        "authenticated": inbound is not None
        and from_authenticated_ingress(inbound, provider),
    }


async def next_approver_reply(
    store: Any,
    approvers: tuple[str, ...],
    since_ms: int,
    timeout_s: float,
    proposal_id: str,
    clock: Callable[[], float] = time.monotonic,
    lan_registry: Callable[[], Any] | None = None,
    *,
    reply_code: str,
    ingresses: frozenset[PhoneIngress],
) -> InboundApprovalResponse | None:
    """The next reply from an approver since *since_ms*, the earliest on the
    first channel that has one, or None once
    *timeout_s* has passed on *clock*, the proposal deadline's own clock.

    *approvers* are addresses, each heard on its own channel alone. A reply is
    read only as one of *ingresses*, the ones this run authenticates, stored
    it; another stays unread and unchanged, so it approves, refuses and ends
    nothing (tier-c-approvers/v2). One naming a
    code other than the ask's *reply_code* is left unread for its own ask
    (tier-c-approval/v2, Admission).
    While *lan_registry* gives a registry, read on every poll, a relayed LAN
    reply for *proposal_id* that passes pre-admission is heard too, as its
    scoped `YES-`/`NO-` answer; admission decides a `yes` again from its
    recorded bytes.
    """
    reader = getattr(store, "consume_incoming_reply", None)
    if reader is None or not approvers:
        reader = None
    lan_reader = (
        getattr(store, "consume_lan_reply", None) if lan_registry is not None else None
    )
    if reader is None and (
        lan_reader is None or lan_registry is None or lan_registry() is None
    ):
        return None
    deadline = clock() + max(0.0, timeout_s)

    def leave(reply: str) -> bool:
        return names_another_proposal(reply, reply_code)

    by_channel: dict[str, tuple[str, ...]] = {}
    for address in approvers:
        channel = address_channel(address)
        value = address.removeprefix("whatsapp:")
        by_channel[channel] = (*by_channel.get(channel, ()), value)

    while True:
        found, channel = None, ""
        for channel, senders in by_channel.items():
            if reader is None:
                break
            own = frozenset(i for i in ingresses if i.channel == channel)
            found = await reader(channel, senders, since_ms, leave, ingresses=own)
            if found is not None:
                break
        registry = lan_registry() if lan_registry is not None else None
        if found is None and lan_reader is not None and registry is not None:
            surfaced = await lan_reader(proposal_id, registry)
            if surfaced is not None:
                return InboundApprovalResponse(
                    body=f"{surfaced.answer.upper()}-{proposal_id}",
                    channel=LAN_CHANNEL,
                    from_number=surfaced.app_spki_b64,
                    received_at_ms=surfaced.received_at_ms,
                    provider_message_id=surfaced.key,
                )
        if found is not None:
            sender, body, received_at_ms, ingress = found
            return InboundApprovalResponse(
                body=body,
                channel=channel,
                from_number=sender,
                received_at_ms=received_at_ms,
                ingress=ingress,
            )
        remaining = deadline - clock()
        if remaining <= 0:
            return None
        await asyncio.sleep(min(REPLY_POLL_S, remaining))


async def listen_for_reply(
    asked: tuple[str | tuple[str, ...], str, str],
    timeout_s: int,
    store: Any,
    sender: Any,
    clock: Callable[[], float],
    ingresses: frozenset[PhoneIngress] = frozenset(),
    *,
    since_ms: int | None = None,
) -> str | InboundApprovalResponse | None:
    """A reply to a legacy-workflow ask received since *since_ms* (now when
    not given), or None. *asked* is (contacts, proposal_id, reply_code): from
    the enrolled approvers when the contacts are theirs (a Tier C ask), read
    as *ingresses* stored it, else through the alert *sender*. Either way a
    reply naming a code other than the ask's is left for its own ask."""
    contacts, proposal_id, reply_code = asked
    since = now_ms() if since_ms is None else since_ms
    if isinstance(contacts, tuple):
        return await next_approver_reply(
            store,
            contacts,
            since,
            timeout_s,
            proposal_id,
            clock,
            reply_code=reply_code,
            ingresses=ingresses,
        )
    listener = getattr(sender, "listen_for_response", None)
    if not contacts or listener is None:
        return None
    try:
        try:
            # A phone listener passes over a reply naming another identifier
            # than the one given: on a phone ask, that is the reply code.
            response = await listener(
                from_number=contacts,
                timeout_seconds=timeout_s,
                proposal_id=reply_code,
                since_ms=since,
            )
        except TypeError:  # a listener taking positional arguments only
            response = await listener(contacts, timeout_s)
    except Exception:
        logger.exception(
            "ActionDispatcher: failed while listening for operator response"
        )
        return None
    if isinstance(response, (str, InboundApprovalResponse)):
        return response
    return str(response) if response is not None else None
