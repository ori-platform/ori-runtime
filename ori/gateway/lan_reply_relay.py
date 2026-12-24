# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The LAN Tier C reply relay (gateway-api/v2 *LAN Tier C Reply Relay*).

A reply arrives on `ori/{device_id}/lan/reply` in the HMAC envelope. The route
applies the Payload Member Rule and verifies the envelope, then records the
relayed reply; the store records only one that passes lan-app-api/v2's
pre-admission now. The relay admits nothing: the proposal's waiting workflow
hears a recorded reply and admission decides it again.

A reply is recorded before its replay key, and the broker is acknowledged only
after both, so a store fault leaves the message with the broker to redeliver:
a redelivered copy the store already holds is only a duplicate.

`LanProposalProjector` publishes each answerable proposal as `lan_proposal`
`upsert` and withdraws it with `close`, so the gateway shows only what the
runtime has committed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from ori.gateway.evidence_inbound import InboundRefusal, Routed
from ori.gateway.payload_bounds import LAN_PROPOSAL, LAN_REPLY
from ori.reasoning.approval_sms import visible_identifier
from ori.security.approvers.registry import ApproverRegistry, RegistryRefusedError
from ori.security.gateway_messages import (
    GatewayMessageAuthenticator,
    GatewayMessageAuthError,
)
from ori.security.payload_members import LAN_MEMBERS, PayloadMemberError, admitted_text
from ori.utils.time_utils import now_ms

if TYPE_CHECKING:
    from ori.state._lan_replies import ProjectedProposal

logger = logging.getLogger(__name__)

REPLY_MESSAGE_TYPE: Final = "lan_customer_reply"
PROPOSAL_MESSAGE_TYPE: Final = "lan_proposal"
#: Envelope members the gateway adds around the relayed lan-app-api/v2 reply.
_RELAY_MEMBERS: Final = ("message_type", "app_spki_b64")
#: Envelope refusals that say nothing about the message: it stays with the
#: broker and is verified again on redelivery.
_UNDECIDED_AUTH: Final = frozenset({"replay_store_busy"})
#: How often the projection is compared with the store.
PROJECTION_INTERVAL_S: Final = 1.0
_SUMMARY_MAX_BYTES: Final = 256

REFUSE_ENVELOPE = "envelope_unauthenticated"
REFUSE_MESSAGE_TYPE = "wrong_message_type"
REFUSE_NO_REGISTRY = "registry_unavailable"


class RelayUndecidedError(RuntimeError):
    """Nothing was decided about a message; the broker keeps it."""


@dataclass(frozen=True)
class Relayed:
    """What the store made of a relayed reply: `record_lan_reply`'s result."""

    result: str
    proposal_id: str


class LanReplyRouter:
    """Verifies one relayed reply's envelope and records the reply."""

    def __init__(
        self,
        *,
        device_id: str,
        store: Any,
        message_auth: GatewayMessageAuthenticator,
        registry: Callable[[], ApproverRegistry | None],
    ) -> None:
        self._device_id = str(device_id)
        self._store = store
        self._auth = message_auth
        self._registry = registry

    @property
    def topic(self) -> str:
        return LAN_REPLY.format(device_id=self._device_id)

    @property
    def ack_topic(self) -> str:
        return ""

    @property
    def envelope_authenticated(self) -> bool:
        return True

    async def route(self, payload: bytes) -> Routed:
        """Record one relayed reply, or refuse it.

        Raises `RelayUndecidedError`, or the store's own error, when nothing
        was decided, so the message is left unacknowledged.
        """
        decoded = await asyncio.to_thread(_decode, payload)
        if isinstance(decoded, InboundRefusal):
            return Routed(decoded)
        try:
            claim = await self._auth.authenticate_async(
                decoded,
                message_type=REPLY_MESSAGE_TYPE,
                expected_device_id=self._device_id,
            )
        except GatewayMessageAuthError as exc:
            if str(exc) in _UNDECIDED_AUTH:
                raise RelayUndecidedError(str(exc)) from exc
            return Routed(InboundRefusal(REFUSE_ENVELOPE, str(exc)))
        body = claim.payload
        if body.get("message_type") != REPLY_MESSAGE_TYPE:
            return Routed(
                InboundRefusal(REFUSE_MESSAGE_TYPE, "not a lan_customer_reply")
            )
        registry = self._registry()
        if registry is None:
            return Routed(
                InboundRefusal(REFUSE_NO_REGISTRY, "no approver registry to decide it")
            )
        reply = {k: v for k, v in body.items() if k not in _RELAY_MEMBERS}
        result = await self._store.record_lan_reply(
            reply, body.get("app_spki_b64"), registry
        )
        try:
            await self._auth.commit_async(claim)
        except GatewayMessageAuthError as exc:
            # The store's key makes any copy of this reply a duplicate.
            logger.info("[lan-reply] replay key not recorded: %s", exc)
        return Routed(Relayed(str(result), str(reply.get("proposal_id"))))

    def report(self, outcome: Any) -> None:
        """Log what the store made of a reply the envelope admitted."""
        if isinstance(outcome, Relayed) and outcome.result in ("recorded", "duplicate"):
            logger.info(
                "[lan-reply] reply for proposal %s %s",
                outcome.proposal_id,
                outcome.result,
            )
            return
        logger.warning("[lan-reply] reply not recorded: %s", outcome)


def _decode(payload: bytes) -> dict[str, Any] | InboundRefusal:
    try:
        return admitted_text(payload, defined=LAN_MEMBERS)
    except PayloadMemberError as exc:
        return InboundRefusal(exc.reason, "refused under the Payload Member Rule")


def summary_for(action: str, zone_id: str) -> str | None:
    """Display text naming the action and its zone, or None when both cannot
    be shown whole: the proposal is then not shown at all."""
    verb = action.replace("_", " ").strip().capitalize()
    if not verb or not zone_id.strip():
        return None
    text = f"{verb} on zone {visible_identifier(zone_id)}"
    size = len(text.encode("utf-8", errors="surrogatepass"))
    return text if size <= _SUMMARY_MAX_BYTES else None


class LanProposalProjector:
    """Keeps the gateway's view of answerable proposals equal to the store's.

    Each proposal open in the current epoch and unexpired is published as an
    `upsert`; one that leaves is published as a `close`. On a new broker
    session every open proposal is published again, and every one shown and
    no longer open is closed.
    """

    def __init__(
        self,
        *,
        device_id: str,
        store: Any,
        message_auth: GatewayMessageAuthenticator,
        registry: Callable[[], ApproverRegistry | None],
        publish: Callable[[str, bytes], Awaitable[bool]],
        session: Callable[[], object | None],
    ) -> None:
        self._device_id = str(device_id)
        self._store = store
        self._auth = message_auth
        self._registry = registry
        self._publish = publish
        self._session = session
        self._shown: dict[str, ProjectedProposal] = {}
        self._session_seen: object | None = None
        #: Shown before the current session began and not yet sent on it.
        self._unsent: set[str] = set()
        #: Open, and not shown because no summary names their target.
        self._unnamed: set[str] = set()
        self._failing = False

    @property
    def topic(self) -> str:
        return LAN_PROPOSAL.format(device_id=self._device_id)

    async def run_until(self, shutdown_event: asyncio.Event) -> None:
        """Project until *shutdown_event* fires."""
        while not shutdown_event.is_set():
            try:
                await self.project_once()
                self._failing = False
            except Exception:
                if not self._failing:
                    logger.exception("[lan-proposal] projecting proposals failed")
                self._failing = True
            # The interval elapsing is the next pass's cue, not a failure.
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(
                    shutdown_event.wait(), timeout=PROJECTION_INTERVAL_S
                )

    async def project_once(self) -> None:
        """Publish what changed since the last pass on this session."""
        session = self._session()
        registry = self._registry()
        site_id = registry.context.verified_site_id if registry is not None else None
        # Without a verified site no reply can pass step 8: nothing to show.
        if session is None or registry is None or not site_id:
            return
        if session is not self._session_seen:
            # A new session: everything shown before is owed to it again.
            self._session_seen = session
            self._unsent = set(self._shown)
        try:
            open_now = {
                p.proposal_id: p
                for p in await self._store.lan_projection(registry, now_ms())
            }
        except RegistryRefusedError:
            open_now = {}
        self._unnamed &= open_now.keys()
        for proposal_id, proposal in open_now.items():
            if summary_for(proposal.action, proposal.zone_id) is None:
                if proposal_id not in self._unnamed:
                    logger.warning(
                        "[lan-proposal] %s is not shown: its action and zone do "
                        "not fit the summary",
                        proposal_id,
                    )
                self._unnamed.add(proposal_id)
                continue
            if proposal_id in self._unsent or proposal_id not in self._shown:
                if await self._send(proposal, "upsert", site_id):
                    self._shown[proposal_id] = proposal
                    self._unsent.discard(proposal_id)
        for proposal_id in [p for p in self._shown if p not in open_now]:
            if await self._send(self._shown[proposal_id], "close", site_id):
                del self._shown[proposal_id]
                self._unsent.discard(proposal_id)

    async def _send(
        self, proposal: ProjectedProposal, operation: str, site: str
    ) -> bool:
        body = {
            "v": 1,
            "message_type": PROPOSAL_MESSAGE_TYPE,
            "device_id": self._device_id,
            "site_id": site,
            "proposal_id": proposal.proposal_id,
            "operation": operation,
            "created_at_ms": proposal.created_at_ms,
            "expires_at_ms": proposal.expires_at_ms,
            "summary": summary_for(proposal.action, proposal.zone_id),
            "authority_snapshot_digest": proposal.authority_snapshot_digest,
        }
        try:
            signed = self._auth.sign(body, message_type=PROPOSAL_MESSAGE_TYPE)
        except Exception:
            logger.warning("[lan-proposal] could not sign %s", proposal.proposal_id)
            return False
        payload = json.dumps(signed, separators=(",", ":")).encode("utf-8")
        return await self._publish(self.topic, payload)
