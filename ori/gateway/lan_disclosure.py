# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The LAN disclosure check (gateway-api/v2 *LAN Tier C Reply Relay*).

Before a gateway shows a LAN app any proposal, it asks which of the proposals
it projects that app's key may see. The runtime answers only a request whose
envelope verifies, and an answer is no eligibility cache: a reply is admitted
again on its own. A request refused for any reason is dropped unanswered, so
the gateway's bound ends it and nothing is disclosed.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any, Final

from ori.gateway.payload_bounds import (
    LAN_DISCLOSURE_REQUEST,
    LAN_DISCLOSURE_RESPONSE,
    fits,
    routing_id,
)
from ori.gateway.request_server import MqttRequestServer
from ori.security.approvers.registry import ApproverRegistry, RegistryRefusedError
from ori.security.gateway_messages import (
    GatewayMessageAuthenticator,
    GatewayMessageAuthError,
    canonical_gateway_json,
)
from ori.security.payload_members import LAN_MEMBERS, PayloadMemberError, admitted_text
from ori.utils.coalesced_log import CoalescedWarning
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

REQUEST_MESSAGE_TYPE: Final = "lan_disclosure_request"
RESPONSE_MESSAGE_TYPE: Final = "lan_disclosure_response"
REQUEST_MEMBERS: Final = frozenset(
    {
        "v",
        "message_type",
        "device_id",
        "site_id",
        "proposal_ids",
        "app_spki_sha256",
        "request_id",
        "auth",
    }
)
MAX_PROPOSAL_IDS: Final = 100
#: Checks answered at once; past it a request is dropped, never queued.
DISCLOSURE_IN_FLIGHT_BOUND: Final = 4
_PROPOSAL_ID = re.compile(r"[A-Z0-9]{8}\Z")
_SPKI_DIGEST = re.compile(r"sha256:([0-9a-f]{64})\Z")


class LanDisclosureResponder:
    """Answers one disclosure check from the registry and the open proposals."""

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
        self.refusal_recorder: Callable[[str], None] | None = None
        self._refusal_log = CoalescedWarning(logger)

    @property
    def request_topic(self) -> str:
        return LAN_DISCLOSURE_REQUEST.format(device_id=self._device_id)

    async def answer(self, payload: bytes) -> tuple[str, bytes] | None:
        """The signed response for *payload*, or None to drop it unanswered."""
        request = self._admitted(payload)
        if request is None:
            return None
        request_id = request["request_id"]
        try:
            await self._auth.verify_async(
                request,
                message_type=REQUEST_MESSAGE_TYPE,
                expected_device_id=self._device_id,
                expected_request_id=request_id,
            )
        except GatewayMessageAuthError as exc:
            # Never answered: a signed deny to an unverified request would
            # still be a signing oracle for anything on the site network.
            self._drop("unauthenticated", str(exc))
            return None
        except Exception:
            logger.exception("[lan-disclosure] verifying a request failed")
            return None
        allowed, epoch = await self._decide(request)
        body = {
            "v": 1,
            "message_type": RESPONSE_MESSAGE_TYPE,
            "device_id": self._device_id,
            "site_id": request["site_id"],
            "proposal_ids": request["proposal_ids"],
            "app_spki_sha256": request["app_spki_sha256"],
            "request_id": request_id,
            "allowed_proposal_ids": allowed,
            "identity_epoch": epoch,
        }
        try:
            signed = self._auth.sign(body, message_type=RESPONSE_MESSAGE_TYPE)
        except Exception:
            logger.warning("[lan-disclosure] could not sign a response")
            return None
        encoded = canonical_gateway_json(signed).encode("utf-8")
        if not fits(LAN_DISCLOSURE_RESPONSE, encoded):
            # Every member echoed is the request's: one at its own maximum
            # can only be answered past the response's, so it is not answered.
            self._drop("response_too_large", f"{len(encoded)} bytes")
            return None
        topic = LAN_DISCLOSURE_RESPONSE.format(
            device_id=self._device_id, request_id=request_id
        )
        return topic, encoded

    def _admitted(self, payload: bytes) -> dict[str, Any] | None:
        """The request, when its members and form are the contract's."""
        try:
            request = admitted_text(payload, defined=LAN_MEMBERS)
        except PayloadMemberError as exc:
            if self.refusal_recorder is not None:
                self.refusal_recorder(exc.reason)
            return None
        if set(request) != REQUEST_MEMBERS or not _well_formed(request):
            self._drop("malformed", "not a lan_disclosure_request")
            return None
        return request

    async def _decide(self, request: dict[str, Any]) -> tuple[list[str], str | None]:
        """Allowed IDs and the epoch; an unreadable registry allows nothing."""
        registry = self._registry()
        if registry is None:
            return [], None
        digest = _SPKI_DIGEST.fullmatch(request["app_spki_sha256"])
        assert digest is not None  # _well_formed
        try:
            decided: tuple[list[str], str | None] = await self._store.lan_disclosure(
                registry,
                site_id=request["site_id"],
                spki_hex=digest.group(1),
                proposal_ids=list(request["proposal_ids"]),
                at_ms=now_ms(),
            )
            return decided
        except RegistryRefusedError:
            return [], None
        except Exception:
            logger.exception("[lan-disclosure] reading the registry failed")
            return [], None

    def _drop(self, reason: str, detail: str) -> None:
        self._refusal_log.warn(
            reason, "[lan-disclosure] request dropped: %s (%s)", reason, detail
        )


def _well_formed(request: dict[str, Any]) -> bool:
    ids = request["proposal_ids"]
    return (
        type(request["v"]) is int
        and request["v"] == 1
        and request["message_type"] == REQUEST_MESSAGE_TYPE
        and isinstance(request["site_id"], str)
        and bool(request["site_id"])
        and isinstance(request["app_spki_sha256"], str)
        and _SPKI_DIGEST.fullmatch(request["app_spki_sha256"]) is not None
        and routing_id(request["request_id"])
        and isinstance(ids, list)
        and len(ids) <= MAX_PROPOSAL_IDS
        and all(isinstance(i, str) and _PROPOSAL_ID.fullmatch(i) for i in ids)
        and ids == sorted(set(ids))
    )


class MqttLanDisclosureServer(MqttRequestServer):
    """The disclosure check route: QoS 1, as every LAN topic."""

    def __init__(
        self,
        *,
        broker_url: str,
        responder: LanDisclosureResponder,
        tls_config: dict[str, Any] | None = None,
        client_factory: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(
            broker_url=broker_url,
            responder=responder,
            family=LAN_DISCLOSURE_REQUEST,
            client_id=f"ori-lan-disclosure-{responder._device_id}",
            in_flight_bound=DISCLOSURE_IN_FLIGHT_BOUND,
            subscribe_qos=1,
            service="lan-disclosure",
            tls_config=tls_config,
            client_factory=client_factory,
        )
