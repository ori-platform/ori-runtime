# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The session a runtime publisher with authenticated acknowledgements holds.

One MQTT client publishes on one topic and reads its acknowledgement topic.
Every publication keeps the pace of 10 records in any 10 seconds; after a
start the publisher waits one such window, so a restart cannot double it. An
acknowledgement is bounded in size and rate before it is parsed.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, NotRequired, Protocol, TypedDict

from ori.gateway.mqtt_retry import (
    MqttSession,
    SessionEnd,
    serve_with_reconnect,
    start_mqtt_client,
    wait_for_session,
)
from ori.gateway.mqtt_security import parse_gateway_broker_url
from ori.gateway.payload_bounds import PAYLOAD_MAXIMA
from ori.gateway.route_io import RouteJobs
from ori.security.gateway_messages import GatewayMessageAuthenticator
from ori.utils.coalesced_log import CoalescedWarning
from ori.utils.time_utils import now_ms

if TYPE_CHECKING:
    from ori.state.store import StateStore

#: gateway-api/v2 Payload Volume: records to one gateway in any window.
PACE: tuple[float, int] = (10.0, 10)
POLL_S = 1.0
#: Acknowledgements being applied at once, and how fast they are taken.
ACK_IN_FLIGHT = 16
ACK_RATE: tuple[float, int] = (2.0, 32)


class TokenBucket:
    """A token bucket, safe from any thread."""

    def __init__(self, rate: tuple[float, int], clock: Callable[[], float]) -> None:
        self._per_second, self._burst = rate
        self._tokens = float(self._burst)
        self._clock = clock
        self._last = clock()
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self._burst, self._tokens + elapsed * self._per_second)
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True


class BrokerClient(Protocol):
    """The MQTT client calls a publisher makes itself."""

    def publish(self, topic: str, payload: bytes, *, qos: int, retain: bool) -> object:
        """Hand one message to the client, which returns its publish info."""

    def loop_stop(self) -> object:
        """Stop the client's network thread."""

    def disconnect(self) -> object:
        """Close the session with the broker."""


class PublisherRoute(TypedDict):
    """What every publisher is built with."""

    broker_url: str
    device_id: str
    store: StateStore
    message_auth: GatewayMessageAuthenticator
    client_factory: Callable[..., Any]
    tls_config: NotRequired[dict[str, Any] | None]
    monotonic: NotRequired[Callable[[], float]]
    now: NotRequired[Callable[[], int]]


class PacedPublisher:
    """One route's session, pace and acknowledgement intake.

    A subclass names its route and says what is due and what an
    acknowledgement does.
    """

    #: The route's name, in its client id and its log lines.
    service: str
    #: The topic families, as `PAYLOAD_MAXIMA` names them.
    family: str
    ack_family: str

    def __init__(
        self,
        *,
        broker_url: str,
        device_id: str,
        store: StateStore,
        message_auth: GatewayMessageAuthenticator,
        client_factory: Callable[..., Any],
        tls_config: dict[str, Any] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        now: Callable[[], int] = now_ms,
    ) -> None:
        self._broker = parse_gateway_broker_url(broker_url, tls_config=tls_config)
        self._device_id = str(device_id)
        self._store = store
        self._auth = message_auth
        self._client_factory = client_factory
        self._monotonic = monotonic
        self._now = now
        self._ready_at = monotonic() + PACE[0]
        self._published: deque[float] = deque()
        self._client: BrokerClient | None = None
        self._session: MqttSession | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._logger = logging.getLogger(type(self).__module__)
        self._acks = RouteJobs(ACK_IN_FLIGHT, self._logger)
        self._ack_bucket = TokenBucket(ACK_RATE, monotonic)
        self._log = CoalescedWarning(self._logger)

    @property
    def topic(self) -> str:
        return self.family.format(device_id=self._device_id)

    @property
    def ack_topic(self) -> str:
        return self.ack_family.format(device_id=self._device_id)

    async def publish_due(self, client: BrokerClient) -> int:
        """Publish what is due within the pace; how many were published."""
        raise NotImplementedError

    async def handle_ack(self, payload: bytes | str) -> str:
        """Apply one acknowledgement; what was done with it. Never raises for
        anything the sender wrote."""
        raise NotImplementedError

    async def serve_until(self, shutdown_event: asyncio.Event) -> None:
        """Connect, subscribe to acknowledgements, and publish until shutdown.

        Returns only once every acknowledgement it admitted has ended, so none
        reaches the store after the runtime closes it.
        """
        self._loop = asyncio.get_running_loop()
        self._acks.open()
        try:
            await serve_with_reconnect(
                shutdown_event,
                connect=self._connect,
                close=self.close,
                log=self._logger,
                service=self.service,
                run=self._publish_until_ended,
            )
        finally:
            await self._acks.close()

    async def _connect(self, session: MqttSession) -> BrokerClient:
        client: BrokerClient = self._client_factory(
            client_id=f"ori-{self.service}-{self._device_id}"
        )
        self._client, self._session = client, session
        session.bind(client, subscribe=(self.ack_topic, 1), on_message=self._on_message)
        await start_mqtt_client(client, self._broker)
        return client

    async def close(self) -> None:
        client, self._client, self._session = self._client, None, None
        if client is None:
            return
        for step in (client.loop_stop, client.disconnect):
            try:
                await asyncio.to_thread(step)
            except Exception:
                self._logger.warning(
                    "[%s] failed to close the MQTT client", self.service
                )

    @property
    def connected(self) -> bool:
        """Whether a session is up and granted its acknowledgement topic."""
        session = self._session
        return session is not None and session.connected

    async def _publish_until_ended(
        self, client: BrokerClient, shutdown: asyncio.Event, lost: asyncio.Event
    ) -> SessionEnd:
        while True:
            if self.connected:
                try:
                    await self.publish_due(client)
                except Exception:
                    self._logger.exception(
                        "[%s] a publication pass failed", self.service
                    )
            outcome = await wait_for_session(shutdown, lost, timeout=POLL_S)
            if outcome != "timeout":
                return outcome

    async def _publish(self, client: BrokerClient, payload: bytes) -> bool:
        """Hand one payload to the client, inside the pace the caller checked;
        False when the client refused it."""
        self._published.append(self._monotonic())
        info = await asyncio.to_thread(
            client.publish, self.topic, payload, qos=1, retain=False
        )
        if getattr(info, "rc", 0) != 0:
            self._log.warn(
                "rc", "[%s] the broker client refused a publish", self.service
            )
            return False
        return True

    def _pace_allows(self) -> bool:
        window, limit = PACE
        now = self._monotonic()
        while self._published and now - self._published[0] >= window:
            self._published.popleft()
        return len(self._published) < limit

    def _on_message(self, _client: object, _userdata: object, message: object) -> None:
        loop = self._loop
        payload = bytes(getattr(message, "payload", b"") or b"")
        if loop is None or len(payload) > PAYLOAD_MAXIMA[self.ack_family]:
            return
        if not self._ack_bucket.take():
            return
        self._acks.submit(loop, functools.partial(self._apply, payload))

    async def _apply(self, payload: bytes) -> None:
        outcome = await self.handle_ack(payload)
        if outcome.startswith("refused"):
            self._log.warn(outcome, "[%s] acknowledgement %s", self.service, outcome)
