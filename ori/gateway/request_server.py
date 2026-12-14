# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""One gateway-to-runtime request route answered on a per-request topic.

The session is clean and nothing is queued: a request past the size, the rate
or the in-flight bound is dropped and counted, and the gateway's own bound
ends its wait. A responder decides whether a request is answered at all.
"""

from __future__ import annotations

import asyncio
import functools
import logging
from collections.abc import Callable
from typing import Any, Protocol

from ori.gateway.mqtt_retry import (
    MqttSession,
    serve_with_reconnect,
    start_mqtt_client,
)
from ori.gateway.mqtt_security import parse_gateway_broker_url
from ori.gateway.payload_bounds import IN_FLIGHT_EXCEEDED, IngressBound
from ori.gateway.route_io import RouteJobs

try:
    import paho.mqtt.client as mqtt

    _PAHO_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by monkeypatch in tests
    mqtt = None  # type: ignore[assignment]
    _PAHO_AVAILABLE = False

logger = logging.getLogger(__name__)


class RequestResponder(Protocol):
    """What a request route answers through."""

    #: Records a request refused under the Payload Member Rule; the server
    #: sets its family's ingress counter here.
    refusal_recorder: Callable[[str], None] | None

    @property
    def request_topic(self) -> str: ...

    async def answer(self, payload: bytes) -> tuple[str, bytes] | None:
        """The response topic and bytes for *payload*, or None to drop it."""
        ...


class MqttRequestServer:
    """Paho-backed MQTT transport for one `RequestResponder`."""

    def __init__(
        self,
        *,
        broker_url: str,
        responder: RequestResponder,
        family: str,
        client_id: str,
        in_flight_bound: int,
        subscribe_qos: int,
        service: str,
        tls_config: dict[str, Any] | None = None,
        client_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not _PAHO_AVAILABLE or mqtt is None:
            raise RuntimeError("paho-mqtt is not installed")
        self._broker = parse_gateway_broker_url(broker_url, tls_config=tls_config)
        self._responder = responder
        self._client_factory = client_factory or _default_client_factory
        self._client_id = client_id
        self._subscribe_qos = subscribe_qos
        self._service = service
        self._client: Any = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ingress = IngressBound(family)
        responder.refusal_recorder = self._ingress.refuse
        # A slot is taken in the client's callback thread before anything is
        # scheduled, and held until the response is published or has failed.
        self._jobs = RouteJobs(in_flight_bound, logger)

    @property
    def ingress(self) -> IngressBound:
        """This route's size and rate bound, whose counts health reports."""
        return self._ingress

    async def serve_until(self, shutdown_event: asyncio.Event) -> None:
        """Serve requests until shutdown; returns only once every request it
        admitted has ended."""
        self._loop = asyncio.get_running_loop()
        self._jobs.open()
        try:
            await serve_with_reconnect(
                shutdown_event,
                connect=self._connect,
                close=self.close,
                log=logger,
                service=self._service,
            )
        finally:
            await self._jobs.close()

    async def _connect(self, session: MqttSession) -> Any:
        client = self._client_factory(client_id=self._client_id)
        self._client = client
        topic = self._responder.request_topic
        session.bind(
            client,
            subscribe=(topic, self._subscribe_qos),
            on_message=self._on_message,
        )
        await start_mqtt_client(client, self._broker)
        logger.info(
            "[%s] connecting to subscribe to %s via %s:%s",
            self._service,
            topic,
            self._broker.host,
            self._broker.port,
        )
        return client

    async def close(self) -> None:
        client = self._client
        self._client = None
        if client is None:
            return
        try:
            await asyncio.to_thread(client.loop_stop)
        except Exception:
            logger.warning("[%s] failed to stop MQTT loop", self._service)
        try:
            await asyncio.to_thread(client.disconnect)
        except Exception:
            logger.warning("[%s] failed to disconnect MQTT client", self._service)

    def _on_message(self, client: Any, _userdata: Any, message: Any) -> None:
        loop = self._loop
        if loop is None:
            logger.warning(
                "[%s] message received before event loop ready", self._service
            )
            return
        payload = getattr(message, "payload", b"")
        if self._ingress.admit(payload) is not None:
            return
        if not self._jobs.submit(
            loop, functools.partial(self._publish_response, client, payload)
        ):
            self._ingress.refuse(IN_FLIGHT_EXCEEDED)

    async def _publish_response(self, client: Any, payload: bytes) -> None:
        answered = await self._responder.answer(payload)
        if answered is None:
            return
        topic, body = answered
        await asyncio.to_thread(client.publish, topic, body, qos=1)


def _default_client_factory(*, client_id: str) -> Any:
    if mqtt is None:
        raise RuntimeError("paho-mqtt is not installed")
    kwargs: dict[str, Any] = {"client_id": client_id}
    callback_api_version = getattr(mqtt, "CallbackAPIVersion", None)
    if callback_api_version is not None:
        kwargs["callback_api_version"] = callback_api_version.VERSION2
    try:
        return mqtt.Client(**kwargs)
    except TypeError:
        kwargs.pop("callback_api_version", None)
        return mqtt.Client(**kwargs)
