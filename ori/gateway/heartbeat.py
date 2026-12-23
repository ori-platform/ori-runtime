# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""MQTT subscriber for the gateway heartbeat (gateway-api/v3).

The gateway publishes a heartbeat for each runtime on
``ori/{device_id}/gateway/health``, every 30 s by default, signed under that
device's secret. This runtime subscribes to its own device's topic only and
calls ``CapabilityPostureTracker.record_gateway_heartbeat`` on the asyncio
loop, never through the sensor ``EventBus``: the heartbeat is infrastructure
liveness, not sensor data.

With ``gateway.auth.enabled: true`` a heartbeat must carry a valid envelope
for this device; unsigned, stale, replayed or other-device heartbeats are
discarded with a WARNING. Staging and production refuse an auth-disabled
gateway broker at config load.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable

from ori.gateway.mqtt_retry import (
    MqttSession,
    serve_with_reconnect,
    start_mqtt_client,
)
from ori.gateway.mqtt_security import parse_gateway_broker_url
from ori.gateway.payload_bounds import GATEWAY_HEALTH, IngressBound
from ori.reasoning.capability_posture import CapabilityPostureTracker
from ori.security.gateway_messages import (
    GatewayMessageAuthenticator,
    GatewayMessageAuthError,
)
from ori.security.payload_members import (
    GATEWAY_HEALTH_MEMBERS,
    PayloadMemberError,
    admitted_text,
)
from ori.utils.coalesced_log import CoalescedWarning
from ori.utils.time_utils import now_ms

try:
    import paho.mqtt.client as mqtt

    _PAHO_AVAILABLE = True
except ImportError:  # pragma: no cover — paho is always installed in production
    mqtt = None  # type: ignore[assignment]
    _PAHO_AVAILABLE = False

logger = logging.getLogger(__name__)


def gateway_health_topic(device_id: str) -> str:
    """The topic this device's gateway heartbeat arrives on (gateway-api/v3)."""
    return f"ori/{device_id}/gateway/health"


_VALID_STATUSES = frozenset({"starting", "healthy", "degraded"})

# MQTT message type used in HMAC envelope signing/verification.
_HEARTBEAT_MESSAGE_TYPE = "gateway.heartbeat"


class MqttGatewayHeartbeatSubscriber:
    """Persistent MQTT subscriber that feeds gateway heartbeats into the posture tracker.

    Follows the same paho threading model as
    :class:`~ori.gateway.export.MqttGatewayExportServer`: paho runs its
    network I/O in a background thread started by ``loop_start``; the
    ``_on_message`` callback marshals the call back to the asyncio event loop
    via ``loop.call_soon_threadsafe`` so it executes on the correct thread
    without blocking paho's network thread.
    """

    def __init__(
        self,
        *,
        broker_url: str,
        posture_tracker: CapabilityPostureTracker,
        device_id: str,
        tls_config: dict[str, Any] | None = None,
        authenticator: GatewayMessageAuthenticator | None = None,
        client_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not _PAHO_AVAILABLE or mqtt is None:
            raise RuntimeError("paho-mqtt is not installed")
        self._broker = parse_gateway_broker_url(broker_url, tls_config=tls_config)
        self._posture_tracker = posture_tracker
        self._device_id = str(device_id)
        self._topic = gateway_health_topic(self._device_id)
        self._authenticator = authenticator
        self._client_factory = client_factory or _default_client_factory
        self._client: Any = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ingress = IngressBound(GATEWAY_HEALTH)
        self._refusal_log = CoalescedWarning(logger)

    @property
    def ingress(self) -> IngressBound:
        """This route's size and rate bound, whose counts health reports."""
        return self._ingress

    async def serve_until(self, shutdown_event: asyncio.Event) -> None:
        """Connect to the broker, subscribe, and serve until *shutdown_event* fires.

        Mirrors :meth:`~ori.gateway.export.MqttGatewayExportServer.serve_until`
        so the runtime can manage both servers with the same lifecycle pattern.
        """
        self._loop = asyncio.get_running_loop()
        await serve_with_reconnect(
            shutdown_event,
            connect=self._connect,
            close=self.close,
            log=logger,
            service="gateway-heartbeat",
        )

    async def _connect(self, session: MqttSession) -> Any:
        client = self._client_factory(client_id=f"ori-hb-{self._device_id}")
        self._client = client
        session.bind(
            client,
            subscribe=(self._topic, 0),
            on_message=self._on_message,
        )
        await start_mqtt_client(client, self._broker)
        logger.info(
            "[gateway-heartbeat] connecting to subscribe to %s via %s:%s (auth=%s)",
            self._topic,
            self._broker.host,
            self._broker.port,
            "enabled" if self._authenticator is not None else "disabled",
        )
        return client

    async def close(self) -> None:
        """Stop the paho network loop and disconnect cleanly."""
        client = self._client
        self._client = None
        if client is None:
            return
        try:
            await asyncio.to_thread(client.loop_stop)
        except Exception:
            logger.warning("[gateway-heartbeat] failed to stop MQTT loop")
        try:
            await asyncio.to_thread(client.disconnect)
        except Exception:
            logger.warning("[gateway-heartbeat] failed to disconnect MQTT client")

    # ── paho callbacks ────────────────────────────────────────────────────────

    def _on_message(self, _client: Any, _userdata: Any, message: Any) -> None:
        """Parse a heartbeat payload and update gateway posture directly."""
        loop = self._loop
        if loop is None:
            logger.warning(
                "[gateway-heartbeat] message received before event loop ready"
            )
            return

        payload_bytes: bytes = getattr(message, "payload", b"") or b""
        if self._ingress.admit(payload_bytes) is not None:
            return
        # gateway-api/v3 Payload Member Rule, before any member is read.
        try:
            payload = admitted_text(payload_bytes, defined=GATEWAY_HEALTH_MEMBERS)
        except PayloadMemberError as exc:
            self._ingress.refuse(exc.reason)
            return

        if self._authenticator is not None:
            try:
                payload = self._authenticator.verify(
                    payload,
                    message_type=_HEARTBEAT_MESSAGE_TYPE,
                    expected_device_id=self._device_id,
                )
            except GatewayMessageAuthError as exc:
                self._refusal_log.warn(
                    "unauthenticated", "[gateway-heartbeat] rejected heartbeat: %s", exc
                )
                return

        # Freshness is the receive time: a gateway's own clock, ahead by any
        # amount, would otherwise hold it reachable after it stopped. Its
        # timestamp is logged and decides nothing.
        received_at_ms = now_ms()
        raw_ts = payload.get("timestamp_ms")
        try:
            timestamp_ms = int(raw_ts) if raw_ts is not None else now_ms()
        except (TypeError, ValueError, OverflowError):
            # OverflowError: Infinity parses as a JSON number and int() refuses it.
            timestamp_ms = now_ms()

        # Taken only as text: str() of a value nested past the recursion
        # limit raises on paho's thread.
        raw_status = payload.get("status")
        status = raw_status if isinstance(raw_status, str) else ""
        if status and status not in _VALID_STATUSES:
            logger.debug(
                "[gateway-heartbeat] unrecognised status %r; heartbeat still recorded",
                status,
            )

        logger.debug(
            "[gateway-heartbeat] received status=%r ts=%d", status, timestamp_ms
        )

        # call_soon_threadsafe is required: _on_message fires on paho's network
        # thread; record_gateway_heartbeat must run on the asyncio event loop.
        loop.call_soon_threadsafe(
            self._posture_tracker.record_gateway_heartbeat, received_at_ms
        )


# ── paho client factory ───────────────────────────────────────────────────────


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
