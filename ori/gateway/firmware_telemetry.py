# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""MQTT subscriber for device-signed firmware telemetry.

Firmware nodes publish signed Layer 1 telemetry and fault events on
``ori/fw/<device_id>/telemetry``. This subscriber is transport glue only:
verification remains in :mod:`ori.security.firmware.ingest`; accepted
readings are evaluated by the safety registry and then converted to normal
runtime events, while signed faults are recorded as evidence and never enter
reasoning or action dispatch.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any, cast

from ori.gateway.mqtt_retry import (
    MqttSession,
    serve_with_reconnect,
    start_mqtt_client,
)
from ori.gateway.mqtt_security import parse_gateway_broker_url
from ori.gateway.route_io import RouteJobs
from ori.hal.base import MeasurementRefusedError, refuse_unusable_reading
from ori.network.deduplicator import EventDeduplicator
from ori.network.event_bus import EventBus
from ori.network.events import OriEvent, SensorReading
from ori.security.firmware.ingest import FirmwareTelemetryGate
from ori.security.firmware.liveness import FirmwareLivenessSupervisor
from ori.security.firmware.telemetry import payload_family
from ori.state.store import StateStore
from ori.utils.coalesced_log import CoalescedWarning
from ori.utils.strict_json import unique_members
from ori.utils.time_utils import now_ms

# Annotated Any so the fallback assignment needs no ignore, which would be
# reported unused in whichever environment does not match it.
mqtt: Any
try:
    import paho.mqtt.client as mqtt

    _PAHO_AVAILABLE = True
except ImportError:  # pragma: no cover - paho is installed in production images
    mqtt = None
    _PAHO_AVAILABLE = False

logger = logging.getLogger(__name__)

#: The families this runtime consumes. The others are not acted on.
CONSUMED_FAMILIES = frozenset({"envelope", "fault"})

#: Evaluates one reading, given the signing start that bounds its age, and calls
#: back once the driver has answered every trip the reading caused.
EvaluateSafety = Callable[
    [SensorReading, int | None, Callable[[], None]], Awaitable[None]
]


FIRMWARE_TELEMETRY_TOPIC = "ori/fw/+/telemetry"


class MqttFirmwareTelemetrySubscriber:
    """Persistent MQTT subscriber for signed firmware telemetry."""

    def __init__(
        self,
        *,
        broker_url: str,
        telemetry_gate: FirmwareTelemetryGate,
        event_bus: EventBus,
        state_store: StateStore,
        runtime_device_id: str,
        topic: str = FIRMWARE_TELEMETRY_TOPIC,
        qos: int = 1,
        tls_config: dict[str, Any] | None = None,
        deduplicator: EventDeduplicator | None = None,
        client_factory: Callable[..., Any] | None = None,
        liveness_supervisor: FirmwareLivenessSupervisor,
        evaluate_safety: EvaluateSafety,
        on_connected: Callable[[], None] | None = None,
        on_enrolled_channel: Callable[[str], None] | None = None,
    ) -> None:
        if not _PAHO_AVAILABLE or mqtt is None:
            raise RuntimeError("paho-mqtt is not installed")
        clean_topic = str(topic or "").strip()
        if not clean_topic:
            raise ValueError("firmware telemetry topic must not be empty")
        if "#" in clean_topic:
            raise ValueError("firmware telemetry topic must not use # wildcard")
        if int(qos) not in {0, 1, 2}:
            raise ValueError("firmware telemetry qos must be 0, 1, or 2")
        self._broker = parse_gateway_broker_url(broker_url, tls_config=tls_config)
        self._telemetry_gate = telemetry_gate
        self._event_bus = event_bus
        self._state_store = state_store
        self._runtime_device_id = str(runtime_device_id)
        self._topic = clean_topic
        self._qos = int(qos)
        self._deduplicator = deduplicator
        # Told each verified reading's sensor id, so an enrolled channel's
        # evaluation below Tier D runs in a lane of its own.
        self._on_enrolled_channel = on_enrolled_channel
        # Required and concretely typed. This subscriber is the ONLY thing
        # that establishes supervision; accepting ``None`` here made the
        # whole liveness feature silently inert, and ``Any`` let a wrongly
        # typed object through to fail at the first accepted reading
        # rather than at construction.
        if not isinstance(
            cast(object, liveness_supervisor), FirmwareLivenessSupervisor
        ):
            raise TypeError(
                "liveness_supervisor must be the FirmwareLivenessSupervisor "
                "shared with the firmware command service"
            )
        self._liveness_supervisor = liveness_supervisor
        # Required for the same reason: a subscriber that was not given it would
        # publish every reading and leave no Tier D profile evaluated.
        self._evaluate_safety = evaluate_safety
        self._on_connected = on_connected
        self._client_factory = client_factory or _default_client_factory
        self._client: Any = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._refusals = CoalescedWarning(logger)
        # Unbounded, as before: a reading left unprocessed could be one a
        # Tier D condition reads.
        self._jobs = RouteJobs(None, logger)
        # Jobs run together, and a device's messages are accepted only in the
        # order it sent them: one overtaken by the next is refused as a replay.
        self._acceptance = asyncio.Lock()

    @property
    def telemetry_gate(self) -> FirmwareTelemetryGate:
        return self._telemetry_gate

    async def serve_until(self, shutdown_event: asyncio.Event) -> None:
        """Serve telemetry until shutdown; returns only once every payload it
        admitted has been processed or cancelled."""
        self._loop = asyncio.get_running_loop()
        self._jobs.open()
        try:
            await serve_with_reconnect(
                shutdown_event,
                connect=self._connect,
                close=self.close,
                log=logger,
                service="firmware-telemetry",
            )
        finally:
            await self._jobs.close()

    async def _connect(self, session: MqttSession) -> Any:
        client = self._client_factory(client_id=f"ori-fw-{self._runtime_device_id}")
        self._client = client
        session.bind(
            client,
            subscribe=(self._topic, self._qos),
            on_subscribed=self._on_subscribed,
            on_message=self._on_message,
        )
        await start_mqtt_client(client, self._broker)
        logger.info(
            "[firmware-telemetry] connecting to subscribe to %s via %s:%s",
            self._topic,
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
            logger.warning("[firmware-telemetry] failed to stop MQTT loop")
        try:
            await asyncio.to_thread(client.disconnect)
        except Exception:
            logger.warning("[firmware-telemetry] failed to disconnect MQTT client")

    def _on_subscribed(self) -> None:
        # A restored link is the most likely moment for anything waiting on
        # the far side to resolve. This runs on the MQTT client's thread, so
        # the callback is handed to the loop rather than invoked here.
        callback = self._on_connected
        loop = self._loop
        if callback is not None and loop is not None:
            loop.call_soon_threadsafe(callback)

    def _on_message(self, _client: Any, _userdata: Any, message: Any) -> None:
        loop = self._loop
        if loop is None:
            logger.warning(
                "[firmware-telemetry] message received before event loop ready"
            )
            return

        payload_bytes: bytes = getattr(message, "payload", b"") or b""
        try:
            payload = json.loads(
                payload_bytes,
                object_pairs_hook=unique_members(),
            )
        except Exception:
            logger.debug("[firmware-telemetry] ignoring non-JSON payload")
            return
        if not isinstance(payload, dict):
            logger.debug("[firmware-telemetry] ignoring non-object payload")
            return

        family = payload_family(payload)
        if family is None:
            self._refusals.warn(
                "family",
                "[firmware-telemetry] refused a payload that does not carry exactly "
                "one Layer 1 family key beside its signature",
            )
            return
        if family not in CONSUMED_FAMILIES:
            # Not adopted: nothing it says is acted on, and it supervises nothing.
            logger.debug("[firmware-telemetry] not consuming a %s payload", family)
            return
        ingest = self._ingest_telemetry if family == "envelope" else self._ingest_fault
        self._jobs.submit(loop, functools.partial(ingest, payload))

    async def _ingest_telemetry(self, payload: dict[str, Any]) -> None:
        """Verify one envelope, evaluate every reading, then publish each.

        Envelopes are accepted in arrival order. Nothing is awaited between
        acceptance and evaluation, and every reading of the envelope has been
        judged before any is queued for history or published. A channel's
        readings are then published in order, each once the driver has answered
        the trips it caused, never waiting for a notice, a record write or
        another channel.
        """
        received = now_ms()
        async with self._acceptance:
            verification, readings = await self._telemetry_gate.ingest(
                payload, received_at_ms=received
            )
        if not verification.accepted:
            return
        # Supervision is established by ACCEPTED, AUTHENTICATED telemetry
        # and nothing else. Doing this before verification would let an
        # unauthenticated publisher keep a device's backstop suppressed by
        # asserting supervision that no runtime is providing.
        self._liveness_supervisor.note_telemetry(
            device_id=verification.device_id,
            boot_id=verification.boot_id,
            capability_hash=verification.capability_hash,
        )
        async with asyncio.TaskGroup() as group:
            # A task runs in the order it is created, so each verdict and trip
            # state move here precedes the first history row and publication.
            channels: dict[str, list[tuple[SensorReading, asyncio.Event | None]]] = {}
            for reading in readings:
                commanded: asyncio.Event | None = None
                if reading.sensor_id in verification.evaluable_sensor_ids:
                    commanded = asyncio.Event()
                    group.create_task(
                        self._evaluate(
                            reading, verification.signing_start_ns, commanded
                        )
                    )
                channels.setdefault(reading.sensor_id, []).append((reading, commanded))
            for channel in channels.values():
                group.create_task(self._publish(channel))

    async def _evaluate(
        self,
        reading: SensorReading,
        signing_start_ns: int | None,
        commanded: asyncio.Event,
    ) -> None:
        try:
            await self._evaluate_safety(reading, signing_start_ns, commanded.set)
        except Exception:
            # Contained: raising would cancel the other readings' evaluations.
            logger.exception(
                "[safety] evaluating a firmware reading on %s failed",
                reading.sensor_id,
            )
        finally:
            commanded.set()

    async def _publish(
        self, readings: list[tuple[SensorReading, asyncio.Event | None]]
    ) -> None:
        """Queue one channel's readings for history, then publish each in turn
        once the trips it caused are answered."""
        admitted = [(self._admit(reading), after) for reading, after in readings]
        for event, after in admitted:
            if event is None:
                continue
            if after is not None:
                await after.wait()
            try:
                await self._publish_admitted(event)
            except Exception:
                logger.exception(
                    "[firmware-telemetry] a reading on %s was not published",
                    event.sensor_id,
                )

    async def _publish_admitted(self, event: OriEvent) -> None:
        if self._deduplicator is not None and self._deduplicator.process(event) is None:
            logger.debug(
                "[firmware-telemetry] deduplicator suppressed duplicate event %s",
                event.event_id,
            )
            return
        await self._event_bus.publish(event)

    def _admit(self, reading: SensorReading) -> OriEvent | None:
        """The reading's event with its history row queued, or None when the
        reading cannot be used. Awaits nothing, so rows are in arrival order."""
        try:
            refuse_unusable_reading(reading)
        except MeasurementRefusedError as exc:
            # One unusable reading is refused alone.
            logger.warning(
                "[firmware-telemetry] refused a reading on %s: %s",
                reading.sensor_id,
                exc,
            )
            return None
        try:
            if self._on_enrolled_channel is not None:
                self._on_enrolled_channel(reading.sensor_id)
            event = OriEvent.published_reading(
                reading, self._runtime_device_id, default_source="firmware"
            )
            # Queued, so a busy store cannot delay or drop the reading.
            self._state_store.admit_history(event)
        except Exception:
            logger.exception(
                "[firmware-telemetry] a reading on %s was not admitted",
                reading.sensor_id,
            )
            return None
        return event

    async def _ingest_fault(self, payload: dict[str, Any]) -> None:
        received = now_ms()
        # A fault consumes the same freshness stream as telemetry.
        async with self._acceptance:
            await self._telemetry_gate.ingest_fault(payload, received_at_ms=received)


def _default_client_factory(*, client_id: str) -> Any:
    if mqtt is None:
        raise RuntimeError("paho-mqtt is not installed")
    kwargs: dict[str, Any] = {"client_id": client_id}
    if hasattr(mqtt, "CallbackAPIVersion"):
        kwargs["callback_api_version"] = mqtt.CallbackAPIVersion.VERSION2
    try:
        return mqtt.Client(**kwargs)
    except TypeError:
        kwargs.pop("callback_api_version", None)
        return mqtt.Client(**kwargs)
