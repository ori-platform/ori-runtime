# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A site whose safety zone is measured by a firmware node.

Signed telemetry bytes enter at the MQTT callback and pass the real verifier,
state store, runtime method and safety registry. Only the coil, the alert route
and the profile's ratification are stand-ins.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.gateway.firmware_telemetry import MqttFirmwareTelemetrySubscriber
from ori.network.event_bus import EventBus
from ori.network.events import OriEvent
from ori.runtime import OriRuntime
from ori.safety.registry import SafetyRegistry
from ori.security.commissioning.loader import AcceptedZone
from ori.security.firmware.ingest import FirmwareTelemetryGate
from ori.security.firmware.liveness import (
    FirmwareLivenessSigner,
    FirmwareLivenessSupervisor,
)
from ori.security.firmware.reading_age import LivenessTable, ReadingAgeTracker
from ori.security.firmware.telemetry import canonical_json_bytes
from ori.state.store import StateStore, TripJournal
from tests.firmware.test_controller_profiles import _binding, _bridged
from tests.firmware.test_telemetry import GOLDEN_SEED, signed_manifest_for_key
from tests.safety.test_registry import RATIFIED, FakeClock, FakeCommander, zone
from tests.waiting import wait_until

NODE = "ori-fw-7c9f2b3a"
ZONE = "main-distribution"
PAIR = (ZONE, "fixture.overcurrent.v1")
#: The fixture profile trips above twice the zone's 10 A capacity.
OVER, SAFE = 25.0, 5.0


def _metering(channel: str, sensor_type: str, unit: str) -> dict[str, Any]:
    return {
        "channel": channel,
        "sensor_type": sensor_type,
        "unit": unit,
        "protocol": "adc",
        "source": "ads1115",
        "quality_floor": 0.0,
    }


#: Two metering channels, and one a foreign controller answers for.
CHANNELS = [
    _metering("ch0", "current", "ampere"),
    _metering("ch1", "voltage", "volt"),
    _bridged("bridged", "current", "ampere", _binding("rectifier", "load_current")),
]


def signed(envelope: dict[str, Any], seed: bytes = GOLDEN_SEED) -> bytes:
    return _signed("envelope", envelope, seed)


def _signed(family: str, body: dict[str, Any], seed: bytes = GOLDEN_SEED) -> bytes:
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(
        canonical_json_bytes(body)
    )
    return json.dumps(
        {
            family: body,
            "signature": "ed25519:" + base64.b64encode(signature).decode("ascii"),
        }
    ).encode()


class Sink:
    """The alert route; a notice waits for `answer` when one is set."""

    def __init__(self) -> None:
        self.notices: list[tuple[str, str]] = []
        self.answer: asyncio.Event | None = None

    async def send(
        self, *, kind: str, zone_id: str, profile_id: str, message: str
    ) -> bool:
        self.notices.append((kind, zone_id))
        if self.answer is not None:
            await self.answer.wait()
        return True


class NodeSite:
    def __init__(
        self,
        store: StateStore,
        *,
        channel: str = "ch0",
        terminal: str = "open",
        zones: tuple[AcceptedZone, ...] = (),
        binding_seq: int = 4,
    ) -> None:
        self.store = store
        self.commander = FakeCommander()
        self.sink = Sink()
        self.clock = FakeClock()
        self.registry = SafetyRegistry(
            RATIFIED,
            [
                replace(z, sensor_id=f"{NODE}:{channel}")
                for z in zones or (zone(ZONE, terminal=terminal),)
            ],
            TripJournal(store),
            self.commander,
            binding_seq=binding_seq,
            alert_sink=self.sink,
            clock=self.clock,
            signing_clock=self.signing_clock,
            retained_zone=self._retained_zone,
        )
        self.runtime = OriRuntime(config_path="ori.yaml")
        self.runtime._safety_registry = self.registry
        self.bus = EventBus()
        #: Each published reading, with the pair's trip state at that moment.
        self.published: list[tuple[str, float, str]] = []
        for sensor_type in ("current", "voltage"):
            self.bus.subscribe(sensor_type, self._on_event)
        table = LivenessTable(per_device_bound=64, total_bound=64)
        self.signer = FirmwareLivenessSigner(
            None,
            bytes([0x11]) * 32,
            supervisor=FirmwareLivenessSupervisor(),
            table=table,
            clock=self.signing_clock,
        )
        self.gate = FirmwareTelemetryGate(
            store, reading_age=ReadingAgeTracker(table, clock=self.signing_clock)
        )
        self.subscriber = MqttFirmwareTelemetrySubscriber(
            broker_url="mqtt://localhost",
            telemetry_gate=self.gate,
            event_bus=self.bus,
            state_store=store,
            runtime_device_id="runtime-01",
            liveness_supervisor=FirmwareLivenessSupervisor(),
            evaluate_safety=self.runtime._evaluate_node_reading,
            client_factory=lambda **_: None,
        )
        self.capability_hash = ""
        self.boot_id, self.seq, self.runtime_seq = 41, 100, 0

    async def _on_event(self, event: OriEvent) -> None:
        assert event.reading is not None
        state = self.registry._machines[PAIR].state
        self.published.append((event.sensor_id, float(event.reading.value), state))

    def signing_clock(self) -> int:
        return self.clock.now * 1_000_000

    async def _retained_zone(self, _seq: int, zone_id: str) -> AcceptedZone:
        return self.registry._zones[zone_id]

    def nonce(self) -> str:
        """The nonce of a liveness message this runtime signs now."""
        self.runtime_seq += 1
        message = self.signer.sign_liveness_v2_bytes(
            device_id=NODE,
            boot_id=self.boot_id,
            capability_hash=self.capability_hash,
            runtime_seq=self.runtime_seq,
        )
        found = re.search(rb'"nonce":"([0-9a-f]{32})"', message)
        assert found is not None
        return found.group(1).decode()

    async def enroll(self) -> None:
        manifest = signed_manifest_for_key(
            GOLDEN_SEED, device_id=NODE, device_mode="mixed", channels=CHANNELS
        )
        self.capability_hash = await self.gate.register_device(
            device_id=NODE,
            public_key_b64=manifest["public_key_b64"],
            posture="development",
            manifest_message=manifest,
        )
        assert await self.gate.approve_device(NODE, actor="op", reason="test")

    async def start(self) -> "NodeSite":
        await self.enroll()
        return await self.run()

    async def run(self) -> "NodeSite":
        """Start the registry and take telemetry."""
        await self.registry.start()
        self.subscriber._loop = asyncio.get_running_loop()
        return self

    def envelope(self, *readings: tuple[str, float], **over: object) -> dict[str, Any]:
        """The node's next envelope; `over` replaces its members."""
        self.seq += 1
        declared = {c["channel"]: c for c in CHANNELS}
        body: dict[str, Any] = {
            "v": 1,
            "alg": "ed25519",
            "device_id": NODE,
            "boot_id": self.boot_id,
            "seq": self.seq,
            "capability_hash": self.capability_hash,
            "posture": "development",
            "device_uptime_ms": self.seq * 1000,
            "emitted_at_ms": None,
            "readings": [
                {
                    "channel": channel,
                    "sensor_type": declared[channel]["sensor_type"],
                    "unit": declared[channel]["unit"],
                    "value": value,
                    "quality": 1.0,
                }
                for channel, value in readings
            ],
        }
        body.update(over)
        return body

    def fault(self) -> bytes:
        """The node's next message, a signed fault."""
        self.seq += 1
        return _signed(
            "fault",
            {
                "v": 1,
                "alg": "ed25519",
                "device_id": NODE,
                "boot_id": self.boot_id,
                "seq": self.seq,
                "capability_hash": self.capability_hash,
                "posture": "development",
                "device_uptime_ms": self.seq * 1000,
                "code": "sensor_fault",
                "subject": "ch1",
                "detail": "read_failed",
            },
        )

    def send(self, payload: bytes) -> None:
        self.subscriber._on_message(None, None, SimpleNamespace(payload=payload))

    async def deliver(self, payload: bytes) -> None:
        self.send(payload)
        await wait_until(
            lambda: self.subscriber._jobs.taken == 0, what="the payload's job to end"
        )

    async def read(self, *readings: tuple[str, float], **over: object) -> None:
        await self.deliver(signed(self.envelope(*readings, **over)))

    async def read_under(self, nonce: str | None, value: float) -> None:
        """Deliver a `v` 2 reading that names a liveness message, or none."""
        await self.read(("ch0", value), v=2, liveness_nonce=nonce)

    @property
    def pair(self) -> dict[str, Any]:
        return self.registry.health_snapshot()["pairs"]["/".join(PAIR)]

    @property
    def entry(self) -> dict[str, Any]:
        [entry] = self.registry.safety_zones(undeclared_device_ids=frozenset())
        return entry
