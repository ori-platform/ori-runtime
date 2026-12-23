# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Tier D does not depend on the gateway, as three separate claims.

Each claim has its own tests, so that a pass of one is never read as another:

1. Gateway independence. With the gateway absent, or holding a connection and
   answering nothing, a Tier D act is neither gated nor delayed. The act is
   observed at its leaf, with the loop's clock stopped so that no timer, and
   therefore no wait on the gateway, can have been what let it run.
2. Shared broker failure. The firmware command lane uses the broker address the
   gateway uses. When that broker stalls or refuses, the runtime refuses to
   report a command as published, and the liveness loop says it is degraded.
3. Physical execution is not claimed. Every test here observes the runtime's
   own act (the executor reached, the simulated coil, the record). That a relay
   moved, or that a command reached a firmware node, is a separate hardware
   proof; no test here stands in for it, and each failure message says so.

Already pinned elsewhere, and not repeated here: evidence custody
acknowledgements, authority artifacts and alert delivery holding or refusing
(`tests/test_dispatch_never_waits_on_delivery.py`), a Tier D act running with
the evidence store locked or its signer held
(`tests/test_tier_d_never_waits_on_evidence.py`), and no registered executor
reaching the firmware command surface
(`tests/test_firmware_command_action_boundary.py`).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import secrets
import socket
import textwrap
import threading
from collections.abc import AsyncGenerator, Generator
from pathlib import Path
from typing import Any

import pytest

from ori.config import ConfigValidationError
from ori.gateway.export import GatewayExportResponder
from ori.gateway.firmware_commands import (
    FirmwareCommandPublishError,
    MqttFirmwareCommandPublisher,
)
from ori.gateway.firmware_liveness_publisher import FirmwareLivenessScheduler
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.dispatch_coordinator import DispatchCoordinator
from ori.reasoning.elevator import IntelligenceElevator
from ori.reasoning.resource_gate import ResourceGate
from ori.runtime import OriRuntime
from ori.security.commissioning.anchors import COMMISSIONING_ANCHOR_ENV
from ori.security.commissioning.loader import BINDING_RELATIVE_PATH
from ori.security.firmware.liveness import SupervisedDevice
from ori.skills.loader import Trigger
from ori.state.store import StateStore
from ori.utils.time_utils import monotonic_ms, now_ms
from tests.commissioning.signing import (
    EPHEMERAL_SEED,
    config_source_sha256,
    local_gpio_binding,
    public_key_b64,
    sign_envelope,
)
from tests.config_record import record_a_previous_start
from tests.conftest import _mark_startup_complete
from tests.firmware.test_command_egress import _register_device
from tests.host_tier_c_approver import install
from tests.test_dispatch_never_waits_on_delivery import _StoppedClock
from tests.test_firmware_command_action_boundary import (
    DEVICE,
    PROVISIONER_KEY_ENV,
    RUNTIME_KEY_ENV,
    SENSOR,
    _assert_simulated_relays,
    _context,
    _result,
    _withhold_hardware,
)
from tests.test_tier_d_never_waits_on_evidence import (
    BOUND,
    _firmware_event,
    _RecordStore,
    _Skill,
)
from tests.waiting import drained, settle, wait_until

#: The limit every failure message carries (claim 3).
_LIMIT = (
    " This test observes the runtime's own act; it does not prove that a relay "
    "moved or that a command reached a firmware node. That is a separate hardware "
    "proof."
)

AUTH_ENV = "ORI_TEST_TDGI_GATEWAY_SECRET"
PREVIOUS_AUTH_ENV = "ORI_TEST_TDGI_GATEWAY_PREVIOUS_SECRET"
_FIRMWARE_DEVICE = "ori-fw-7c9f2b3a"
_SECRET = "a-gateway-shared-secret-of-at-least-thirty-two-bytes"


@pytest.fixture(autouse=True)
def _enrolled_approver(monkeypatch: pytest.MonkeyPatch) -> None:
    install(monkeypatch)


class _Broker:
    """A TCP endpoint on the broker's address.

    ``absent`` is a port nothing listens on: every connect is refused.
    ``stalled`` accepts the connection and never answers, so a client that
    connected waits for an acknowledgement that does not come. ``connack_only``
    admits the session and then acknowledges nothing: no subscription, no
    publication.
    """

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self._probe = socket.socket()
        self._probe.bind(("127.0.0.1", 0))
        self.port = int(self._probe.getsockname()[1])
        self.accepted = 0
        self._held: list[socket.socket] = []
        self._closing = False
        self._thread: threading.Thread | None = None
        if mode in ("stalled", "connack_only"):
            self._probe.listen(64)
            self._thread = threading.Thread(target=self._accept, daemon=True)
            self._thread.start()
        else:
            self._probe.close()

    def _accept(self) -> None:
        while not self._closing:
            try:
                connection, _ = self._probe.accept()
            except OSError:
                return
            if self._closing:
                connection.close()
                return
            self._held.append(connection)
            self.accepted += 1
            if self.mode == "connack_only":
                threading.Thread(
                    target=self._admit, args=(connection,), daemon=True
                ).start()

    @staticmethod
    def _admit(connection: socket.socket) -> None:
        """Read the CONNECT, answer CONNACK(accepted), then read and ignore."""
        try:
            while data := connection.recv(4096):
                if data[0] >> 4 == 1:
                    connection.sendall(b"\x20\x02\x00\x00")
        except OSError:
            return

    @property
    def url(self) -> str:
        return f"mqtt://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._closing = True
        if self._thread is not None:
            # A connection wakes the blocked accept so it sees the flag.
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
            self._thread.join(5.0)
            self._probe.close()
        for connection in self._held:
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
            connection.close()


@contextlib.contextmanager
def _broker(mode: str) -> Generator[_Broker, None, None]:
    broker = _Broker(mode)
    try:
        yield broker
    finally:
        broker.close()


def _write_runtime(
    tmp_path: Path,
    broker_url: str,
    *,
    firmware: bool,
    encryption: bool = True,
    gateway: bool = True,
) -> Path:
    """A runtime with every gateway-facing service on, aimed at *broker_url*."""
    commands = (
        "  firmware_commands:\n"
        "    enabled: true\n"
        "    publish_timeout_s: 1.0\n"
        f"    runtime_command_key_env: {RUNTIME_KEY_ENV}\n"
        f"    provisioner_key_env: {PROVISIONER_KEY_ENV}\n"
        if firmware
        else ""
    )
    document = textwrap.dedent(f"""\
        device:
          id: {DEVICE}
          name: Gateway independence
          location: Test Lab
          deployment_profile: development
        sensors:
          - id: {SENSOR}
            type: cpu_percent
            protocol: psutil
            poll_interval_ms: 100
        skills: []
        reasoning:
          default_tier: rule
        gateway:
          enabled: {str(gateway).lower()}
          broker_url: {broker_url}
          auth:
            enabled: true
            shared_secret_env: {AUTH_ENV}
            previous_shared_secret_env: {PREVIOUS_AUTH_ENV}
          encryption:
            enabled: {str(encryption).lower()}
          node_heartbeat:
            enabled: true
            interval_seconds: 1
          reasoning:
            enabled: true
        """)
    document += commands + textwrap.dedent(f"""\
        actions:
          primary_alert_channel: sms
          operator_contact: "+2348000000001"
          whatsapp:
            enabled: false
          sms:
            enabled: false
          relay:
            enabled: true
            gpio_pin: 26
        logging:
          file: {tmp_path / "ori.log"}
        """)
    cfg = tmp_path / "ori.yaml"
    cfg.write_text(document, encoding="utf-8")
    binding = local_gpio_binding(
        device_id=DEVICE,
        sensor_id=SENSOR,
        gpio_pin=26,
        source_sha256=config_source_sha256(cfg, SENSOR),
        active_high=False,
        proof_method="actuate_and_observe",
        control_proof_method="commanded_and_observed",
    )
    target = tmp_path / BINDING_RELATIVE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(sign_envelope(binding, EPHEMERAL_SEED)))
    return cfg


def _environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(AUTH_ENV, _SECRET)
    monkeypatch.setenv(COMMISSIONING_ANCHOR_ENV, public_key_b64(EPHEMERAL_SEED))
    for name in (RUNTIME_KEY_ENV, PROVISIONER_KEY_ENV):
        monkeypatch.setenv(name, base64.b64encode(secrets.token_bytes(32)).decode())
    monkeypatch.chdir(tmp_path)
    _withhold_hardware(monkeypatch)


async def _start(runtime: OriRuntime) -> asyncio.Future[None]:
    """Start *runtime*; return its task once startup has finished, or raise why not."""
    complete = _mark_startup_complete(runtime)
    task = asyncio.ensure_future(runtime.start())
    waiter = asyncio.ensure_future(complete.wait())
    try:
        done, _ = await asyncio.wait_for(
            asyncio.wait({task, waiter}, return_when=asyncio.FIRST_COMPLETED), 60.0
        )
        if task in done:
            await task
            raise AssertionError("start() returned before startup finished")
        return task
    finally:
        waiter.cancel()


async def _stop(runtime: OriRuntime, task: asyncio.Future[None]) -> None:
    await runtime.stop()
    await asyncio.wait_for(task, timeout=60.0)


@contextlib.asynccontextmanager
async def _started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broker_url: str, *, firmware: bool
) -> AsyncGenerator[OriRuntime, None]:
    _environment(monkeypatch, tmp_path)
    runtime = OriRuntime(
        config_path=str(_write_runtime(tmp_path, broker_url, firmware=firmware))
    )
    task = await _start(runtime)
    try:
        yield runtime
    finally:
        await _stop(runtime, task)


def _relay(runtime: OriRuntime) -> Any:
    actuator = runtime._commissioned_actuator
    assert actuator is not None
    return actuator._driver


def _watch_coil(runtime: OriRuntime, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every write to the simulated coil, through its real body."""
    relay = _relay(runtime)
    written: list[str] = []
    for name in ("trigger", "release"):
        real = getattr(relay, name)

        async def spy(
            *args: Any, _real: Any = real, _name: str = name, **kw: Any
        ) -> Any:
            written.append(_name)
            return await _real(*args, **kw)

        monkeypatch.setattr(relay, name, spy)
    return written


async def _trip(runtime: OriRuntime) -> tuple[bool, Any]:
    """Dispatch a Tier D trip with the loop's clock stopped until the act runs.

    While the clock is stopped no timer fires, so an act that waited on
    anything, however briefly, cannot arrive. Returns whether it did, and the
    result the dispatcher reported.
    """
    dispatcher = runtime._dispatcher
    assert dispatcher is not None
    clock = _StoppedClock()
    inner = dispatcher._executors["trip_relay"]

    async def act(name: str, context: Any) -> Any:
        clock.restart("trip_relay")
        outcome = inner(name, context)
        return await outcome if asyncio.iscoroutine(outcome) else outcome

    dispatcher._executors["trip_relay"] = act
    try:
        clock.stop()
        task = asyncio.ensure_future(
            dispatcher.dispatch(
                "trip_relay",
                "D",
                _context(runtime, source=None, approval=False),
                _result(),
            )
        )
        arrived = await clock.act_arrived()
        result = await task
    finally:
        dispatcher._executors["trip_relay"] = inner
    await drained(dispatcher)
    return arrived, result


async def _assert_trip_runs(runtime: OriRuntime, case: str) -> None:
    """The act arrived with no timer able to fire, was reported executed, and
    was recorded as a Tier D act that executed."""
    store = runtime._state_store
    assert store is not None
    arrived, result = await _trip(runtime)
    assert arrived, (
        f"{case}: the Tier D act waited on a timer, so something on its path "
        f"waits for the gateway.{_LIMIT}"
    )
    assert result.executed and result.tier == "D", (
        f"{case}: the Tier D act was not reported executed: {result}.{_LIMIT}"
    )
    rows = await store.get_action_log(limit=5)
    assert any(
        r["action_name"] == "trip_relay" and r["tier"] == "D" and r["executed"]
        for r in rows
    ), f"{case}: no executed Tier D row was recorded: {rows}.{_LIMIT}"


_GATEWAY_TASKS = (
    "gateway-export-responder",
    "gateway-heartbeat",
    "lan-reply",
    "lan-proposal",
    "runtime-node-heartbeat",
)


def _gateway_tasks_running(runtime: OriRuntime) -> set[str]:
    return {
        t.get_name()
        for t in runtime._background_tasks
        if t.get_name() in _GATEWAY_TASKS and not t.done()
    }


class TestClaimOneGatewayIndependence:
    """With the gateway absent or holding every exchange, a trip is not gated."""

    @pytest.mark.parametrize(
        ("broker_mode", "firmware"),
        [("absent", False), ("stalled", False), ("stalled", True)],
        ids=["absent", "stalled", "stalled-with-firmware-commands"],
    )
    async def test_a_trip_runs_with_the_gateway_absent_or_stalled(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        broker_mode: str,
        firmware: bool,
    ) -> None:
        with _broker(broker_mode) as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=firmware
            ) as runtime:
                _assert_simulated_relays(runtime)
                coil = _watch_coil(runtime, monkeypatch)
                if broker_mode == "stalled":
                    await wait_until(
                        lambda: broker.accepted > 0, what="a gateway route to connect"
                    )
                    assert _gateway_tasks_running(runtime) == set(_GATEWAY_TASKS), (
                        "a gateway service is not running, so the stall is not "
                        f"being met by it.{_LIMIT}"
                    )
                await _assert_trip_runs(runtime, f"{broker_mode}/fw={firmware}")
                assert len(coil) == 1, (
                    f"the simulated coil was written {len(coil)} times, not "
                    f"once: {coil}.{_LIMIT}"
                )
                tracker = runtime._capability_posture_tracker
                assert tracker is not None and not tracker._is_gateway_reachable()

    async def test_a_trip_runs_while_a_reasoning_round_trip_is_unanswered(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The runtime's own gateway reasoner has a request out and no reply."""
        with _broker("stalled") as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=False
            ) as runtime:
                elevator = runtime._elevator
                assert elevator is not None and elevator._gateway_reasoner is not None
                waiting = asyncio.ensure_future(
                    elevator._gateway_reasoner.reason("held prompt")
                )
                try:
                    await wait_until(
                        lambda: broker.accepted > 0, what="the request to connect"
                    )
                    assert not waiting.done(), (
                        f"the reasoning request ended, so it is not held.{_LIMIT}"
                    )
                    await _assert_trip_runs(runtime, "reasoning request unanswered")
                    assert not waiting.done()
                finally:
                    waiting.cancel()
                    await asyncio.gather(waiting, return_exceptions=True)

    async def test_a_trip_runs_while_export_requests_are_held(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An export read that never returns, and a health snapshot that never does."""
        with _broker("stalled") as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=False
            ) as runtime:
                server = runtime._gateway_export_server
                store = runtime._state_store
                assert server is not None and store is not None
                responder = server._responder
                assert isinstance(responder, GatewayExportResponder)
                entered: list[str] = []

                async def never(label: str) -> Any:
                    entered.append(label)
                    await asyncio.Event().wait()

                monkeypatch.setattr(
                    store, "export_action_log", lambda **_k: never("action_log")
                )
                monkeypatch.setattr(
                    responder, "_health_snapshot_provider", lambda: never("health")
                )
                base = {"device_id": DEVICE, "limit": 1}
                held = [
                    asyncio.ensure_future(
                        responder.handle_request(
                            {"request_id": f"req-{kind}", "export_type": kind, **base}
                        )
                    )
                    for kind in ("action_log", "health")
                ]
                try:
                    await wait_until(
                        lambda: sorted(entered) == ["action_log", "health"],
                        what="both export requests to be held",
                    )
                    await _assert_trip_runs(runtime, "export requests held")
                    assert not any(h.done() for h in held)
                finally:
                    for h in held:
                        h.cancel()
                    await asyncio.gather(*held, return_exceptions=True)

    async def test_a_trip_runs_while_a_lan_proposal_push_is_held(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The proposal projection's publish takes the message and never returns."""
        from ori.gateway.evidence_inbound import MqttEvidenceInboundSubscriber
        from ori.gateway.lan_reply_relay import LanProposalProjector

        entered = asyncio.Event()

        async def hold(_self: Any, _topic: str, _payload: bytes) -> bool:
            entered.set()
            await asyncio.Event().wait()
            return True

        async def push(self: Any) -> None:
            await self._publish(self.topic, b"a proposal upsert")

        monkeypatch.setattr(MqttEvidenceInboundSubscriber, "publish", hold)
        monkeypatch.setattr(LanProposalProjector, "project_once", push)
        with _broker("stalled") as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=False
            ) as runtime:
                await wait_until(entered.is_set, what="the proposal push to be held")
                await _assert_trip_runs(runtime, "LAN proposal push held")

    async def test_a_gateway_heartbeat_absent_fresh_or_stale_changes_no_trip(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with _broker("stalled") as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=False
            ) as runtime:
                tracker = runtime._capability_posture_tracker
                assert tracker is not None
                assert not tracker._is_gateway_reachable(), "no heartbeat was heard"
                await _assert_trip_runs(runtime, "heartbeat absent")
                tracker.record_gateway_heartbeat()
                assert tracker._is_gateway_reachable()
                await _assert_trip_runs(runtime, "heartbeat fresh")
                later = monotonic_ms() + tracker._gateway_ttl_ms + 1
                monkeypatch.setattr(
                    "ori.reasoning.capability_posture.monotonic_ms", lambda: later
                )
                assert not tracker._is_gateway_reachable()
                await _assert_trip_runs(runtime, "heartbeat stale")

    async def test_the_start_finishes_while_the_firmware_broker_connect_is_held(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The connect is off the start path: startup completes, and a trip
        runs, while the connect has not returned. A stop during it cancels the
        connect, so nothing it would start outlives the runtime."""
        from ori.gateway.firmware_commands import MqttFirmwareCommandPublisher

        held = _Stall()
        cancelled = asyncio.Event()

        async def connect(_self: Any) -> None:
            try:
                await held.hold()
            except asyncio.CancelledError:
                cancelled.set()
                raise

        monkeypatch.setattr(MqttFirmwareCommandPublisher, "connect", connect)
        with _broker("stalled") as broker:
            try:
                async with _started(
                    tmp_path, monkeypatch, broker.url, firmware=True
                ) as runtime:
                    await wait_until(
                        held.entered.is_set, what="the firmware connect to be held"
                    )
                    assert not held.release.is_set()
                    await _assert_trip_runs(runtime, "firmware connect held")
                assert cancelled.is_set(), (
                    "stop() left the held firmware connect running, so the loops "
                    f"it starts would outlive the runtime.{_LIMIT}"
                )
            finally:
                held.release.set()

    @pytest.mark.parametrize("fault", ["absent", "stalled"])
    async def test_a_broker_down_does_not_refuse_or_hold_the_start_with_firmware_commands(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
    ) -> None:
        with _broker(fault) as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=True
            ) as runtime:
                await _assert_trip_runs(runtime, f"firmware broker {fault}")


def _gateway_posture() -> CapabilityPosture:
    return CapabilityPosture(
        sms_available=True,
        whatsapp_available=True,
        gateway_reachable=True,
        local_slm_loaded=False,
        relay_connected=True,
        internet_available=True,
        checked_at_ms=now_ms(),
        expires_at_ms=now_ms() + 600_000,
        gateway_last_heartbeat_ms=now_ms(),
    )


class _GatewayAdvisor:
    """A notice that asks for the gateway tier, as the trip's event also matches it."""

    name = "advisor"
    version = "1.0.0"
    config: dict[str, Any] = {}
    hooks: Any = None
    first_party = True
    sensors_required = [{"type": "current_clamp"}]

    def __init__(self) -> None:
        self.triggers: list[Any] = [
            Trigger(
                name="advise",
                condition="value > 3.0",
                action_tier="A",
                escalate_to="gateway",
                cooldown_seconds=0,
            )
        ]
        self.actions = {
            "available": [{"name": "log_to_dashboard", "tier": "A"}],
            "defaults": {"advise": ["log_to_dashboard"]},
        }

    def get_default_actions(self, _sensor_type: str) -> list[str]:
        return []


class _Stall:
    """A gateway exchange that is entered and does not return until released."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def hold(self) -> None:
        self.entered.set()
        await self.release.wait()


class _StalledReasoner(_Stall):
    async def reason(self, _prompt: str, **_kwargs: Any) -> Any:
        await self.hold()
        raise RuntimeError("the gateway answered after the event had moved on")


class _StalledEnricher(_Stall):
    async def enrich(self, prompt: str, *_args: Any) -> str:
        await self.hold()
        return prompt


class TestClaimOneSameEventAsReasoning:
    """A trip and a gateway-bound reasoning trigger on one event."""

    @pytest.mark.parametrize("held", ["reasoner", "enricher"])
    async def test_the_trip_runs_while_the_reasoning_of_its_event_is_held(
        self, held: str
    ) -> None:
        stall = _StalledReasoner() if held == "reasoner" else _StalledEnricher()
        reasoner = _StalledReasoner()
        if held == "enricher":
            reasoner.release.set()
        elevator = IntelligenceElevator(
            gateway_reasoner=stall if held == "reasoner" else reasoner,
            context_enricher=stall if held == "enricher" else None,  # type: ignore[arg-type]
        )
        elevator.update_capability_posture(_gateway_posture())
        store = _RecordStore()
        dispatcher = ActionDispatcher(state_store=store, config={"relay_enabled": True})
        gate = ResourceGate()
        dispatcher.bind_resource_gate(gate, BOUND)
        clock = _StoppedClock()
        ran: dict[str, int] = {"trip_relay": 0, "log_to_dashboard": 0}

        def executor(name: str) -> Any:
            async def run(*_args: Any, **_kwargs: Any) -> bool:
                ran[name] += 1
                if name == "trip_relay":
                    clock.restart(name)
                return True

            return run

        for action in ran:
            dispatcher.register_executor(action, executor(action))
        coordinator = DispatchCoordinator(
            elevator=elevator, dispatcher=dispatcher, state_store=None, gate=gate
        )
        coordinator.set_binding(BOUND)
        coordinator.add_skill(_Skill("protector", "D", ["trip_relay"]))
        coordinator.add_skill(_GatewayAdvisor())

        clock.stop()
        event_task = asyncio.ensure_future(
            coordinator.dispatch_event(_firmware_event())
        )
        try:
            arrived = await clock.act_arrived()
            await wait_until(stall.entered.is_set, what=f"the {held} to be held")
            assert arrived and ran["trip_relay"] == 1, (
                f"the trip did not run before the held {held} returned: {ran}.{_LIMIT}"
            )
            assert not event_task.done(), (
                f"the event finished with the {held} held, so it was not reached."
                f"{_LIMIT}"
            )
        finally:
            stall.release.set()
            await settle([event_task], what="the event to finish once released")
            await coordinator.drain(timeout=5.0)
            await drained(dispatcher)
        assert ("trip_relay", "D", True) in [(r[0], r[1], r[2]) for r in store.rows]


async def _refused_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    broker: _Broker,
    *,
    secret: str | None,
    previous: str | None = None,
    hold_replay_store: bool = False,
    encryption: bool = True,
) -> BaseException:
    """Start a runtime that must refuse; return what it refused with.

    A refusal this test calls local comes before the reasoning stage builds the
    gateway envelope state, so before any sensor, route or loop starts.
    """
    from ori.security.gateway_messages import GatewayReplayCache

    _environment(monkeypatch, tmp_path)
    if secret is None:
        monkeypatch.delenv(AUTH_ENV)
    else:
        monkeypatch.setenv(AUTH_ENV, secret)
    if previous is not None:
        monkeypatch.setenv(PREVIOUS_AUTH_ENV, previous)
    owner = None
    if hold_replay_store:
        # Another runtime's cache, open on this runtime's state database.
        record_a_previous_start(DEVICE)
        seed = StateStore(db_path=str(tmp_path / "ori_state.db"))
        await seed.open()
        await seed.close()
        owner = GatewayReplayCache(
            ttl_ms=300_000, max_skew_ms=300_000, db_path=str(tmp_path / "ori_state.db")
        )
    runtime = OriRuntime(
        config_path=str(
            _write_runtime(tmp_path, broker.url, firmware=False, encryption=encryption)
        )
    )
    complete = _mark_startup_complete(runtime)
    task = asyncio.ensure_future(runtime.start())
    waiter = asyncio.ensure_future(complete.wait())
    try:
        done, _ = await asyncio.wait_for(
            asyncio.wait({task, waiter}, return_when=asyncio.FIRST_COMPLETED), 60.0
        )
        assert waiter not in done, (
            f"the start was not refused: startup finished.{_LIMIT}"
        )
        failure = task.exception()
        assert failure is not None, "start() returned without being refused"
        assert runtime._gateway_envelope_state is None, (
            f"the start was refused only after the reasoning stage: {failure!r}.{_LIMIT}"
        )
        assert not runtime._background_tasks, (
            "the start was refused after background work began: "
            f"{[t.get_name() for t in runtime._background_tasks]}.{_LIMIT}"
        )
        return failure
    finally:
        waiter.cancel()
        await runtime.stop()
        if owner is not None:
            owner.close()


class TestTheStartRefusalsThatAreLocal:
    """Faults on the runtime's own host refuse the whole start, Tier D included.

    None needs the gateway to be reachable: the broker here accepts connections,
    and the refusal comes before any is made. The third local condition, an
    unusable export-encryption secret, is pinned by
    `tests/test_runtime.py::test_startup_refuses_an_unusable_export_secret`.
    """

    async def test_another_runtime_owning_the_replay_store_refuses_the_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from ori.security.replay_ownership import ReplayStoreOwnedError

        with _broker("stalled") as broker:
            failure = await _refused_start(
                tmp_path, monkeypatch, broker, secret=_SECRET, hold_replay_store=True
            )
            assert isinstance(failure, ReplayStoreOwnedError), repr(failure)
            assert broker.accepted == 0, (
                "the refusal came after a gateway connection was made, so it "
                f"depends on the gateway.{_LIMIT}"
            )

    @pytest.mark.parametrize(
        ("secret", "previous", "reason"),
        [
            (None, None, "shared-secret"),
            ("   ", None, "shared-secret"),
            ("\t", None, "shared-secret"),
            (_SECRET, _SECRET, "must differ"),
        ],
        ids=["missing", "blank", "tab", "previous_equals_current"],
    )
    async def test_gateway_signing_with_an_unusable_secret_refuses_the_start(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        secret: str | None,
        previous: str | None,
        reason: str,
    ) -> None:
        with _broker("stalled") as broker:
            failure = await _refused_start(
                tmp_path,
                monkeypatch,
                broker,
                secret=secret,
                previous=previous,
                encryption=False,
            )
            assert isinstance(failure, ConfigValidationError), repr(failure)
            assert reason in str(failure)
            assert broker.accepted == 0

    async def test_a_disabled_gateway_refuses_nothing_over_its_secret(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No route reads the secret when the gateway is off, so Tier D starts."""
        _environment(monkeypatch, tmp_path)
        monkeypatch.delenv(AUTH_ENV)
        with _broker("stalled") as broker:
            runtime = OriRuntime(
                config_path=str(
                    _write_runtime(
                        tmp_path,
                        broker.url,
                        firmware=False,
                        encryption=False,
                        gateway=False,
                    )
                )
            )
            task = await _start(runtime)
            try:
                await _assert_trip_runs(runtime, "gateway disabled, no secret")
            finally:
                await _stop(runtime, task)


_BROKER_FAULTS = ["stalled", "connack_only"]
#: How each fault reaches the publisher: no session ever opened, or a session
#: whose publication the broker never acknowledged.
_REFUSAL = {"stalled": "not connected", "connack_only": "timed out"}


class TestClaimTwoTheSharedBroker:
    """The firmware command lane stalls with the broker the gateway uses.

    No registered executor reaches the firmware command surface today (pinned
    by `tests/test_firmware_command_action_boundary.py`), so a Tier D act is
    never reported executed on the strength of this lane. What these tests hold
    is the lane's own report: a command the broker never took is a raised
    delivery failure and no message, and the liveness loop says it is degraded.
    """

    @pytest.mark.parametrize("broker_mode", _BROKER_FAULTS)
    async def test_a_command_the_broker_never_took_is_a_delivery_failure(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        broker_mode: str,
    ) -> None:
        with _broker(broker_mode) as broker:
            async with _started(
                tmp_path, monkeypatch, broker.url, firmware=True
            ) as runtime:
                store = runtime._state_store
                assert store is not None
                device_id = await _register_device(store)
                with pytest.raises(
                    FirmwareCommandPublishError, match=_REFUSAL[broker_mode]
                ):
                    await runtime.publish_firmware_command(
                        device_id=device_id, action="relay_open", channel="relay0"
                    )
                assert broker.accepted > 0, (
                    f"the broker was never reached, so no stall was met.{_LIMIT}"
                )
                # The trip stands on its own leaf, not on the lane that failed.
                await _assert_trip_runs(runtime, f"firmware lane {broker_mode}")

    @pytest.mark.parametrize("broker_mode", ["absent", *_BROKER_FAULTS])
    async def test_liveness_the_broker_never_took_reports_degraded(
        self, broker_mode: str
    ) -> None:
        published: list[bytes] = []
        with _broker(broker_mode) as broker:
            publisher = MqttFirmwareCommandPublisher(
                broker_url=broker.url,
                runtime_device_id="runtime-01",
                publish_timeout_s=1.0,
            )

            class _Service:
                """The service surface the scheduler drives, over the real transport."""

                def supervised_devices(self) -> tuple[SupervisedDevice, ...]:
                    return (
                        SupervisedDevice(
                            device_id=_FIRMWARE_DEVICE,
                            boot_id=1,
                            capability_hash="sha256:" + "0" * 64,
                        ),
                    )

                async def publish_runtime_liveness(
                    self, *, device_id: str, boot_id: int, capability_hash: str
                ) -> bytes:
                    await publisher.publish_runtime_liveness(device_id, b"liveness")
                    published.append(b"liveness")
                    return b"liveness"

            scheduler = FirmwareLivenessScheduler(
                _Service(), interval_s=1.0, per_device_timeout_s=5.0
            )
            stop = asyncio.Event()
            serving = asyncio.ensure_future(scheduler.serve_until(stop))
            try:
                await wait_until(
                    lambda: scheduler.health()["degraded"],
                    what="the liveness loop to report degraded",
                )
                health = scheduler.health()
                assert health["consecutive_tick_failures"] >= 1, health
                assert not published, (
                    f"a liveness message was reported published to a broker that "
                    f"took none.{_LIMIT}"
                )
            finally:
                stop.set()
                await settle([serving], what="the liveness loop to stop")
                await publisher.close()
