# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""No job a gateway route admits outlives that route's `serve_until`.

Each route admits one message through its real network callback, from a thread
of its own, and the job it starts is held at an await on the route's
dependency. Stopping the route, by shutdown or by cancelling its task, returns
only once that job has ended, and the dependency sees nothing after.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ori.gateway import firmware_telemetry as telemetry_module
from ori.gateway import request_server as request_server_module
from ori.gateway.evidence_inbound import MqttEvidenceInboundSubscriber
from ori.gateway.evidence_outbound import MqttEvidenceOutboundPublisher
from ori.gateway.export import MqttGatewayExportServer
from ori.gateway.firmware_telemetry import MqttFirmwareTelemetrySubscriber
from ori.network.event_bus import EventBus
from ori.security.firmware.liveness import FirmwareLivenessSupervisor
from tests.firmware.unevaluated import unevaluated


class _Held:
    """A dependency whose call waits, and that records use after release."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.released = False
        self.after_release: list[str] = []

    async def __call__(self, *_args: object, **_kwargs: object) -> Any:
        self.entered.set()
        await self.release.wait()
        if self.released:
            self.after_release.append("used")
        return SimpleNamespace(outcome=None, acknowledgement=None)


class _Client:
    """A paho client as far as an inbound session needs one."""

    on_connect: Any = None
    on_subscribe: Any = None
    on_disconnect: Any = None
    on_message: Any = None

    def manual_ack_set(self, _on: bool) -> None:
        pass

    def ack(self, _mid: Any, _qos: Any) -> int:
        return 0


def _from_a_thread(callback: Callable[[], None]) -> None:
    thread = threading.Thread(target=callback)
    thread.start()
    thread.join()


Route = tuple[Any, Callable[[], int], Callable[[], None]]


def _export(held: _Held, monkeypatch: pytest.MonkeyPatch) -> Route:
    responder = SimpleNamespace(
        refusal_recorder=None, _device_id="dev-01", request_topic="t", answer=held
    )
    route = MqttGatewayExportServer(
        broker_url="mqtt://localhost",
        responder=cast(Any, responder),
        client_factory=lambda **_: None,
    )
    message = SimpleNamespace(payload=b"{}")
    deliver = lambda: _from_a_thread(lambda: route._on_message(None, None, message))  # noqa: E731
    monkeypatch.setattr(
        request_server_module, "serve_with_reconnect", _serving(deliver)
    )
    return route, lambda: route._jobs.taken, deliver


def _telemetry(held: _Held, monkeypatch: pytest.MonkeyPatch) -> Route:
    route = MqttFirmwareTelemetrySubscriber(
        broker_url="mqtt://localhost",
        telemetry_gate=cast(Any, SimpleNamespace(ingest=held)),
        event_bus=EventBus(),
        state_store=cast(Any, object()),
        runtime_device_id="runtime-01",
        liveness_supervisor=FirmwareLivenessSupervisor(),
        client_factory=lambda **_: None,
        evaluate_safety=unevaluated,
    )
    payload = json.dumps({"envelope": {}, "signature": "s"}).encode()
    message = SimpleNamespace(payload=payload)
    deliver = lambda: _from_a_thread(lambda: route._on_message(None, None, message))  # noqa: E731
    monkeypatch.setattr(telemetry_module, "serve_with_reconnect", _serving(deliver))
    return route, lambda: route._jobs.taken, deliver


def _inbound(held: _Held, monkeypatch: pytest.MonkeyPatch) -> Route:
    route = MqttEvidenceInboundSubscriber(
        broker_url="mqtt://localhost",
        router=cast(Any, SimpleNamespace(route=held)),
        device_id="dev-01",
        client_factory=lambda **_: _Client(),
    )
    message = SimpleNamespace(payload=b"{}", mid=1, qos=1)

    def deliver() -> None:
        client = _Client()
        session = route._begin_session(client)
        _from_a_thread(lambda: route._on_message(session, client, None, message))

    monkeypatch.setattr(route, "_serve", _serving(deliver))
    return route, lambda: route._jobs.taken, deliver


def _outbound(held: _Held, monkeypatch: pytest.MonkeyPatch) -> Route:
    route = MqttEvidenceOutboundPublisher(
        broker_url="mqtt://localhost",
        router=cast(Any, SimpleNamespace(handle_ack=held)),
        device_id="dev-01",
        outbox=cast(Any, None),
        client_factory=lambda **_: None,
    )
    message = SimpleNamespace(payload=b"{}")
    deliver = lambda: _from_a_thread(lambda: route._on_message(None, None, message))  # noqa: E731
    monkeypatch.setattr(route, "_serve", _serving(deliver))
    return route, lambda: route._acks.taken, deliver


def _serving(deliver: Callable[[], None]) -> Callable[..., Awaitable[None]]:
    """A route's serving loop: one message arrives, then it serves until shutdown."""

    async def serve(shutdown_event: asyncio.Event, *_args: Any, **_kw: Any) -> None:
        await asyncio.to_thread(deliver)
        await shutdown_event.wait()

    return serve


ROUTES = {
    "export": _export,
    "firmware_telemetry": _telemetry,
    "evidence_inbound": _inbound,
    "evidence_outbound": _outbound,
}


@pytest.mark.parametrize("stop", ["cancel", "shutdown"])
@pytest.mark.parametrize("name", sorted(ROUTES))
async def test_a_held_job_ends_with_its_route(
    name: str, stop: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = _Held()
    route, taken, _deliver = ROUTES[name](held, monkeypatch)
    shutdown = asyncio.Event()
    task = asyncio.create_task(route.serve_until(shutdown))
    await asyncio.wait_for(held.entered.wait(), 2)
    assert taken() == 1

    if stop == "cancel":
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
    else:
        shutdown.set()
        await asyncio.wait_for(task, 2)

    assert task.done()
    assert taken() == 0
    held.released = True
    held.release.set()
    for _ in range(5):
        await asyncio.sleep(0)
    assert held.after_release == []


class _Stubborn(_Held):
    """A dependency that, once cancelled, still waits before it ends."""

    def __init__(self) -> None:
        super().__init__()
        self.cancelled = asyncio.Event()

    async def __call__(self, *_args: object, **_kwargs: object) -> Any:
        self.entered.set()
        try:
            await self.release.wait()
        except asyncio.CancelledError:
            self.cancelled.set()
            await self.release.wait()
            raise
        return SimpleNamespace(outcome=None, acknowledgement=None)


@pytest.mark.parametrize("name", ["evidence_inbound", "evidence_outbound"])
async def test_a_second_cancel_still_shuts_the_route_s_io(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = _Stubborn()
    route, _taken, _deliver = ROUTES[name](held, monkeypatch)
    task = asyncio.create_task(route.serve_until(asyncio.Event()))
    await asyncio.wait_for(held.entered.wait(), 2)
    task.cancel()
    await asyncio.wait_for(held.cancelled.wait(), 2)  # close() now waits on it
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)
    assert route._io._closed
    held.release.set()
    await asyncio.sleep(0)
