# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import errno
import json
import logging
import os
import socket
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ori.runtime import OriRuntime
from ori.runtime_health_socket import RuntimeHealthSocketServer, _peer_disconnected
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.waiting import wait_until


def _short_socket_path(suffix: str) -> str:
    return f"/tmp/ori-{suffix}-{os.getpid()}.sock"


def _require_unix_socket_bindable() -> None:
    probe_path = _short_socket_path("probe")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(probe_path)
    except PermissionError as exc:
        pytest.skip(f"Unix socket bind not permitted in this environment: {exc}")
    finally:
        sock.close()
        if os.path.exists(probe_path):
            os.remove(probe_path)


async def _read_json_line(path: str, request: bytes) -> dict:
    reader, writer = await asyncio.open_unix_connection(path=path)
    writer.write(request)
    await writer.drain()
    raw = await reader.readline()
    writer.close()
    await writer.wait_closed()
    return json.loads(raw.decode("utf-8"))


@pytest.mark.asyncio
async def test_health_socket_serves_snapshot_and_rejects_unsupported_request():
    _require_unix_socket_bindable()
    socket_path = _short_socket_path("health")
    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01", "uptime_s": 12.3},
    )
    bound = await server.start()
    try:
        ok_resp = await _read_json_line(bound, b"GET_HEALTH\n")
        assert ok_resp["ok"] is True
        assert ok_resp["schema_version"] == 1
        assert ok_resp["health"]["device_id"] == "dev-01"

        bad_resp = await _read_json_line(bound, b"PING\n")
        assert bad_resp["ok"] is False
        assert bad_resp["error"]["code"] == "unsupported_request"
    finally:
        await server.close()

    assert not os.path.exists(socket_path)


async def _exchange_and_half_close(path: str, request: bytes) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(request)
    writer.write_eof()
    await writer.drain()
    raw = await reader.readline()
    writer.close()
    await writer.wait_closed()
    return json.loads(raw.decode("utf-8"))


_ACCEPTED_REQUESTS = [
    b"",
    b"\n",
    b"GET_HEALTH",
    b"GET_HEALTH\n",
    # Line-framed: what follows the first line feed is discarded, not judged.
    b"\n\n",
    b"GET_HEALTH\n\n",
    b"\nGET_HEALTH",
    b"GET_HEALTH\n\xffjunk",
]

_REFUSED_REQUESTS = [
    b"GET_\xffHEALTH\n",
    b"\xff",
    b"GET_HEALTH\xff",
    b"GET_HEALTH\r\n",
    b"\r",
    b" GET_HEALTH",
    b"GET_HEALTH ",
    b"\tGET_HEALTH\n",
    b"\x1cGET_HEALTH\x1d",
    b"\x0bGET_HEALTH\x0c",
    b"\x1e",
    b"\x1f\n",
    " GET_HEALTH".encode(),
    "GET_HEALTH\u0085".encode(),
    "GET_HEALTH ".encode(),
    " ".encode(),
    "　GET_HEALTH\n".encode(),
    "﻿GET_HEALTH".encode(),
    b"GET_HEALTH\x00",
    b"\x00",
    b"get_health\n",
    b"GET_HEALTH now\n",
]


@pytest.mark.asyncio
async def test_health_socket_accepts_exactly_the_contract_framing():
    _require_unix_socket_bindable()
    socket_path = _short_socket_path("framing")
    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    bound = await server.start()
    try:
        for request in _ACCEPTED_REQUESTS:
            resp = await _exchange_and_half_close(bound, request)
            assert resp["ok"] is True, request
            assert resp["health"]["device_id"] == "dev-01", request
        for request in _REFUSED_REQUESTS:
            resp = await _exchange_and_half_close(bound, request)
            assert resp["ok"] is False, request
            assert resp["error"]["code"] == "unsupported_request", request
    finally:
        await server.close()


def _exchange_in_pieces_blocking(
    path: str, pieces: list[bytes], half_close: bool
) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(path)
        try:
            for piece in pieces:
                client.sendall(piece)
                time.sleep(0.05)
            if half_close:
                client.shutdown(socket.SHUT_WR)
        except OSError:
            # The server answers at the request's line feed and closes; later
            # pieces have nowhere to go, and the answer is already sent.
            pass
        received = bytearray()
        while b"\n" not in received:
            chunk = client.recv(65536)
            if not chunk:
                break
            received += chunk
    return json.loads(bytes(received).decode("utf-8"))


async def _exchange_in_pieces(
    path: str, pieces: list[bytes], *, half_close: bool
) -> dict[str, Any]:
    return await asyncio.to_thread(
        _exchange_in_pieces_blocking, path, pieces, half_close
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("pieces", "half_close", "code"),
    [
        ([b"GET_", b"HEALTH\n"], False, None),
        ([b"GET_", b"HEALTH"], True, None),
        ([b"G", b"E", b"T_HEALTH", b"\n"], False, None),
        ([b"\n"], False, None),
        ([b"GET_HEALTH\n\xffjunk"], False, None),
        ([b"GET_HEALTH\n", b"\xffjunk"], False, None),
        ([b"GET_HEALTH", b"\n\n"], False, None),
        ([b"\n", b"\n"], False, None),
        ([b"GET_\xff", b"HEALTH\n", b"tail"], False, "unsupported_request"),
        ([b"x" * 1023, b"\n"], False, "unsupported_request"),
        ([b"x" * 1024, b"\n"], False, "request_too_large"),
        ([b"x" * 1000, b"x" * 25], False, "request_too_large"),
        ([b"x" * 1000, b"x" * 24], True, "unsupported_request"),
    ],
)
async def test_a_request_is_judged_whole_however_it_arrives(pieces, half_close, code):
    _require_unix_socket_bindable()
    socket_path = _short_socket_path("pieces")
    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    bound = await server.start()
    try:
        resp = await _exchange_in_pieces(bound, pieces, half_close=half_close)
    finally:
        await server.close()
    if code is None:
        assert resp["ok"] is True
    else:
        assert resp["ok"] is False
        assert resp["error"]["code"] == code


@pytest.mark.asyncio
async def test_a_client_that_never_finishes_its_request_is_answered_and_released(
    monkeypatch,
):
    _require_unix_socket_bindable()
    monkeypatch.setattr(
        "ori.runtime_health_socket._HEALTH_SOCKET_REQUEST_TIMEOUT_S", 0.2
    )
    socket_path = _short_socket_path("idle")
    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    bound = await server.start()
    try:
        for sent in (b"", b"GET_HEALTH"):
            reader, writer = await asyncio.open_unix_connection(bound)
            try:
                writer.write(sent)
                await writer.drain()
                raw = await asyncio.wait_for(reader.readline(), timeout=5)
                resp = json.loads(raw.decode("utf-8"))
                assert resp["ok"] is False, sent
                assert resp["error"]["code"] == "unsupported_request", sent
                assert await asyncio.wait_for(reader.read(), timeout=5) == b"", sent
            finally:
                writer.close()
                await writer.wait_closed()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_a_peer_that_hangs_up_before_the_answer_is_not_an_error(caplog):
    _require_unix_socket_bindable()
    socket_path = _short_socket_path("hangup")
    served = asyncio.Event()

    async def slow_snapshot() -> dict[str, Any]:
        served.set()
        await asyncio.sleep(0.1)
        return {"device_id": "dev-01", "pad": "x" * 512 * 1024}

    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=slow_snapshot,
    )
    bound = await server.start()
    caplog.set_level(logging.ERROR)
    try:
        for _ in range(3):
            served.clear()
            _, writer = await asyncio.open_unix_connection(bound)
            writer.write(b"GET_HEALTH\n")
            await writer.drain()
            await asyncio.wait_for(served.wait(), timeout=5)
            writer.transport.abort()
        await asyncio.sleep(0.5)
    finally:
        await server.close()
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.asyncio
@pytest.mark.parametrize("peer", ["hung_up", "waiting"])
async def test_close_ends_every_handler_it_started(peer: str) -> None:
    """However slowly a handler runs, none is left pending after close()."""
    _require_unix_socket_bindable()
    socket_path = _short_socket_path(f"close-{peer}")
    served = asyncio.Event()
    never = asyncio.Event()

    async def stuck_snapshot() -> dict[str, Any]:
        served.set()
        await never.wait()
        return {}

    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=stuck_snapshot,
    )
    bound = await server.start()
    _, writer = await asyncio.open_unix_connection(bound)
    try:
        writer.write(b"GET_HEALTH\n")
        await writer.drain()
        await asyncio.wait_for(served.wait(), timeout=5)
        if peer == "hung_up":
            writer.transport.abort()
        await asyncio.wait_for(server.close(), timeout=5)
        pending = [
            task
            for task in asyncio.all_tasks()
            if not task.done() and "_handle_client" in repr(task.get_coro())
        ]
        assert pending == []
    finally:
        writer.transport.abort()


@pytest.mark.asyncio
async def test_a_finished_handler_is_not_held() -> None:
    _require_unix_socket_bindable()
    server = RuntimeHealthSocketServer(
        socket_path=_short_socket_path("held"),
        mode=0o660,
        snapshot_provider=lambda: {"ok": True},
    )
    bound = await server.start()
    try:
        for _ in range(3):
            reader, writer = await asyncio.open_unix_connection(bound)
            writer.write(b"GET_HEALTH\n")
            await writer.drain()
            assert await asyncio.wait_for(reader.readline(), timeout=5)
            writer.close()
        await wait_until(lambda: not server._handlers, what="no handler held")
    finally:
        await server.close()


async def _get_health(bound: str) -> bytes:
    reader, writer = await asyncio.open_unix_connection(bound)
    try:
        writer.write(b"GET_HEALTH\n")
        await writer.drain()
        return await asyncio.wait_for(reader.readline(), timeout=5)
    finally:
        writer.close()


@pytest.mark.asyncio
async def test_a_server_started_again_after_close_serves() -> None:
    _require_unix_socket_bindable()
    server = RuntimeHealthSocketServer(
        socket_path=_short_socket_path("again"),
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    bound = await server.start()
    assert b'"ok":true' in await _get_health(bound)
    await server.close()
    bound = await server.start()
    try:
        assert b'"ok":true' in await _get_health(bound)
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_two_closes_at_once_both_succeed() -> None:
    _require_unix_socket_bindable()
    served = asyncio.Event()

    async def stuck() -> dict[str, Any]:
        served.set()
        await asyncio.Event().wait()
        return {}

    server = RuntimeHealthSocketServer(
        socket_path=_short_socket_path("twice"),
        mode=0o660,
        snapshot_provider=stuck,
    )
    bound = await server.start()
    _, writer = await asyncio.open_unix_connection(bound)
    try:
        writer.write(b"GET_HEALTH\n")
        await writer.drain()
        await asyncio.wait_for(served.wait(), timeout=5)
        results = await asyncio.wait_for(
            asyncio.gather(server.close(), server.close(), return_exceptions=True),
            timeout=5,
        )
        assert results == [None, None]
    finally:
        writer.transport.abort()


@pytest.mark.asyncio
async def test_close_does_not_wait_on_an_answer_its_peer_never_reads() -> None:
    _require_unix_socket_bindable()
    writing = asyncio.Event()

    def large() -> dict[str, Any]:
        writing.set()
        return {"pad": "x" * 50 * 1024 * 1024}

    server = RuntimeHealthSocketServer(
        socket_path=_short_socket_path("unread"),
        mode=0o660,
        snapshot_provider=large,
    )
    bound = await server.start()
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
    peer.setblocking(False)
    try:
        await asyncio.get_running_loop().sock_connect(peer, bound)
        await asyncio.get_running_loop().sock_sendall(peer, b"GET_HEALTH\n")
        await asyncio.wait_for(writing.wait(), timeout=5)
        await asyncio.sleep(0.2)  # the answer is now stuck in the socket buffers
        await asyncio.wait_for(server.close(), timeout=5)
    finally:
        peer.close()


@pytest.mark.asyncio
async def test_close_does_not_wait_on_a_final_flush_its_peer_never_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancelled while closing: the answer is written, drain() has returned,
    and the handler is waiting for its buffered bytes to reach the peer."""
    _require_unix_socket_bindable()
    served: list[asyncio.StreamWriter] = []
    start_unix_server = asyncio.start_unix_server

    async def small_buffers(callback: Any, *args: Any, **kwargs: Any) -> Any:
        async def held(reader: Any, writer: asyncio.StreamWriter) -> None:
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2048)
            served.append(writer)
            await callback(reader, writer)

        return await start_unix_server(held, *args, **kwargs)

    monkeypatch.setattr(asyncio, "start_unix_server", small_buffers)
    server = RuntimeHealthSocketServer(
        socket_path=_short_socket_path("flush"),
        mode=0o660,
        # Below asyncio's 64 KiB write high-water mark, so drain() returns.
        snapshot_provider=lambda: {"pad": "x" * 32 * 1024},
    )
    bound = await server.start()
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
    peer.setblocking(False)
    try:
        loop = asyncio.get_running_loop()
        await loop.sock_connect(peer, bound)
        await loop.sock_sendall(peer, b"GET_HEALTH\n")
        await wait_until(lambda: bool(served), what="the connection")
        writer = served[0]
        # The handler's finally has closed the writer and waits on the flush.
        await wait_until(
            lambda: (
                writer.is_closing() and writer.transport.get_write_buffer_size() > 0
            ),
            what="the final flush, unread",
        )
        await asyncio.wait_for(server.close(), timeout=5)
    finally:
        peer.close()


@pytest.mark.asyncio
async def test_a_handler_starting_after_close_is_not_served() -> None:
    """A connection accepted before close() whose handler starts after it."""
    asked: list[int] = []

    def snapshot() -> dict[str, Any]:
        asked.append(1)
        return {}

    server = RuntimeHealthSocketServer(
        socket_path=_short_socket_path("late"), mode=0o660, snapshot_provider=snapshot
    )
    await server.close()
    aborted: list[int] = []

    class _Transport:
        def abort(self) -> None:
            aborted.append(1)

    class _Writer:
        transport = _Transport()

    reader = asyncio.StreamReader()
    reader.feed_data(b"GET_HEALTH\n")
    await server._handle_client(reader, _Writer())  # type: ignore[arg-type]
    assert asked == []
    assert aborted == [1]


@pytest.mark.asyncio
async def test_health_socket_removes_stale_socket_before_bind():
    _require_unix_socket_bindable()
    socket_path = _short_socket_path("stale")
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(socket_path)
    stale.close()
    assert os.path.exists(socket_path)

    server = RuntimeHealthSocketServer(
        socket_path=socket_path,
        mode=0o660,
        snapshot_provider=lambda: {"ok": True},
    )
    try:
        await server.start()
    finally:
        await server.close()

    assert not os.path.exists(socket_path)


@pytest.mark.asyncio
async def test_health_socket_refuses_non_socket_existing_path(tmp_path):
    _require_unix_socket_bindable()
    socket_path = tmp_path / "not-a-socket"
    socket_path.write_text("not a socket", encoding="utf-8")

    server = RuntimeHealthSocketServer(
        socket_path=str(socket_path),
        mode=0o660,
        snapshot_provider=lambda: {"ok": True},
    )
    with pytest.raises(RuntimeError, match="is not a socket"):
        await server.start()


@pytest.mark.asyncio
async def test_runtime_health_snapshot_shape():
    runtime: Any = OriRuntime(config_path="ori.yaml")
    now = now_ms()
    runtime._device_id = "dev-01"
    runtime._runtime_started_at_ms = now - 5_000
    runtime._health_socket_path = "/tmp/ori-health.sock"
    runtime._device_policy_enabled = True
    runtime._configured_sensors = [
        SimpleNamespace(
            id="sensor-1",
            type="ads1115_voltage",
            protocol="i2c",
            poll_interval_ms=1000,
        )
    ]
    runtime._connected_sensor_ids = {"sensor-1"}
    runtime._sensor_last_seen_ms = {"sensor-1": now - 200}
    runtime._last_alert_timestamps_by_channel = {"sms": now - 100}
    runtime._last_alert_timestamps_by_trigger = {"battery_cycle_stress": now - 50}
    runtime._remote_command_lockout_states = {
        "sms:+2348012345678": {
            "channel": "sms",
            "from_number": "+2348012345678",
            "risk_level": "critical",
            "locked_out": False,
            "enforcement_enabled": False,
            "incident_count": 3,
            "rejection_count": 18,
            "window_ms": 3_600_000,
            "checked_at_ms": now,
            "reason": "critical_incident_volume",
            # Not a runtime-health/v4 sender member: never in the snapshot.
            "internal_note": "kept by the runtime only",
        },
        "whatsapp:whatsapp:+2348099999999": {
            "channel": "whatsapp",
            "from_number": "whatsapp:+2348099999999",
            "risk_level": "elevated",
            "locked_out": False,
            "enforcement_enabled": False,
            "incident_count": 1,
            "rejection_count": 6,
            "window_ms": 3_600_000,
            "checked_at_ms": now - 7_200_000,
            "reason": "recent_security_incident",
        },
    }

    class _Dispatcher:
        def get_policy_state_snapshot(self):
            return {
                "available": True,
                "policy_version": 3,
                "tier": "cloud",
                "relay_b_enabled": True,
                "relay_c_enabled": True,
                "cloud_llm_enabled": True,
                "valid_until": 999_999_999,
                "issued_at": 123_456_789,
                "is_expired": False,
            }

    runtime._dispatcher = _Dispatcher()
    snapshot = await runtime._build_health_snapshot()

    assert snapshot["device_id"] == "dev-01"
    assert snapshot["uptime_s"] >= 5.0
    assert snapshot["health_socket_path"] == "/tmp/ori-health.sock"
    assert "capability_posture" in snapshot
    assert isinstance(snapshot["sensors"], list)
    assert snapshot["sensors"][0]["id"] == "sensor-1"
    assert snapshot["last_alert_timestamps"]["by_channel"]["sms"] > 0
    # No store opened yet: runtime-health/v4's `starting` block, configured
    # members only.
    assert snapshot["alert_outbox"] == {
        "state": "starting",
        "tier_d_age_bound_ms": 300_000,
        "overdue_bound_ms": 3_600_000,
        "retry_interval_minutes": 0.5,
        "max_non_tier_d_attempts": 10,
        "tier_d_critical_warning_threshold": 3,
        "batch_size": 50,
    }
    assert snapshot["device_policy"]["enabled"] is True
    assert snapshot["device_policy"]["policy_version"] == 3
    assert snapshot["remote_command_lockout"]["enforcement_enabled"] is False
    assert snapshot["remote_command_lockout"]["risk_window_ms"] == 3_600_000
    assert snapshot["remote_command_lockout"]["stale_after_ms"] == 3_600_000
    assert snapshot["remote_command_lockout"]["incident_sender_limit"] == 50
    senders = {
        item["from_number"]: item
        for item in snapshot["remote_command_lockout"]["senders"]
    }
    assert senders["+2348012345678"]["risk_level"] == "critical"
    assert set(senders["+2348012345678"]) == {
        "channel",
        "from_number",
        "risk_level",
        "locked_out",
        "enforcement_enabled",
        "incident_count",
        "rejection_count",
        "window_ms",
        "checked_at_ms",
        "reason",
        "stale",
    }
    assert senders["+2348012345678"]["stale"] is False
    assert senders["whatsapp:+2348099999999"]["risk_level"] == "elevated"
    assert senders["whatsapp:+2348099999999"]["stale"] is True


@pytest.mark.asyncio
async def test_runtime_health_snapshot_uses_configured_lockout_staleness():
    runtime = OriRuntime(config_path="ori.yaml")
    now = now_ms()
    runtime._remote_command_lockout_config = {
        "risk_window_ms": 120_000,
        "state_stale_after_ms": 1_000,
        "incident_sender_limit": 7,
        "elevated_incident_threshold": 1,
        "critical_incident_threshold": 3,
        "elevated_rejection_threshold": 5,
        "critical_rejection_threshold": 15,
        "enforcement_enabled": False,
    }
    runtime._remote_command_lockout_states = {
        "sms:+2348012345678": {
            "channel": "sms",
            "from_number": "+2348012345678",
            "risk_level": "elevated",
            "locked_out": False,
            "enforcement_enabled": False,
            "incident_count": 1,
            "rejection_count": 0,
            "window_ms": 120_000,
            "checked_at_ms": now - 1_500,
            "reason": "recent_security_incident",
        }
    }

    snapshot = await runtime._build_health_snapshot()

    assert snapshot["remote_command_lockout"]["enforcement_enabled"] is False
    assert snapshot["remote_command_lockout"]["risk_window_ms"] == 120_000
    assert snapshot["remote_command_lockout"]["stale_after_ms"] == 1_000
    assert snapshot["remote_command_lockout"]["incident_sender_limit"] == 7
    assert snapshot["remote_command_lockout"]["senders"][0]["stale"] is True


@pytest.mark.asyncio
async def test_health_snapshot_includes_alert_outbox_empty(tmp_path):
    runtime = OriRuntime(config_path="ori.yaml")
    runtime._state_store = StateStore(str(tmp_path / "health-empty.db"))
    await runtime._state_store.open()

    try:
        snapshot = await runtime._build_health_snapshot()

        assert snapshot["alert_outbox"]["backlog_count"] == 0
        assert snapshot["alert_outbox"]["oldest_queued_original_ts"] is None
        assert snapshot["alert_outbox"]["oldest_queued_age_ms"] is None
    finally:
        await runtime._state_store.close()


@pytest.mark.asyncio
async def test_health_snapshot_includes_alert_outbox_backlog(tmp_path):
    runtime = OriRuntime(config_path="ori.yaml")
    runtime._state_store = StateStore(str(tmp_path / "health-backlog.db"))
    await runtime._state_store.open()
    original_ts = now_ms() - 12_000

    try:
        await runtime._state_store.enqueue_alert(
            alert_id="health-backlog-1",
            channel="sms",
            recipient="+2340000000000",
            message="queued",
            action_tier="A",
            trigger_name="high_draw",
            original_ts=original_ts,
            notice_kind="optional",
        )

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["alert_outbox"]["backlog_count"] == 1
        assert snapshot["alert_outbox"]["oldest_queued_original_ts"] == original_ts
        assert snapshot["alert_outbox"]["oldest_queued_at_ms"] > 0
        assert snapshot["alert_outbox"]["oldest_queued_age_ms"] >= 0
    finally:
        await runtime._state_store.close()


# ── the developer fallback ───────────────────────────────────────────────────


_PACKAGED_DEFAULT = "/run/ori/health.sock"


def _raising(exc: BaseException):
    """A `_prepare_socket_path` that fails the way a given host fails."""

    def _prepare(socket_path: str) -> str:
        if socket_path == _PACKAGED_DEFAULT:
            raise exc
        return socket_path

    return _prepare


@pytest.mark.parametrize(
    "failure",
    [
        PermissionError(13, "Permission denied", "/run/ori"),
        FileNotFoundError(2, "No such file or directory", "/run/ori"),
        OSError(30, "Read-only file system", "/run"),
        NotADirectoryError(20, "Not a directory", "/run/ori"),
    ],
    ids=["permission", "run-absent", "read-only", "not-a-directory"],
)
@pytest.mark.asyncio
async def test_the_fallback_fires_however_an_unusable_path_presents(
    failure, monkeypatch
):
    """One condition, four errnos.

    The packaged default path being unusable on this host arrives as
    `PermissionError` under a non-root account, `FileNotFoundError` where
    `/run` does not exist, and `OSError(EROFS)` where it exists read-only.
    Catching only the first meant the fallback written for exactly this case
    never fired on a developer machine, and the health surface was lost for the
    life of the process.
    """
    _require_unix_socket_bindable()
    server = RuntimeHealthSocketServer(
        socket_path=_PACKAGED_DEFAULT,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    fallback = _short_socket_path("fallback")
    monkeypatch.setattr(
        "ori.runtime_health_socket._HEALTH_SOCKET_DEFAULT_DEV_FALLBACK_PATH",
        fallback,
    )
    monkeypatch.setattr(server, "_prepare_socket_path", _raising(failure))

    bound = await server.start()
    try:
        assert bound == fallback
        assert (await _read_json_line(bound, b"GET_HEALTH\n"))["ok"] is True
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_a_second_runtime_cannot_take_a_path_the_first_is_serving():
    """Driven with two real servers, because the injected version proved nothing.

    An earlier form of this test raised `EADDRINUSE` from a patched
    `_prepare_socket_path` and asserted it propagated. That method unlinked any
    existing socket before binding, so the error it injected could not occur:
    a second runtime took the pathname from a live first one, which stayed
    running and unreachable while anything reading health got the newcomer.
    The refusal has to be observed against a real listener or it is a claim
    about a mock.
    """
    _require_unix_socket_bindable()
    path = _short_socket_path("collision")
    first = RuntimeHealthSocketServer(
        socket_path=path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "first"},
    )
    await first.start()
    try:
        second = RuntimeHealthSocketServer(
            socket_path=path,
            mode=0o660,
            snapshot_provider=lambda: {"device_id": "second"},
        )
        with pytest.raises(OSError) as raised:
            await second.start()
        assert raised.value.errno == errno.EADDRINUSE

        # The point of refusing: the first runtime is still the one answering.
        served = await _read_json_line(path, b"GET_HEALTH\n")
        assert served["health"]["device_id"] == "first"
    finally:
        await first.close()


@pytest.mark.asyncio
async def test_a_busy_packaged_default_does_not_fall_back_to_another_path():
    """The errno filter, on the one path the fallback applies to.

    The refusal is injected here because `/run/ori/health.sock` cannot be bound
    on a developer machine — that the implementation really produces this errno
    against a live listener is proven separately, on a real pathname, by
    `test_a_second_runtime_cannot_take_a_path_the_first_is_serving`. What this
    covers is what the fallback does with it: answering a second runtime by
    quietly serving health somewhere else would leave the first holding the
    socket a fleet reads while the second reports itself healthy elsewhere.
    """
    server = RuntimeHealthSocketServer(
        socket_path=_PACKAGED_DEFAULT,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    server._prepare_socket_path = _raising(  # type: ignore[method-assign]
        OSError(errno.EADDRINUSE, "already serving", _PACKAGED_DEFAULT)
    )

    with pytest.raises(OSError) as raised:
        await server.start()
    assert raised.value.errno == errno.EADDRINUSE


@pytest.mark.parametrize(
    "outcome,expected_live",
    [
        (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), False),
        (FileNotFoundError(errno.ENOENT, "gone"), False),
        (TimeoutError("peer accepted and said nothing"), True),
        (PermissionError(errno.EACCES, "denied"), True),
        (OSError(errno.EPROTOTYPE, "something unexpected"), True),
    ],
    ids=["refused", "vanished", "timeout", "denied", "unexpected"],
)
def test_only_a_refused_connection_proves_a_socket_is_stale(
    outcome, expected_live, monkeypatch
):
    """Guessing wrong in one direction unlinks a socket a device is serving on.

    Guessing wrong in the other produces a refusal an operator can see and
    clear, so every outcome that is not a refusal is read as a live listener.
    """
    from ori.runtime_health_socket import _socket_has_a_listener

    class _Probe:
        def settimeout(self, _seconds):
            return None

        def connect(self, _path):
            raise outcome

        def close(self):
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **k: _Probe())
    assert _socket_has_a_listener(Path("/tmp/whatever.sock")) is expected_live


@pytest.mark.asyncio
async def test_a_stale_socket_file_with_no_listener_is_replaced():
    """The control. Refusing every existing socket file would strand a device.

    A socket left by a runtime that was killed has no listener, and a device
    that cannot rebind after an unclean stop has lost its health surface until
    someone deletes a file by hand.
    """
    _require_unix_socket_bindable()
    path = _short_socket_path("stale")
    abandoned = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abandoned.bind(path)
    abandoned.close()  # the file remains; nothing is listening
    assert os.path.exists(path)

    server = RuntimeHealthSocketServer(
        socket_path=path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "restarted"},
    )
    bound = await server.start()
    try:
        served = await _read_json_line(bound, b"GET_HEALTH\n")
        assert served["health"]["device_id"] == "restarted"
    finally:
        await server.close()


@pytest.mark.parametrize("path_kind", ["configured", "fallback"])
@pytest.mark.asyncio
async def test_a_failure_after_binding_leaves_nothing_running(path_kind, monkeypatch):
    """Startup is transactional past the bind, on both attempts.

    `_server` used to be assigned the moment the listener existed and `chmod`
    applied afterwards, so a `chmod` that failed raised out of `start()` with a
    live listener nobody held: the caller discards the object on the exception,
    `close()` is never reached, and the socket kept serving on permissions that
    were never applied.
    """
    _require_unix_socket_bindable()
    target = _short_socket_path(f"partial-{path_kind}")
    if path_kind == "configured":
        server = RuntimeHealthSocketServer(
            socket_path=target,
            mode=0o660,
            snapshot_provider=lambda: {"device_id": "dev-01"},
        )
    else:
        server = RuntimeHealthSocketServer(
            socket_path=_PACKAGED_DEFAULT,
            mode=0o660,
            snapshot_provider=lambda: {"device_id": "dev-01"},
        )
        monkeypatch.setattr(
            "ori.runtime_health_socket._HEALTH_SOCKET_DEFAULT_DEV_FALLBACK_PATH",
            target,
        )
        monkeypatch.setattr(
            server,
            "_prepare_socket_path",
            _raising(FileNotFoundError(errno.ENOENT, "absent", "/run/ori")),
        )

    real_chmod = os.chmod

    def refuse_chmod(path, mode, *args, **kwargs):
        if str(path) == target:
            raise PermissionError(errno.EPERM, "Operation not permitted", str(path))
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", refuse_chmod)

    with pytest.raises(PermissionError):
        await server.start()

    assert not os.path.exists(target), "the socket file outlived the failed start"
    with pytest.raises(OSError):
        await asyncio.open_unix_connection(path=target)


@pytest.mark.asyncio
async def test_a_path_that_is_not_the_packaged_default_never_falls_back(
    monkeypatch,
):
    """The guard's scope is unchanged: a configured path is the operator's.

    The fallback path here is deliberately usable, so a runtime that ignored
    the guard would bind it and return successfully. The refusal is therefore
    evidence about the guard rather than about a second failure.
    """
    _require_unix_socket_bindable()
    configured = "/some/configured/health.sock"
    server = RuntimeHealthSocketServer(
        socket_path=configured,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    monkeypatch.setattr(
        "ori.runtime_health_socket._HEALTH_SOCKET_DEFAULT_DEV_FALLBACK_PATH",
        _short_socket_path("unused-fallback"),
    )

    def _fail_configured(socket_path: str) -> str:
        if socket_path == configured:
            raise FileNotFoundError(2, "No such file or directory", socket_path)
        return socket_path

    monkeypatch.setattr(server, "_prepare_socket_path", _fail_configured)

    with pytest.raises(FileNotFoundError):
        await server.start()


@pytest.mark.asyncio
async def test_a_runtime_that_cannot_start_the_socket_says_so_and_keeps_going(
    caplog, monkeypatch
):
    """A lost health surface must not look like a device that is not answering.

    The runtime cannot report itself degraded through the surface that failed,
    and the snapshot is the only reporter of several conditions — a sensor that
    stopped measuring, a trust anchor that verifies nothing, a signed field an
    unsigned source supplied. So the log line is the only thing distinguishing
    such a device from one that is simply unreachable, and a traceback at
    default severity is not that line.
    """
    runtime = OriRuntime.__new__(OriRuntime)
    runtime._health_socket_server = None
    runtime._health_socket_path = ""

    config = cast(
        "Any",
        SimpleNamespace(
            health_socket={
                "enabled": True,
                "path": "/run/ori/health.sock",
                "mode": 0o660,
            }
        ),
    )

    async def refuse(self):
        raise PermissionError(errno.EPERM, "Operation not permitted", "/run/ori")

    monkeypatch.setattr(RuntimeHealthSocketServer, "start", refuse)

    with caplog.at_level("DEBUG"):
        # Returns rather than raising: every other surface is unaffected, so a
        # failed health socket must not take the runtime down with it.
        await OriRuntime._start_health_socket_if_enabled(runtime, config)

    assert runtime._health_socket_server is None
    critical = [r for r in caplog.records if r.levelname == "CRITICAL"]
    assert critical, [(r.levelname, r.message) for r in caplog.records]
    assert "no health surface" in critical[-1].getMessage()


@pytest.mark.asyncio
async def test_a_departing_runtime_does_not_delete_a_replacement_s_socket():
    """The overlapping restart, driven with two real servers.

    A runtime that has stopped listening but has not yet cleaned up leaves a
    window in which a replacement detects the stale file, binds its own and
    starts answering. Cleanup that removes whatever socket holds the pathname
    then deletes the newcomer's live socket, leaving a running device with no
    health surface and nothing anywhere reporting why.
    """
    _require_unix_socket_bindable()
    path = _short_socket_path("handover")

    departing = RuntimeHealthSocketServer(
        socket_path=path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "departing"},
    )
    await departing.start()

    # Stop serving without cleaning up: the pathname is now stale, and the
    # departing runtime's `close()` is still to come.
    assert departing._server is not None
    departing._server.close()
    await departing._server.wait_closed()
    departing._server = None

    replacement = RuntimeHealthSocketServer(
        socket_path=path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "replacement"},
    )
    bound = await replacement.start()
    try:
        served = await _read_json_line(bound, b"GET_HEALTH\n")
        assert served["health"]["device_id"] == "replacement"

        await departing.close()

        assert os.path.exists(path), "the departing runtime removed a live socket"
        still = await _read_json_line(bound, b"GET_HEALTH\n")
        assert still["health"]["device_id"] == "replacement"
    finally:
        await replacement.close()


@pytest.mark.asyncio
async def test_a_runtime_still_removes_its_own_socket_on_close():
    """The control. Ownership must not become a licence to leave files behind.

    A socket left by every clean shutdown is the stale file the next start has
    to reason about, and the reasoning is a connection probe — cheap, but not
    something to require on every restart because cleanup stopped working.
    """
    _require_unix_socket_bindable()
    path = _short_socket_path("own-cleanup")
    server = RuntimeHealthSocketServer(
        socket_path=path,
        mode=0o660,
        snapshot_provider=lambda: {"device_id": "dev-01"},
    )
    bound = await server.start()
    assert os.path.exists(bound)
    await server.close()
    assert not os.path.exists(bound)


@pytest.mark.parametrize("occupant", ["regular-file", "nothing", "another-socket"])
def test_cleanup_with_no_bound_identity_removes_nothing(occupant):
    """A server that never bound owns nothing, and must delete nothing.

    Without the explicit no-identity guard, a `None` identity compares equal to
    what a **non-socket** path reports, so cleanup fell through and unlinked an
    ordinary file that happened to sit at the pathname — a file this module has
    no business touching, deleted by a server that never started.
    """
    from ori.runtime_health_socket import _remove_socket_file

    # A short pathname: AF_UNIX has a length limit a pytest tmp_path exceeds.
    target = Path(_short_socket_path(f"unowned-{occupant}"))
    target.unlink(missing_ok=True)
    try:
        if occupant == "regular-file":
            target.write_text("not a socket")
        elif occupant == "another-socket":
            held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            held.bind(str(target))
            held.close()

        _remove_socket_file(str(target), None)

        assert target.exists() is (occupant != "nothing")
    finally:
        target.unlink(missing_ok=True)


def test_cleanup_leaves_a_stale_socket_that_is_not_the_one_this_server_bound():
    """Identity, isolated from the listener check that usually answers first.

    A live replacement is protected by the listener probe whatever the identity
    says. This is the case the probe cannot answer: a socket file at the
    pathname with nothing listening, which is nonetheless not the file this
    server created. Deleting it would be this runtime reaching past its own
    shutdown to remove somebody else's artefact.

    The differing identity is constructed rather than produced by a second
    bind. Asking the filesystem for one is not reliable: on Linux an inode is
    reused the moment its file is unlinked, and a handover fast enough to
    finish inside the timestamp granularity was measured returning a
    byte-identical triple for two different sockets. That is a real limit of
    stat identity and the reason the listener check is the guarantee — but it
    makes a test that needs two distinguishable identities flaky, and a flaky
    test proves nothing on the runs where it passes.
    """
    from ori.runtime_health_socket import _remove_socket_file, _socket_identity

    path = Path(_short_socket_path("not-ours"))
    path.unlink(missing_ok=True)
    try:
        theirs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        theirs.bind(str(path))
        theirs.close()  # a socket file at the pathname, with no listener

        occupant = _socket_identity(str(path))
        assert occupant is not None
        never_bound_here = (occupant[0], occupant[1], occupant[2] - 1)

        _remove_socket_file(str(path), never_bound_here)
        assert path.exists(), "cleanup removed a socket this server never bound"
    finally:
        path.unlink(missing_ok=True)


@pytest.mark.parametrize(
    ("exc", "disconnected"),
    [
        (ConnectionResetError("Connection lost"), True),
        (BrokenPipeError(errno.EPIPE, "Broken pipe"), True),
        (OSError(errno.EPROTOTYPE, "Protocol wrong type for socket"), True),
        (OSError(errno.ENOTCONN, "not connected"), True),
        (OSError(errno.ENOSPC, "no space"), False),
        (OSError(errno.EBADF, "bad descriptor"), False),
        (OSError("no errno"), False),
    ],
)
def test_only_a_peer_hanging_up_is_suppressed_at_the_answer(exc, disconnected):
    assert _peer_disconnected(exc) is disconnected
