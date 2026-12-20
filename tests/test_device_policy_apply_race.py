# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Overlapping DevicePolicy acceptances never put an older version in force.

Policies are signed with a real ed25519 key and verified by the real fetch
path; only the HTTP transport is replaced, so a response can be held back.
"""

import asyncio
import hashlib
import json
import threading
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.runtime import OriRuntime
from ori.security.remote_commands.commands import RemoteCommand
from ori.security.remote_commands.policy import STATUS_EXECUTED, STATUS_FAILED
from ori.state.store import StateStore
from tests.device_policy_signing import SITE_ID, policy_payload, public_b64

REFRESH_URL = "https://policy.example.com/current.json"
REFERENCE_URL = "https://policy.example.com/by-reference.json"
_WAIT_S = 10.0


class _PolicyServer:
    """Serves signed policy bodies by URL, in order, each optionally held back."""

    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.public_key_b64 = public_b64(self.key)
        self._queues: dict[str, list[tuple[bytes, threading.Event]]] = {}
        self._lock = threading.Lock()
        self.entered: dict[int, threading.Event] = {}

    def body(self, version: int) -> bytes:
        payload = policy_payload(
            self.key,
            device_id="dev-race",
            policy_version=version,
            relay_b_enabled=version % 2 == 0,
            relay_c_enabled=version % 2 == 0,
            cloud_llm_enabled=version % 2 == 0,
        )
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def serve(
        self, url: str, version: int, *, hold: bool = False
    ) -> tuple[bytes, threading.Event]:
        """Queue ``version`` at ``url``; return its body and the gate releasing it."""
        body = self.body(version)
        gate = threading.Event()
        if not hold:
            gate.set()
        self.entered[version] = threading.Event()
        self._queues.setdefault(url, []).append((body, gate))
        return body, gate

    def http_get_json_bytes(self, cfg: Any) -> bytes:
        with self._lock:
            body, gate = self._queues[cfg.url].pop(0)
        version = json.loads(body)["policy_version"]
        self.entered[version].set()
        assert gate.wait(_WAIT_S), "held response never released"
        return body


@pytest.fixture
async def runtime(tmp_path, monkeypatch):
    server = _PolicyServer()
    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json_bytes", server.http_get_json_bytes
    )
    rt: Any = OriRuntime(config_path="ori.yaml")
    rt._state_store = StateStore(db_path=str(tmp_path / "policy-race.db"))
    await rt._state_store.open()
    rt._config = SimpleNamespace(
        device=SimpleNamespace(id="dev-race", site_id=SITE_ID),
        device_policy={
            "enabled": True,
            "url": REFRESH_URL,
            "auth_token": "token",
            "public_key_b64": server.public_key_b64,
        },
    )
    rt._dispatcher = ActionDispatcher(config={"device_policy_enabled": True})
    rt._test_server = server
    try:
        yield rt
    finally:
        await rt._state_store.close()


async def _entered(server: _PolicyServer, version: int) -> None:
    assert await asyncio.to_thread(server.entered[version].wait, _WAIT_S)


def _refresh(rt: Any) -> "asyncio.Task[bool]":
    return asyncio.create_task(
        rt._refresh_remote_device_policy_once(
            config=rt._config,
            dispatcher=rt._dispatcher,
            suppress_transient_audit=True,
        )
    )


def _queue_reference(
    server: _PolicyServer, version: int, command_id: str, *, hold: bool = False
) -> tuple[RemoteCommand, threading.Event]:
    """Queue ``version`` at the reference URL and build the APPLY_POLICY for it."""
    body, gate = server.serve(REFERENCE_URL, version, hold=hold)
    command = RemoteCommand(
        command_id=command_id,
        channel="sms",
        device_id="dev-race",
        issued_at_ms=1_780_000_000_000,
        command="APPLY_POLICY",
        args={"url": REFERENCE_URL, "sha256": hashlib.sha256(body).hexdigest()},
        signature="hmac-sha256:test",
    )
    return command, gate


async def _rejections(rt: Any) -> list[dict]:
    rows = await rt._state_store._run_read(
        lambda conn: conn.execute(
            "SELECT reason FROM override_log WHERE override_type = 'policy_rejection'"
            " ORDER BY id"
        ).fetchall()
    )
    return [json.loads(row["reason"]) for row in rows]


async def _cached_versions(rt: Any) -> list[int]:
    rows = await rt._state_store._run_read(
        lambda conn: conn.execute(
            "SELECT policy_version FROM device_policy_cache ORDER BY policy_version"
        ).fetchall()
    )
    return [int(row["policy_version"]) for row in rows]


async def test_slow_refresh_v3_never_replaces_apply_policy_v4(runtime):
    server = runtime._test_server
    _, release_v3 = server.serve(REFRESH_URL, 3, hold=True)
    slow = _refresh(runtime)
    await _entered(server, 3)

    command, _ = _queue_reference(server, 4, "apply-v4")
    result = await runtime._handle_remote_command(command)
    assert result.status == STATUS_EXECUTED
    assert runtime._dispatcher.current_policy_version() == 4

    release_v3.set()
    assert await slow is False

    assert runtime._dispatcher.current_policy_version() == 4
    assert runtime._dispatcher._policy.relay_c_enabled is True
    refused = await _rejections(runtime)
    assert [(r["code"], r["policy_version"]) for r in refused] == [("below_floor", 3)]
    assert await _cached_versions(runtime) == [4]
    cached = await runtime._state_store.get_latest_device_policy_cache(
        SITE_ID, "dev-race"
    )
    assert cached is not None and cached["policy_version"] == 4


async def test_slow_apply_policy_v3_never_replaces_refresh_v4(runtime):
    server = runtime._test_server
    command, gate_v3 = _queue_reference(server, 3, "apply-v3", hold=True)
    slow = asyncio.create_task(runtime._handle_remote_command(command))
    await _entered(server, 3)

    server.serve(REFRESH_URL, 4)
    assert await _refresh(runtime) is True
    assert runtime._dispatcher.current_policy_version() == 4

    gate_v3.set()
    result = await slow
    assert result.status == STATUS_FAILED
    assert result.executed is False
    assert "below_floor" in result.detail

    assert runtime._dispatcher.current_policy_version() == 4
    refused = await _rejections(runtime)
    assert [(r["code"], r["policy_version"]) for r in refused] == [("below_floor", 3)]
    assert await _cached_versions(runtime) == [4]


async def test_overlapping_refreshes_older_finishing_last_is_refused(runtime):
    server = runtime._test_server
    _, release_v3 = server.serve(REFRESH_URL, 3, hold=True)
    server.serve(REFRESH_URL, 4)
    slow = _refresh(runtime)
    await _entered(server, 3)

    assert await _refresh(runtime) is True
    release_v3.set()
    assert await slow is False

    assert runtime._dispatcher.current_policy_version() == 4
    refused = await _rejections(runtime)
    assert [(r["code"], r["policy_version"]) for r in refused] == [("below_floor", 3)]
    assert await _cached_versions(runtime) == [4]


async def test_overlapping_refreshes_newer_finishing_last_is_applied(runtime):
    server = runtime._test_server
    _, release_v4 = server.serve(REFRESH_URL, 4, hold=True)
    server.serve(REFRESH_URL, 3)
    slow = _refresh(runtime)
    await _entered(server, 4)

    assert await _refresh(runtime) is True
    assert runtime._dispatcher.current_policy_version() == 3
    release_v4.set()
    assert await slow is True

    assert runtime._dispatcher.current_policy_version() == 4
    assert await _rejections(runtime) == []
    cached = await runtime._state_store.get_latest_device_policy_cache(
        SITE_ID, "dev-race"
    )
    assert cached is not None and cached["policy_version"] == 4


async def test_overlapping_equal_version_is_reapplied(runtime):
    server = runtime._test_server
    _, release_first = server.serve(REFRESH_URL, 4, hold=True)
    slow = _refresh(runtime)
    await _entered(server, 4)
    server.serve(REFRESH_URL, 4)

    assert await _refresh(runtime) is True
    release_first.set()
    assert await slow is True

    assert runtime._dispatcher.current_policy_version() == 4
    assert await _rejections(runtime) == []
    assert await _cached_versions(runtime) == [4]


async def test_delayed_cache_write_of_older_policy_never_regresses_cache(
    runtime, monkeypatch
):
    server = runtime._test_server
    store = runtime._state_store
    real_record = store.record_device_policy
    v3_write_held = asyncio.Event()
    release_v3_write = asyncio.Event()

    async def held_record(**kwargs: Any) -> None:
        if kwargs["policy_version"] == 3:
            v3_write_held.set()
            await release_v3_write.wait()
        await real_record(**kwargs)

    monkeypatch.setattr(store, "record_device_policy", held_record)
    server.serve(REFRESH_URL, 3)
    server.serve(REFRESH_URL, 4)
    slow = _refresh(runtime)
    await asyncio.wait_for(v3_write_held.wait(), _WAIT_S)
    # Persist before admit: version 3 is not in force while its write is held.
    assert runtime._dispatcher.current_policy_version() is None

    assert await _refresh(runtime) is True
    release_v3_write.set()
    # The write re-reads the floor in its own transaction: 3 is below 4 there.
    assert await slow is False

    assert runtime._dispatcher.current_policy_version() == 4
    refused = await _rejections(runtime)
    assert [(r["code"], r["policy_version"]) for r in refused] == [("below_floor", 3)]
    assert await _cached_versions(runtime) == [4]


async def test_cached_policy_never_replaces_a_newer_policy_in_force(
    runtime, monkeypatch
):
    server = runtime._test_server
    store = runtime._state_store
    body_v3 = server.body(3)
    payload_v3 = json.loads(body_v3)
    await store.record_device_policy(
        site_id=SITE_ID,
        device_id="dev-race",
        policy_version=3,
        tier=payload_v3["tier"],
        relay_b_enabled=payload_v3["relay_b_enabled"],
        relay_c_enabled=payload_v3["relay_c_enabled"],
        cloud_llm_enabled=payload_v3["cloud_llm_enabled"],
        valid_until=payload_v3["valid_until"],
        issued_at=payload_v3["issued_at"],
        signature=",".join(payload_v3["signatures"]),
        raw_payload=body_v3.decode("utf-8"),
    )
    real_read = store.get_latest_device_policy_cache
    read_done = asyncio.Event()
    release_read = asyncio.Event()

    async def held_read(*pair: str) -> dict | None:
        row = await real_read(*pair)
        read_done.set()
        await release_read.wait()
        return row

    monkeypatch.setattr(store, "get_latest_device_policy_cache", held_read)
    load = asyncio.create_task(
        runtime._load_cached_device_policy(runtime._config, runtime._dispatcher)
    )
    await asyncio.wait_for(read_done.wait(), _WAIT_S)

    server.serve(REFRESH_URL, 4)
    assert await _refresh(runtime) is True
    release_read.set()
    await load

    assert runtime._dispatcher.current_policy_version() == 4
    refused = await _rejections(runtime)
    assert [(r["code"], r["policy_version"]) for r in refused] == [("below_floor", 3)]


async def test_an_unexpected_error_applying_a_reference_is_audited(
    runtime, monkeypatch
):
    def backend_fault(*_args: object) -> bool:
        raise RuntimeError("no such algorithm in this backend")

    monkeypatch.setattr("ori.policy.device_policy_v4.component_verifies", backend_fault)
    command, _ = _queue_reference(runtime._test_server, 4, "apply-fault")
    result = await runtime._handle_remote_command(command)
    assert result.status == STATUS_FAILED
    assert result.detail == "referenced DevicePolicy rejected: unexpected_error"
    assert [row["code"] for row in await _rejections(runtime)] == ["unexpected_error"]
    assert runtime._dispatcher.current_policy_version() is None
