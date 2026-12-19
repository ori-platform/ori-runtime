# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A terminal-refusal suspension ends at an accepted, strictly newer device policy.

runtime-telemetry/v3 ("When a suspension ends"). Policies are signed and verified
by the real fetch path and admitted through the runtime's own refresh and
APPLY_POLICY handling; the exporter is wired by the runtime's own wiring, and
the receiver is the fake HTTP client.
"""

import asyncio
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ori.network.event_bus import EventBus
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.runtime import OriRuntime
from ori.security.remote_commands.policy import STATUS_EXECUTED, STATUS_FAILED
from ori.state.store import StateStore
from ori.telemetry.http_export import HttpTelemetryExporter
from tests.device_policy_signing import SITE_ID
from tests.test_device_policy_apply_race import (
    REFRESH_URL,
    _PolicyServer,
    _queue_reference,
)
from tests.test_telemetry_http_export import (
    _accepted,
    _config,
    _event,
    _FakeAsyncClient,
    _FakeResponse,
    _install,
)


def _suspended() -> _FakeResponse:
    return _FakeResponse(
        403, {"Content-Type": "application/json"}, b'{"detail":"device is suspended"}'
    )


@pytest.fixture
async def runtime(tmp_path, monkeypatch):
    server = _PolicyServer()
    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json_bytes", server.http_get_json_bytes
    )
    _install(monkeypatch)
    rt: Any = OriRuntime(config_path="ori.yaml")
    rt._state_store = StateStore(db_path=str(tmp_path / "resume.db"))
    await rt._state_store.open()
    rt._config = SimpleNamespace(
        device=SimpleNamespace(id="dev-race", site_id=SITE_ID),
        device_policy={
            "enabled": True,
            "url": REFRESH_URL,
            "auth_token": "token",
            "public_key_b64": server.public_key_b64,
        },
        telemetry_export=_config(batch_size=1),
    )
    rt._dispatcher = ActionDispatcher(config={"device_policy_enabled": True})
    rt._device_policy_enabled = True
    rt._test_server = server
    task = rt._start_telemetry_export_if_enabled(rt._config, EventBus())
    assert task is not None
    task.cancel()
    try:
        yield rt
    finally:
        await rt._state_store.close()


def _exporter(rt: Any) -> HttpTelemetryExporter:
    return cast(HttpTelemetryExporter, rt._telemetry_exporter)


async def _refresh(rt: Any, version: int) -> bool:
    rt._test_server.serve(REFRESH_URL, version)
    return await rt._refresh_remote_device_policy_once(
        config=rt._config, dispatcher=rt._dispatcher, suppress_transient_audit=True
    )


async def _suspend(exporter: HttpTelemetryExporter) -> None:
    _FakeAsyncClient.responses.append(_suspended())
    await exporter.handle_event(_event(1.0))
    await exporter.flush_once()
    assert exporter.export_suspended is True


async def _posts_once_more(exporter: HttpTelemetryExporter, response: Any) -> int:
    """Send one reading; return how many requests reached the receiver."""
    before = len(_FakeAsyncClient.requests)
    _FakeAsyncClient.responses.append(response)
    await exporter.handle_event(_event(2.0))
    await exporter.flush_once()
    return len(_FakeAsyncClient.requests) - before


async def test_a_strictly_newer_refreshed_policy_resumes_export(runtime):
    assert await _refresh(runtime, 3) is True
    exporter = _exporter(runtime)
    await _suspend(exporter)

    assert await _refresh(runtime, 4) is True

    assert exporter.export_suspended is False
    assert await _posts_once_more(exporter, _accepted(1)) == 1
    assert exporter.export_suspended is False


async def test_the_same_version_again_resumes_nothing(runtime):
    assert await _refresh(runtime, 3) is True
    exporter = _exporter(runtime)
    await _suspend(exporter)

    assert await _refresh(runtime, 3) is True

    assert exporter.export_suspended is True
    assert await _posts_once_more(exporter, _accepted(1)) == 0


async def test_a_refused_older_policy_resumes_nothing(runtime):
    assert await _refresh(runtime, 5) is True
    exporter = _exporter(runtime)
    await _suspend(exporter)

    assert await _refresh(runtime, 4) is False  # below_floor

    assert exporter.export_suspended is True
    assert await _posts_once_more(exporter, _accepted(1)) == 0


async def test_any_accepted_policy_resumes_a_refusal_recorded_with_none_in_force(
    runtime,
):
    exporter = _exporter(runtime)
    await _suspend(exporter)

    assert await _refresh(runtime, 1) is True

    assert exporter.export_suspended is False


async def test_apply_policy_resumes_too_and_a_still_refused_device_costs_one_request(
    runtime,
):
    assert await _refresh(runtime, 3) is True
    exporter = _exporter(runtime)
    await _suspend(exporter)

    command, _ = _queue_reference(runtime._test_server, 4, "apply-v4")
    assert (await runtime._handle_remote_command(command)).status == STATUS_EXECUTED
    assert exporter.export_suspended is False

    # Still suspended upstream: one refused request, then suspended again under
    # version 4, which therefore no longer ends it.
    assert await _posts_once_more(exporter, _suspended()) == 1
    assert exporter.export_suspended is True
    assert await _refresh(runtime, 4) is True
    assert exporter.export_suspended is True

    assert await _refresh(runtime, 5) is True
    assert exporter.export_suspended is False


async def test_a_refused_apply_policy_resumes_nothing(runtime):
    assert await _refresh(runtime, 5) is True
    exporter = _exporter(runtime)
    await _suspend(exporter)

    command, _ = _queue_reference(runtime._test_server, 4, "apply-v4")
    assert (await runtime._handle_remote_command(command)).status == STATUS_FAILED

    assert exporter.export_suspended is True


async def test_a_policy_accepted_before_the_refusal_is_the_one_refused_under(runtime):
    """The version is read when the refusal is recorded, not when the batch left."""
    assert await _refresh(runtime, 3) is True
    exporter = _exporter(runtime)

    gate = asyncio.Event()
    sent = asyncio.Event()
    original = exporter._send

    async def _held_send(*args: Any, **kwargs: Any) -> Any:
        verdict = await original(*args, **kwargs)
        sent.set()
        await gate.wait()
        return verdict

    exporter._send = _held_send  # type: ignore[method-assign]
    _FakeAsyncClient.responses.append(_suspended())
    await exporter.handle_event(_event(1.0))
    flush = asyncio.create_task(exporter.flush_once())
    await asyncio.wait_for(sent.wait(), 10)
    assert exporter.export_suspended is False  # the 403 is not yet recorded
    assert await _refresh(runtime, 4) is True
    gate.set()
    await flush
    assert exporter.export_suspended is True

    assert await _refresh(runtime, 4) is True
    assert exporter.export_suspended is True
    assert await _refresh(runtime, 5) is True
    assert exporter.export_suspended is False


def test_a_producer_without_a_policy_source_ignores_policy_acceptance() -> None:
    exporter = HttpTelemetryExporter(device_id="phone-01", config=_config())
    exporter._refusal_status = 403
    exporter.device_policy_accepted(99)
    assert exporter.export_suspended is True


async def test_a_policy_accepted_while_exporting_logs_no_resume(runtime, caplog):
    caplog.set_level("INFO", logger="ori.telemetry")
    assert await _refresh(runtime, 3) is True
    assert _exporter(runtime).export_suspended is False
    assert not [r for r in caplog.records if "resuming export" in r.getMessage()]


async def test_an_exporter_failure_leaves_the_policy_applied_and_cached(runtime):
    exporter = _exporter(runtime)

    def _raise(_: int) -> None:
        raise RuntimeError("exporter fault")

    exporter.device_policy_accepted = _raise  # type: ignore[method-assign]
    assert await _refresh(runtime, 3) is True
    assert runtime._dispatcher.current_policy_version() == 3
    cached = await runtime._state_store.get_latest_device_policy_cache(
        SITE_ID, "dev-race"
    )
    assert cached is not None and cached["policy_version"] == 3


async def test_without_device_policy_the_exporter_has_no_policy_end() -> None:
    rt: Any = OriRuntime(config_path="ori.yaml")
    rt._device_policy_enabled = False
    config = SimpleNamespace(
        device=SimpleNamespace(id="dev-self-hosted"),
        telemetry_export=_config(batch_size=1),
    )
    task = rt._start_telemetry_export_if_enabled(config, EventBus())
    assert task is not None
    task.cancel()
    assert _exporter(rt)._policy_version_in_force is None
