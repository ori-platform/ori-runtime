# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A SIGHUP reload never outlives the runtime that started it.

Through a real `OriRuntime.start()`: the reload a SIGHUP requests runs as a
tracked background task, so `stop()` cancels and awaits it before the store
closes, and once shutdown has begun a request starts nothing.
"""

from __future__ import annotations

import asyncio
import os
import signal
from pathlib import Path

import pytest

from ori.runtime import OriRuntime
from tests.test_runtime import _config_naming_skills, _patch_external, _stop_and_join
from tests.waiting import wait_until

pytestmark = pytest.mark.asyncio


async def _started(tmp_path: Path, monkeypatch) -> tuple[OriRuntime, asyncio.Task]:
    _patch_external(monkeypatch)
    path = _config_naming_skills(tmp_path / "data", "  - name: pc-system-health")
    runtime = OriRuntime(config_path=str(path))
    start_task = asyncio.create_task(runtime.start())
    await wait_until(
        lambda: runtime._startup_complete or start_task.done(),
        what="startup to complete or end",
    )
    assert not start_task.done()
    return runtime, start_task


def _reloads(runtime: OriRuntime) -> list[asyncio.Task]:
    return [t for t in runtime._background_tasks if t.get_name() == "skill-reload"]


async def _stop(runtime: OriRuntime, start_task: asyncio.Task) -> None:
    if not start_task.done():
        await _stop_and_join(runtime, start_task)


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="no SIGHUP here")
async def test_a_sighup_reload_in_flight_at_stop_ends_before_the_store_closes(
    tmp_path, monkeypatch
):
    runtime, start_task = await _started(tmp_path, monkeypatch)
    store = runtime._state_store
    lock = runtime._skill_reload_lock
    assert store is not None and lock is not None
    reload_done_at_close: list[bool] = []
    real_close = store.close

    async def recording_close() -> None:
        reload_done_at_close.append(all(t.done() for t in held))
        await real_close()

    monkeypatch.setattr(store, "close", recording_close)

    held: list[asyncio.Task] = []
    await lock.acquire()
    try:
        os.kill(os.getpid(), signal.SIGHUP)
        await wait_until(lambda: bool(_reloads(runtime)), what="the SIGHUP reload")
        held = _reloads(runtime)
        assert len(held) == 1
        await asyncio.sleep(0)
        assert not held[0].done()
        await _stop_and_join(runtime, start_task)
    finally:
        lock.release()
        await _stop(runtime, start_task)

    assert reload_done_at_close == [True]
    assert held[0].cancelled()


async def test_no_reload_starts_once_shutdown_has_begun(tmp_path, monkeypatch):
    runtime, start_task = await _started(tmp_path, monkeypatch)
    requested: list[bool] = []

    async def recording_reload(**_: object) -> bool:
        requested.append(True)
        return True

    monkeypatch.setattr(runtime, "reload_skills", recording_reload)
    try:
        runtime._request_stop()  # after startup: a stop task now owns shutdown
        assert runtime._stop_task is not None
        tracked = list(runtime._background_tasks)
        runtime._request_reload()
        assert runtime._background_tasks == tracked
        await runtime._stop_task
        await start_task
        runtime._request_reload()
        await asyncio.sleep(0)
        assert requested == []
    finally:
        await _stop(runtime, start_task)


async def test_no_reload_starts_after_a_direct_stop(tmp_path, monkeypatch):
    runtime, start_task = await _started(tmp_path, monkeypatch)
    await _stop_and_join(runtime, start_task)
    assert runtime._stop_task is None
    runtime._request_reload()
    assert _reloads(runtime) == []


async def test_no_reload_starts_once_a_stop_is_recorded_during_startup(
    tmp_path, monkeypatch
):
    _patch_external(monkeypatch)
    path = _config_naming_skills(tmp_path / "data", "  - name: pc-system-health")
    runtime = OriRuntime(config_path=str(path))
    runtime._request_stop()
    assert runtime._stop_requested_during_startup
    runtime._request_reload()
    assert runtime._background_tasks == []


async def test_a_finished_reload_leaves_no_task_behind(tmp_path, monkeypatch):
    runtime, start_task = await _started(tmp_path, monkeypatch)
    try:
        before = list(runtime._background_tasks)
        runtime._request_reload()
        (reload,) = _reloads(runtime)
        assert await asyncio.wait_for(reload, timeout=10) is True
        await asyncio.sleep(0)
        assert runtime._background_tasks == before
    finally:
        await _stop(runtime, start_task)
