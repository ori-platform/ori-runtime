# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""One process is resolved, and only that process is ever signalled.

The processes here are children this module starts, and `terminate` is
replaced except in the one test that ends its own child.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from unittest.mock import patch

import psutil
import pytest

from ori.actions.process_manager import (
    _SYSTEM_PROCESS_BLOCKLIST,
    ProcessManagerAction,
    ProcessTarget,
)


@pytest.fixture
def child() -> Iterator[subprocess.Popen[bytes]]:
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        yield process
    finally:
        process.kill()
        process.wait()


@pytest.fixture
def signalled(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    pids: list[int] = []
    monkeypatch.setattr(psutil.Process, "terminate", lambda self: pids.append(self.pid))
    return pids


def _resolved(child: subprocess.Popen[bytes]) -> ProcessTarget:
    target = ProcessManagerAction().resolve(child.pid, psutil.Process(child.pid).name())
    assert target is not None
    return target


def _restart_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every process now reports having started one second later, as a new
    process at a reused pid would."""
    platform = psutil._psplatform.Process  # type: ignore[attr-defined]
    real = platform.create_time
    monkeypatch.setattr(
        platform, "create_time", lambda self, *a, **k: real(self, *a, **k) + 1.0
    )


async def test_the_resolved_process_is_ended(child: subprocess.Popen[bytes]) -> None:
    assert await ProcessManagerAction().terminate_process(_resolved(child)) is True
    assert child.wait(timeout=10) != 0


async def test_the_same_pid_and_name_started_at_another_time_gets_no_signal(
    child: subprocess.Popen[bytes],
    signalled: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, target = ProcessManagerAction(), _resolved(child)
    _restart_clock(monkeypatch)
    assert psutil.Process(child.pid).name() == target.name
    assert await action.terminate_process(target) is False
    assert signalled == []


async def test_the_same_process_under_another_name_gets_no_signal(
    child: subprocess.Popen[bytes],
    signalled: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _resolved(child)
    monkeypatch.setattr(psutil.Process, "name", lambda _self: "something-else")
    assert await ProcessManagerAction().terminate_process(target) is False
    assert signalled == []


async def test_a_process_that_ended_is_not_reported_as_terminated(
    child: subprocess.Popen[bytes], signalled: list[int]
) -> None:
    target = _resolved(child)
    child.kill()
    child.wait()
    assert await ProcessManagerAction().terminate_process(target) is False
    assert signalled == []


async def test_a_refused_signal_is_a_failure(
    child: subprocess.Popen[bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _resolved(child)

    def denied(self: psutil.Process) -> None:
        raise psutil.AccessDenied(self.pid)

    monkeypatch.setattr(psutil.Process, "terminate", denied)
    assert await ProcessManagerAction().terminate_process(target) is False


def test_a_process_whose_start_time_cannot_be_read_is_not_resolved(
    child: subprocess.Popen[bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    name = _resolved(child).name

    def denied(self: psutil.Process) -> float:
        raise psutil.AccessDenied(self.pid)

    with monkeypatch.context() as patched:
        patched.setattr(psutil.Process, "create_time", denied)
        assert ProcessManagerAction().resolve(child.pid, name) is None


@pytest.mark.parametrize("name", ["", "   ", "not-its-name"])
def test_a_name_that_is_not_the_process_s_resolves_nothing(
    child: subprocess.Popen[bytes], name: str
) -> None:
    assert ProcessManagerAction().resolve(child.pid, name) is None


@pytest.mark.parametrize("pid", [-1, 2**40, 2**80])
def test_a_pid_that_cannot_exist_resolves_nothing(pid: int) -> None:
    assert ProcessManagerAction().resolve(pid, "Zoom") is None


@pytest.mark.parametrize("name", ["systemd", "SystemD", " launchd "])
def test_a_system_process_is_never_resolved(
    child: subprocess.Popen[bytes], monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(psutil.Process, "name", lambda _self: name)
    assert ProcessManagerAction().resolve(child.pid, name) is None


def test_missing_psutil_disables_process_control() -> None:
    with (
        patch("ori.actions.process_manager._PSUTIL_AVAILABLE", False),
        patch("ori.actions.process_manager.psutil", None),
    ):
        assert ProcessManagerAction().resolve(4321, "Zoom") is None


def test_blocklist_is_frozen() -> None:
    assert isinstance(_SYSTEM_PROCESS_BLOCKLIST, frozenset)
