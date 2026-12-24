# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""No alert-delivery acknowledgement outlives the publisher's service task.

The runtime closes the store only after its tracked tasks end, so an
acknowledgement admitted from the network thread must end with the publisher:
on a normal shutdown, on cancellation, and when its callback races the close.
"""

from __future__ import annotations

import ast
import asyncio
import logging
import threading
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.gateway.alert_delivery_publisher import AlertDeliveryPublisher
from ori.gateway.route_io import RouteJobs
from ori.runtime import OriRuntime
from tests.test_alert_delivery_reports import _ack, _auth


class _Store:
    """A store whose custody check waits, and that records use after close."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.closed = False
        self.after_close: list[str] = []

    async def holds_alert_report(self, _digest: str) -> bool:
        self.entered.set()
        await self.release.wait()
        self._touch("holds")
        return True

    async def retire_alert_report(self, _digest: str) -> None:
        self._touch("retire")

    def _touch(self, name: str) -> None:
        if self.closed:
            self.after_close.append(name)


class _Signing:
    async def sign_pending(self) -> int:
        return 0


def _publisher(store: _Store) -> tuple[AlertDeliveryPublisher, Any]:
    auth = _auth()
    publisher = AlertDeliveryPublisher(
        broker_url="mqtt://127.0.0.1:1883",
        device_id="site-a-edge-01",
        store=store,  # type: ignore[arg-type]
        signing=_Signing(),  # type: ignore[arg-type]
        message_auth=auth,
        client_factory=lambda **_kw: None,
    )

    async def connect(_session: Any) -> Any:
        client: Any = SimpleNamespace(loop_stop=lambda: None, disconnect=lambda: None)
        publisher._client = client
        return client

    publisher._connect = connect  # type: ignore[method-assign]
    return publisher, auth


def _deliver(publisher: AlertDeliveryPublisher, auth: Any) -> None:
    """The network thread's callback, from a thread of its own."""
    message = SimpleNamespace(payload=_ack(auth, b"held-record", "queued"))
    thread = threading.Thread(target=publisher._on_message, args=(None, None, message))
    thread.start()
    thread.join()


async def _held_then(
    stop: str,
) -> tuple[_Store, AlertDeliveryPublisher, asyncio.Task[None]]:
    store = _Store()
    publisher, auth = _publisher(store)

    async def run(_client: Any, shutdown: asyncio.Event, _lost: asyncio.Event) -> str:
        _deliver(publisher, auth)
        await store.entered.wait()
        await shutdown.wait()
        return "shutdown"

    publisher._publish_until_ended = run  # type: ignore[method-assign]
    runtime: Any = OriRuntime(config_path="ori.yaml")
    task = asyncio.create_task(
        publisher.serve_until(runtime._shutdown_event), name="alert-delivery"
    )
    runtime._background_tasks.append(task)
    await asyncio.wait_for(store.entered.wait(), 2)
    if stop == "cancel":
        await runtime._cancel_background_tasks()
    else:
        runtime._shutdown_event.set()
        await asyncio.wait_for(task, 2)
    return store, publisher, task


@pytest.mark.parametrize("stop", ["cancel", "shutdown"])
async def test_a_held_acknowledgement_ends_with_the_publisher(stop: str) -> None:
    store, publisher, task = await _held_then(stop)
    assert task.done()
    assert publisher._acks.taken == 0
    store.closed = True
    store.release.set()
    for _ in range(5):
        await asyncio.sleep(0)
    assert store.after_close == []


async def test_a_callback_racing_the_close_never_starts() -> None:
    store = _Store()
    publisher, auth = _publisher(store)
    publisher._loop = asyncio.get_running_loop()
    publisher._acks.open()
    _deliver(publisher, auth)  # admitted; its start is queued on the loop
    assert publisher._acks.taken == 1
    await publisher._acks.close()
    for _ in range(5):
        await asyncio.sleep(0)
    assert publisher._acks.taken == 0
    assert not store.entered.is_set()


async def test_a_callback_after_the_close_is_refused() -> None:
    store = _Store()
    publisher, auth = _publisher(store)
    publisher._loop = asyncio.get_running_loop()
    await publisher._acks.close()
    _deliver(publisher, auth)
    await asyncio.sleep(0)
    assert publisher._acks.taken == 0
    assert not store.entered.is_set()


async def test_route_jobs_bound_admission_and_log_failures(
    caplog: pytest.LogCaptureFixture,
) -> None:
    loop = asyncio.get_running_loop()
    jobs = RouteJobs(1, logging.getLogger("test.route_jobs"))
    gate = asyncio.Event()

    async def wait() -> None:
        await gate.wait()

    async def fail() -> None:
        raise RuntimeError("boom")

    assert jobs.submit(loop, wait)
    assert not jobs.submit(loop, wait)  # the bound
    gate.set()
    for _ in range(5):
        await asyncio.sleep(0)
    assert jobs.taken == 0
    with caplog.at_level(logging.ERROR, logger="test.route_jobs"):
        assert jobs.submit(loop, fail)
        for _ in range(5):
            await asyncio.sleep(0)
    assert jobs.taken == 0
    assert "a job failed" in caplog.text
    await jobs.close()
    assert not jobs.submit(loop, wait)
    jobs.open()
    assert jobs.submit(loop, wait)
    await jobs.close()  # admitted, not started: its start gives the slot back
    await asyncio.sleep(0)
    assert jobs.taken == 0


async def test_route_jobs_without_a_limit_report_every_release() -> None:
    loop = asyncio.get_running_loop()
    remaining: list[int] = []
    jobs = RouteJobs(None, logging.getLogger("test.route_jobs"), remaining.append)
    gate = asyncio.Event()

    async def wait() -> None:
        await gate.wait()

    for _ in range(100):
        assert jobs.submit(loop, wait)
    await asyncio.sleep(0)
    assert jobs.taken == 100
    gate.set()
    for _ in range(5):
        await asyncio.sleep(0)
    assert jobs.taken == 0
    assert sorted(remaining, reverse=True) == list(range(99, -1, -1))
    gate.clear()
    remaining.clear()
    assert jobs.submit(loop, wait)
    await asyncio.sleep(0)
    await jobs.close()  # a running job, cancelled
    assert jobs.submit(loop, wait) is False
    assert remaining == [0]


# --- the class guard ---------------------------------------------------------

_SCHEDULING = frozenset(
    {"run_coroutine_threadsafe", "call_soon_threadsafe", "create_task", "ensure_future"}
)
_GATEWAY = Path(__file__).resolve().parents[1] / "ori" / "gateway"

#: Every place gateway code names a scheduling API, reviewed: (path, enclosing
#: function, the name, the callback a call_soon_threadsafe call passes). Outside
#: RouteJobs, a call_soon_threadsafe only sets an event, settles a future or
#: wakes a waiter; the created tasks are event waiters their creator cancels, or
#: children of a job's own TaskGroup, which ends them with the job.
#: No run_coroutine_threadsafe site remains: every job a route starts is
#: RouteJobs'.
_REVIEWED = Counter(
    {
        (
            "evidence_inbound.py",
            "redeliver_owed",
            "call_soon_threadsafe",
            "self.redeliver.set",
        ): 1,
        (
            "evidence_inbound.py",
            "_signal_lost",
            "call_soon_threadsafe",
            "session.lost.set",
        ): 1,
        ("evidence_inbound.py", "_wait_first", "ensure_future", ""): 1,
        ("evidence_outbound.py", "nudge", "call_soon_threadsafe", "wake.set"): 1,
        ("evidence_outbound.py", "_signal", "call_soon_threadsafe", "event.set"): 1,
        ("evidence_outbound.py", "_wait_first", "ensure_future", ""): 1,
        (
            "firmware_telemetry.py",
            "_on_subscribed",
            "call_soon_threadsafe",
            "callback",
        ): 1,
        ("firmware_telemetry.py", "_ingest_telemetry", "create_task", ""): 2,
        (
            "heartbeat.py",
            "_on_message",
            "call_soon_threadsafe",
            "self._posture_tracker.record_gateway_heartbeat",
        ): 1,
        ("mqtt_retry.py", "_end", "call_soon_threadsafe", "self.lost.set"): 1,
        ("mqtt_retry.py", "wait_for_session", "create_task", ""): 2,
        (
            "reasoning.py",
            "_round_trip._call_on_loop",
            "call_soon_threadsafe",
            "callback",
        ): 1,
        (
            "reasoning.py",
            "_round_trip._on_connect",
            "call_soon_threadsafe",
            "_set_future_exception",
        ): 2,
        (
            "reasoning.py",
            "_round_trip._on_subscribe",
            "call_soon_threadsafe",
            "_set_future_exception",
        ): 1,
        (
            "reasoning.py",
            "_round_trip._on_subscribe",
            "call_soon_threadsafe",
            "_set_future_result",
        ): 1,
        (
            "reasoning.py",
            "_round_trip._on_message",
            "call_soon_threadsafe",
            "_set_future_exception",
        ): 1,
        ("reasoning.py", "_teardown.run", "call_soon_threadsafe", "finished"): 1,
        ("route_io.py", "submit", "call_soon_threadsafe", "self._start"): 1,
        ("route_io.py", "_start", "ensure_future", ""): 1,
    }
)


def _scheduling_sites(relative: str, source: str) -> Counter[tuple[str, str, str, str]]:
    """Every mention of a scheduling API in *source*, by its syntax.

    A call, an attribute or name stored, passed or bound with partial, an import
    and a string literal (a getattr lookup) each count, so no spelling inside
    the tree escapes review. Scheduling behind a module outside ori/gateway, or
    a name computed at run time, is beyond this static inventory.
    """
    sites: Counter[tuple[str, str, str, str]] = Counter()
    scope: list[str] = []

    class _Visitor(ast.NodeVisitor):
        def visit_FunctionDef(
            self, node: ast.FunctionDef | ast.AsyncFunctionDef
        ) -> None:
            scope.append(node.name)
            self.generic_visit(node)
            scope.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.visit_FunctionDef(node)

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            for alias in node.names:
                if alias.name in _SCHEDULING:
                    sites[(relative, ".".join(scope), "import " + alias.name, "")] += 1

        def visit_Call(self, node: ast.Call) -> None:
            func = node.func
            name = _named(func)
            if name == "call_soon_threadsafe" and node.args:
                # The callback is part of what was reviewed; the reference to
                # the method itself is recorded with it, not apart.
                sites[(relative, ".".join(scope), name, ast.unparse(node.args[0]))] += 1
                if isinstance(func, ast.Attribute):
                    self.visit(func.value)
                for child in [*node.args, *node.keywords]:
                    self.visit(child)
                return
            self.generic_visit(node)

        def visit_Attribute(self, node: ast.Attribute) -> None:
            if node.attr in _SCHEDULING:
                sites[(relative, ".".join(scope), node.attr, "")] += 1
            self.generic_visit(node)

        def visit_Name(self, node: ast.Name) -> None:
            if node.id in _SCHEDULING:
                sites[(relative, ".".join(scope), node.id, "")] += 1

        def visit_Constant(self, node: ast.Constant) -> None:
            if isinstance(node.value, str) and node.value in _SCHEDULING:
                sites[(relative, ".".join(scope), "literal " + node.value, "")] += 1

    _Visitor().visit(ast.parse(source))
    return sites


def _named(node: ast.expr) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _gateway_sites(root: Path = _GATEWAY) -> Counter[tuple[str, str, str, str]]:
    sites: Counter[tuple[str, str, str, str]] = Counter()
    for path in sorted(root.rglob("*.py")):
        sites += _scheduling_sites(path.relative_to(root).as_posix(), path.read_text())
    return sites


def _reviewed(sites: Counter[tuple[str, str, str, str]]) -> bool:
    """Exactly the reviewed sites, each as many times as reviewed."""
    return sites == _REVIEWED


def test_every_gateway_scheduling_site_is_reviewed() -> None:
    assert _reviewed(_gateway_sites())


_MULTILINE = """
import asyncio

def schedule(loop, job):
    loop.call_soon_threadsafe(
        asyncio.create_task, job()
    )
"""
_HELPER = """
import asyncio

def schedule(loop, job):
    def start():
        asyncio.get_running_loop().create_task(job())
    loop.call_soon_threadsafe(start)
"""
_SAME_NAME = """
import asyncio

def _on_message(coro, loop):
    asyncio.run_coroutine_threadsafe(coro, loop)
"""
_REVIEWED_NUDGE = """
def nudge(loop, wake):
    loop.call_soon_threadsafe(wake.set)
"""
_BOUND = """
def schedule(loop, callback):
    later = loop.call_soon_threadsafe
    later(callback)
"""
_PARTIAL = """
import functools

def schedule(loop, callback):
    later = functools.partial(loop.call_soon_threadsafe, callback)
    later()
"""
_SPAWN = """
import asyncio

def schedule(job):
    spawn = asyncio.create_task
    spawn(job())
"""
_PASSED = """
def schedule(loop, helper):
    helper(loop.call_soon_threadsafe)
"""
_LOOKED_UP = """
import asyncio

def schedule(job):
    getattr(asyncio, "create_task")(job())
"""
_BARE = """
def schedule(job, loop, run_coroutine_threadsafe):
    run_coroutine_threadsafe(job(), loop)
"""
#: A reviewed call, with new scheduling hidden in its arguments.
_INSIDE_REVIEWED = """
import asyncio

def _on_message(self, loop, job):
    loop.call_soon_threadsafe(
        self._posture_tracker.record_gateway_heartbeat, asyncio.create_task(job())
    )
"""
_ALIASED = """
from asyncio import run_coroutine_threadsafe as later

def schedule(coro, loop):
    later(coro, loop)
"""


@pytest.mark.parametrize(
    ("relative", "source"),
    [
        ("probe.py", _MULTILINE),
        ("probe.py", _HELPER),
        ("routes/export.py", _SAME_NAME),
        ("probe.py", _ALIASED),
        ("probe.py", _BOUND),
        ("probe.py", _PARTIAL),
        ("probe.py", _SPAWN),
        ("probe.py", _PASSED),
        ("probe.py", _LOOKED_UP),
        ("probe.py", _BARE),
    ],
    ids=[
        "multiline",
        "callback_helper",
        "exempt_basename_elsewhere",
        "aliased_import",
        "bound_method_alias",
        "partial",
        "function_alias",
        "passed_as_argument",
        "getattr_literal",
        "bare_name",
    ],
)
def test_a_new_scheduling_site_fails_the_guard(relative: str, source: str) -> None:
    assert not _reviewed(_gateway_sites() + _scheduling_sites(relative, source))


def test_scheduling_inside_a_reviewed_call_is_found() -> None:
    sites = _scheduling_sites("heartbeat.py", _INSIDE_REVIEWED)
    assert sites[("heartbeat.py", "_on_message", "create_task", "")] == 1


def test_a_second_reviewed_call_in_the_same_place_fails_the_guard() -> None:
    once = _scheduling_sites("evidence_outbound.py", _REVIEWED_NUDGE)
    assert once.keys() <= _REVIEWED.keys()
    assert not _reviewed(_gateway_sites() + once)


def test_a_job_no_route_owns_fails_the_guard() -> None:
    assert not _reviewed(_gateway_sites() + _scheduling_sites("export.py", _SAME_NAME))


def test_a_route_is_known_by_its_path_not_its_name(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "export.py").write_text(_SAME_NAME)
    assert set(_gateway_sites(tmp_path)) == {
        ("routes/export.py", "_on_message", "run_coroutine_threadsafe", "")
    }


def test_the_owned_scheduling_site_is_recognised() -> None:
    owned = _scheduling_sites("route_io.py", (_GATEWAY / "route_io.py").read_text())
    assert owned == Counter(
        {
            ("route_io.py", "submit", "call_soon_threadsafe", "self._start"): 1,
            ("route_io.py", "_start", "ensure_future", ""): 1,
        }
    )
