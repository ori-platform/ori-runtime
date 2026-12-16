# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Guards for the classes of test that fail on a slow runner with no product defect.

Each guard reads every test module by AST and names one class:

1. A tight bound on a wait that should simply finish. `asyncio.wait_for(x, 0.5)`
   fails when the runner is slow, not when `x` hangs. Wait with
   `tests.waiting.DEADLINE_S`, or `wait_until`, and prove "it did not wait" by
   holding the obstruction (`HOLD_S`), never by a short bound. A bound inside
   `pytest.raises(TimeoutError)` expects the wait to run out, so a slow runner
   cannot fail it, and is not flagged.
2. A route callback's work read before the loop has done it. A network
   callback such as `_on_message` hands its job to the loop from its own thread;
   a test that returns from the thread and reads the outcome races the loop.
   Wait for the route's job count, or `quiesce`.

Wall-clock assertions (a difference of two clock reads compared with a bound)
are the third class; `tests/test_latency_budgets.py` already refuses each one
outside `if latency_bounds_apply():` and keeps those modules in the serial
latency step. State shared between tests is not guarded: a leaked thread or a
class-level patch cannot be told from a deliberate one by reading source.

An allowlist entry names a site and why it is sound. An entry that no longer
matches fails, so the lists only shrink.
"""

from __future__ import annotations

import ast
from pathlib import Path

TESTS = Path(__file__).resolve().parent

#: A wait bound below this many seconds is a latency assertion in disguise.
TIGHT_WAIT_LIMIT_S = 2.0

#: (path under tests/, line) -> why a tight bound there cannot fail a slow runner.
TIGHT_BOUND_ALLOWED: dict[tuple[str, int], str] = {}

#: (path under tests/, line) -> why the callback's work needs no wait there.
CALLBACK_ALLOWED: dict[tuple[str, int], str] = {}

_AWAITS_THE_WORK = frozenset({"wait_until", "quiesce", "settle", "_settled"})


def _is_number(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    )


def _expects_timeout(node: ast.With) -> bool:
    for item in node.items:
        call = item.context_expr
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "raises"
            and "Timeout" in ast.dump(call)
        ):
            return True
    return False


def tight_bounds(source: str) -> list[int]:
    """Lines of `wait_for` / `asyncio.timeout` with a literal bound under the limit."""
    found: list[int] = []

    def visit(node: ast.AST, expecting: bool) -> None:
        if isinstance(node, ast.With) and _expects_timeout(node):
            expecting = True
        if isinstance(node, ast.Call) and not expecting:
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else getattr(func, "id", "")
            )
            bound: ast.AST | None = None
            if name == "wait_for":
                bound = node.args[1] if len(node.args) > 1 else None
                for keyword in node.keywords:
                    if keyword.arg == "timeout":
                        bound = keyword.value
            elif name == "timeout" and isinstance(func, ast.Attribute):
                if getattr(func.value, "id", "") == "asyncio" and node.args:
                    bound = node.args[0]
            if (
                bound is not None
                and _is_number(bound)
                and isinstance(bound, ast.Constant)
                and bound.value < TIGHT_WAIT_LIMIT_S
            ):
                found.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, expecting)

    visit(ast.parse(source), False)
    return found


def callbacks_read_too_soon(source: str) -> list[int]:
    """Lines where a function runs a route's `_on_message` on a thread of its own
    and, reading an outcome after it, waits for no work of the loop's."""
    found: list[int] = []
    for fn in ast.walk(ast.parse(source)):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)]
        waits = [
            c.lineno
            for c in calls
            if (
                c.func.id
                if isinstance(c.func, ast.Name)
                else getattr(c.func, "attr", "")
            )
            in _AWAITS_THE_WORK
        ]
        reads = [
            n.lineno
            for n in ast.walk(fn)
            if isinstance(n, ast.Assert) or (isinstance(n, ast.Return) and n.value)
        ]
        for call in calls:
            name = (
                call.func.id
                if isinstance(call.func, ast.Name)
                else getattr(call.func, "attr", "")
            )
            on_thread = name in {"to_thread", "Thread", "run_in_executor"}
            names = {
                n.attr if isinstance(n, ast.Attribute) else getattr(n, "id", "")
                for n in ast.walk(call)
            }
            if on_thread and "_on_message" in names:
                if any(r > call.lineno for r in reads) and not any(
                    w > call.lineno for w in waits
                ):
                    found.append(call.lineno)
    return found


def _sites(scan) -> set[tuple[str, int]]:  # type: ignore[no-untyped-def]
    return {
        (path.relative_to(TESTS).as_posix(), line)
        for path in sorted(TESTS.rglob("*.py"))
        if path.name != Path(__file__).name
        for line in scan(path.read_text(encoding="utf-8"))
    }


def test_no_test_asserts_promptness_with_a_tight_wait_bound() -> None:
    found = sorted(_sites(tight_bounds) - set(TIGHT_BOUND_ALLOWED))
    assert not found, (
        f"a wait bounded under {TIGHT_WAIT_LIMIT_S}s fails a slow runner, not a hang: "
        f"{found}. Wait with tests.waiting.DEADLINE_S or wait_until, and prove a "
        "call did not wait by holding what it would wait on (HOLD_S)."
    )


def test_no_test_reads_a_route_callbacks_work_before_the_loop_has_done_it() -> None:
    found = sorted(_sites(callbacks_read_too_soon) - set(CALLBACK_ALLOWED))
    assert not found, (
        "a route's `_on_message` ran on a thread and the test read its outcome "
        f"without waiting for the job it handed the loop: {found}. Wait on the "
        "route's job count (wait_until) or quiesce."
    )


def test_every_allowance_names_a_site_that_still_needs_it_and_says_why() -> None:
    for allowed, scan in (
        (TIGHT_BOUND_ALLOWED, tight_bounds),
        (CALLBACK_ALLOWED, callbacks_read_too_soon),
    ):
        stale = sorted(set(allowed) - _sites(scan))
        assert not stale, f"allowances that no longer match anything: {stale}"
        assert all(reason.strip() for reason in allowed.values())


def test_the_tight_bound_guard_catches_a_planted_bound() -> None:
    planted = (
        "async def t(task):\n"
        "    await asyncio.wait_for(task, 0.5)\n"
        "    await asyncio.wait_for(task, timeout=1)\n"
        "    async with asyncio.timeout(1.5):\n"
        "        await task\n"
    )
    assert tight_bounds(planted) == [2, 3, 4]
    clear = (
        "async def t(task):\n"
        "    await asyncio.wait_for(task, DEADLINE_S)\n"
        "    await asyncio.wait_for(task, 30)\n"
        "    with pytest.raises(asyncio.TimeoutError):\n"
        "        await asyncio.wait_for(task, 0.3)\n"
    )
    assert tight_bounds(clear) == []


def test_the_callback_guard_catches_a_planted_early_read() -> None:
    bare = (
        "async def t(s, m):\n"
        "    await asyncio.to_thread(s._on_message, None, None, m)\n"
        "    return s.calls\n"
    )
    waited = bare.replace(
        "    return",
        "    await wait_until(lambda: s._jobs.taken == 0, what='x')\n    return",
    )
    thread = (
        "def t(s, m):\n"
        "    threading.Thread(target=s._on_message, args=(m,)).start()\n"
        "    assert s.calls\n"
    )
    assert callbacks_read_too_soon(bare) == [2]
    assert callbacks_read_too_soon(thread) == [2]
    assert callbacks_read_too_soon(waited) == []
