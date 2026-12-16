# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A wall-clock budget asserts only where its clock measures the code.

Under parallel workers a test's wall clock measures the run's load as much as
the code, so a budget asserted there fails without any product defect. Every
budget is therefore asserted only under ``if latency_bounds_apply():``, which is
false in an xdist worker, and the modules that carry one run alone in CI's
"Run the latency budgets alone" step, where it holds.

A test that holds an obstruction proves it was never waited on by acting while
the obstruction is still held, for ``tests.waiting.HOLD_S`` with no shorter
timeout on the path, which no load can break; the budget is the speed claim on
top. A timestamp checked to be "now" is bracketed between two reads of its
clock, which no load can break either.

A budget is either of:

- a name or attribute ending ``_BOUND_S`` (``proof.X_BOUND_S`` too), wherever
  it is read;
- an upper bound, in an assertion, on a duration: a difference whose two sides
  both read a clock (``time.monotonic``, ``perf_counter``, ``time.time``,
  ``loop.time``), directly or through local variables.

An ordering between timestamps, or a lower bound on a duration, only grows more
true under load and is not a budget.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
_BUDGET = re.compile(r"_BOUND_S$")
_STEP_MODULES = re.compile(r"tests/[a-z0-9_/]*test_[a-z0-9_]+\.py")
_CLOCKS = frozenset(
    {"monotonic", "monotonic_ns", "perf_counter", "perf_counter_ns", "time"}
)
_STEP = "Run the latency budgets alone"
_LIMIT = (
    " This guard sees a name ending _BOUND_S, and a duration computed in the same "
    "function from a clock read; a duration a fake or a helper computes, compared "
    "with a bare number, is not seen."
)


def _is_gate(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.If)
        and isinstance(node.test, ast.Call)
        and isinstance(node.test.func, ast.Name)
        and node.test.func.id == "latency_bounds_apply"
    )


def _is_clock(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _CLOCKS
        and not (
            isinstance(node.func.value, ast.Name) and node.func.value.id == "datetime"
        )
    )


def _reads(expr: ast.AST, names: set[str]) -> bool:
    return any(
        _is_clock(n) or (isinstance(n, ast.Name) and n.id in names)
        for n in ast.walk(expr)
    )


def _is_duration(expr: ast.AST, clocked: set[str], durations: set[str]) -> bool:
    for n in ast.walk(expr):
        if isinstance(n, ast.Name) and n.id in durations:
            return True
        if (
            isinstance(n, ast.BinOp)
            and isinstance(n.op, ast.Sub)
            and _reads(n.left, clocked)
            and _reads(n.right, clocked)
        ):
            return True
    return False


#: Per function name, the positions of its returned tuple that hold a duration
#: (-1: the whole return value is one).
_Returns = dict[str, set[int]]


def _called_name(value: ast.AST) -> str | None:
    if isinstance(value, ast.Await):
        value = value.value
    if not isinstance(value, ast.Call):
        return None
    func = value.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _returned_durations(target: ast.AST, value: ast.AST, returns: _Returns) -> set[str]:
    """Names bound to a duration a helper of the same module returned."""
    positions = returns.get(_called_name(value) or "", set())
    if not positions:
        return set()
    if -1 in positions or not isinstance(target, ast.Tuple):
        return {t.id for t in ast.walk(target) if isinstance(t, ast.Name)}
    return {
        element.id
        for i, element in enumerate(target.elts)
        if i in positions and isinstance(element, ast.Name)
    }


def _function_names(
    fn: ast.AST, returns: _Returns | None = None
) -> tuple[set[str], set[str]]:
    """Locals assigned from a clock read, and locals holding a duration."""
    clocked: set[str] = set()
    durations: set[str] = set()
    for _ in range(4):
        for n in ast.walk(fn):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                names = {
                    t.id
                    for target in targets
                    for t in ast.walk(target)
                    if isinstance(t, ast.Name)
                }
                if _is_duration(n.value, clocked, durations):
                    durations |= names
                if _reads(n.value, clocked):
                    clocked |= names
                for target in targets:
                    durations |= _returned_durations(target, n.value, returns or {})
    return clocked, durations


def _duration_returns(tree: ast.AST) -> _Returns:
    """Which functions in *tree* return a duration, and at which positions."""
    returns: _Returns = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        clocked, durations = _function_names(fn)
        for node in ast.walk(fn):
            if not isinstance(node, ast.Return) or node.value is None:
                continue
            if isinstance(node.value, ast.Tuple):
                for i, element in enumerate(node.value.elts):
                    if _is_duration(element, clocked, durations):
                        returns.setdefault(fn.name, set()).add(i)
            elif _is_duration(node.value, clocked, durations):
                returns.setdefault(fn.name, set()).add(-1)
    return returns


def _bounds_a_duration_above(
    test: ast.AST, clocked: set[str], durations: set[str]
) -> bool:
    for c in ast.walk(test):
        if not isinstance(c, ast.Compare):
            continue
        terms = [c.left, *c.comparators]
        for i, op in enumerate(c.ops):
            low, high = terms[i], terms[i + 1]
            if isinstance(op, (ast.Lt, ast.LtE)) and _is_duration(
                low, clocked, durations
            ):
                return True
            if isinstance(op, (ast.Gt, ast.GtE)) and _is_duration(
                high, clocked, durations
            ):
                return True
    return False


def _ungated_budgets(tree: ast.AST) -> list[int]:
    found: list[int] = []
    returns = _duration_returns(tree)

    def visit(node: ast.AST, gated: bool, names: tuple[set[str], set[str]]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = _function_names(node, returns)
        if not gated:
            if (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and _BUDGET.search(node.id)
            ) or (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Load)
                and _BUDGET.search(node.attr)
            ):
                found.append(node.lineno)
            if isinstance(node, ast.Assert) and _bounds_a_duration_above(
                node.test, *names
            ):
                found.append(node.lineno)
        if _is_gate(node):
            assert isinstance(node, ast.If)
            visit(node.test, gated, names)
            for child in node.body:
                visit(child, True, names)
            for child in node.orelse:
                visit(child, gated, names)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, gated, names)

    visit(tree, False, (set(), set()))
    return sorted(set(found))


def _modules() -> dict[str, ast.Module]:
    return {
        path.relative_to(ROOT).as_posix(): ast.parse(path.read_text())
        for path in sorted(TESTS.rglob("*.py"))
    }


def _gated_modules() -> set[str]:
    return {
        name
        for name, tree in _modules().items()
        if Path(name).name.startswith("test_")
        and name != "tests/test_latency_budgets.py"
        and any(_is_gate(node) for node in ast.walk(tree))
    }


def test_every_budget_is_asserted_only_under_the_gate() -> None:
    ungated = sorted(
        f"{name}:{line}"
        for name, tree in _modules().items()
        if name != "tests/test_latency_budgets.py"
        for line in _ungated_budgets(tree)
    )
    assert not ungated, (
        "a wall-clock budget is asserted outside `if latency_bounds_apply():`, so "
        f"it asserts under parallel workers, where it measures load: {ungated}. "
        "Gate it, or make it load-proof: act while the obstruction is held, or "
        "bracket a timestamp between two clock reads." + _LIMIT
    )


def _step_command(text: str) -> str:
    """The latency step's command: the line that starts it, and its continuation.

    In the workflow, the ``run:`` line and the indented lines under it; in the
    local script, the one ``step`` line naming it.
    """
    lines = text[text.rfind("\n", 0, text.index(_STEP)) + 1 :].splitlines()
    first = next(
        i
        for i, line in enumerate(lines)
        if line.lstrip().startswith("run:") or line.startswith("step ")
    )
    command = [lines[first]]
    for line in lines[first + 1 :]:
        if not line.strip() or not line.startswith(" "):
            break
        command.append(line)
    return "\n".join(command)


def test_no_budget_hides_behind_an_early_return() -> None:
    """`if not latency_bounds_apply(): return` gates what follows it unseen."""
    negated = sorted(
        f"{name}:{node.lineno}"
        for name, tree in _modules().items()
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.UnaryOp)
        and isinstance(node.test.op, ast.Not)
        and isinstance(node.test.operand, ast.Call)
        and isinstance(node.test.operand.func, ast.Name)
        and node.test.operand.func.id == "latency_bounds_apply"
    )
    assert not negated, (
        "write the gate as `if latency_bounds_apply():` around the budget, which "
        f"this guard reads; a negated gate is not: {negated}"
    )


def test_ci_runs_every_module_with_a_budget_alone() -> None:
    gated = _gated_modules()
    assert gated, "no module gates a budget; the scan is broken"
    for where in (
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "scripts/ci_local.sh",
    ):
        command = _step_command((ROOT / where).read_text())
        listed = set(_STEP_MODULES.findall(command))
        assert listed == gated, (
            f"{where}'s latency step must run exactly the modules that gate a "
            f"budget. Missing: {sorted(gated - listed)}; not gated: "
            f"{sorted(listed - gated)}. A module left out has budgets nothing "
            "asserts." + _LIMIT
        )
        assert "-p no:xdist" in command, f"{where}'s latency step must run serially"
        assert _WAIVER not in command, f"{where}'s latency step must not waive them"


_WAIVER = "ORI_TEST_WAIVE_LATENCY_BUDGETS"


def test_budgets_are_waived_only_beside_a_run_that_asserts_them() -> None:
    """A waived suite is allowed only where the same workflow runs them alone."""
    waiving = sorted(
        path.relative_to(ROOT).as_posix()
        for path in [
            *ROOT.joinpath(".github").rglob("*.yml"),
            *ROOT.joinpath("scripts").rglob("*"),
        ]
        if path.is_file() and _WAIVER in path.read_text(errors="ignore")
    )
    allowed = [".github/workflows/ci.yml", ".github/workflows/release.yml"]
    assert waiving == allowed, (
        f"{_WAIVER} appears in {waiving}; it may appear only in {allowed}, each "
        "of which also runs the latency budgets alone (checked above)."
    )


def test_the_guard_sees_each_kind_of_budget() -> None:
    tree = ast.parse(
        "def t():\n"
        "    assert x < _TRIP_BOUND_S\n"
        "    if latency_bounds_apply():\n"
        "        assert y < _TRIP_BOUND_S\n"
        "    started = time.monotonic()\n"
        "    elapsed = time.monotonic() - started\n"
        "    assert elapsed < 0.5\n"
        "    assert time.monotonic() - started < 1.0\n"
        "    assert 2.0 > elapsed\n"
        "    assert elapsed >= 0.4\n"
        "    before = time.monotonic()\n"
        "    after = time.monotonic()\n"
        "    assert before <= value <= after\n"
        "    if latency_bounds_apply():\n"
        "        assert elapsed < 0.5\n"
    )
    assert _ungated_budgets(tree) == [2, 7, 8, 9]


def test_the_guard_follows_a_duration_a_helper_returns() -> None:
    """A duration measured in one function and bounded in its caller is seen."""
    tree = ast.parse(
        "async def _helper():\n"
        "    started = time.monotonic()\n"
        "    took = time.monotonic() - started\n"
        "    return path, took, outcome\n"
        "def _whole():\n"
        "    started = time.monotonic()\n"
        "    return time.monotonic() - started\n"
        "async def t(self):\n"
        "    path, took, outcome = await self._helper()\n"
        "    assert took < 1.0\n"
        "    assert outcome is not None\n"
        "    waited = _whole()\n"
        "    assert waited < 1.0\n"
        "    if latency_bounds_apply():\n"
        "        assert took < 1.0\n"
    )
    assert _ungated_budgets(tree) == [10, 13]
