# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Which checks a change reaches, held as a test rather than a belief.

Every heavy step in CI is gated on a changed-paths decision so that a change
outside the runtime's blast radius does not spend the matrix. Each pattern is
a judgement about that radius, and the cost of a wrong one is a check that
silently skips what it should have run. These tests pin the wiring: the
decision precedes every gated step, no step is ungated by accident, the paths
that must reach a job do, the documents a test reads run the docs step, and
the decision's own shell logic behaves on a real repository.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
ACTION = ROOT / ".github" / "actions" / "changed-paths" / "action.yml"
SCOPE_ACTION = "./.github/actions/changed-paths"
GATE = "steps.scope.outputs.run"

#: Steps that run for every change, by job: the ones the gated steps need, and
#: the ones that are cheap and about the change itself rather than the code.
ALWAYS: dict[str, set[str]] = {
    "test": {
        "Harden runner",
        "Checkout",
        "Decide whether this change reaches the runtime's checks",
        "Decide whether this change touches a document",
        "Set up Python ${{ matrix.python-version }}",
        "Show pip version",
        "Install hash-locked dependencies",
        "Pre-commit (lint + format + hygiene)",
        "Guard Capability Matrix Updated",
    },
    "mobile-payload": {
        "Harden runner",
        "Checkout",
        "Decide whether this change reaches the payload",
    },
}
DOCS_STEP = "Run the tests that read documents"

#: One changed path, and every job whose checks it must reach.
SCENARIOS: list[tuple[str, set[str] | str]] = [
    ("ori/state/store.py", {"test"}),
    ("tests/test_store.py", {"test"}),
    ("skills/energy-anomaly-detector/skill.yaml", {"test"}),
    ("scripts/pyright_ratchet.py", {"test"}),
    ("packaging/systemd/ori-runtime.service.in", {"test"}),
    ("requirements/runtime.txt", {"test"}),
    ("requirements/dev.txt", {"test"}),
    ("pyproject.toml", {"test"}),
    ("pyright-baseline.json", {"test"}),
    ("ruff-baseline.json", {"test"}),
    (".pre-commit-config.yaml", {"test"}),
    # It decides the bytes a checkout holds, which the byte-comparison tests read.
    (".gitattributes", {"test"}),
    (".python-version", {"test"}),
    ("ori.yaml.example", {"test"}),
    ("ori.yaml.phone.victron.example", {"test"}),
    # The payload's Rust tree, and the Python tests that read it.
    ("mobile/ori-runtime-mobile/src/lib.rs", {"test", "mobile-payload"}),
    # A workflow change reaches the supply-chain guard, which lives in the test job.
    (".github/workflows/release.yml", {"test"}),
    (".github/dependabot.yml", {"test"}),
    # A change to CI itself, or to the decision, reaches every job.
    (".github/workflows/ci.yml", "ALL"),
    (".github/actions/changed-paths/action.yml", "ALL"),
    # The local mirror of the workflow reaches every job, as the workflow does.
    ("scripts/ci_local.sh", "ALL"),
    # Documents reach the docs step and nothing else.
    ("docs/COMMISSIONING.md", set()),
    ("docs/releases/v2.5.0.md", set()),
    ("README.md", set()),
    ("CLAUDE.md", set()),
]

#: Top-level entries that reach no job and are not documents: nothing reads them.
OUTSIDE_EVERY_JOB = {".env.example", ".gitignore", "LICENSE"}

_DOCUMENT = re.compile(
    r"^(?:docs/[^\s]+|(?:AGENTS|CLAUDE|CONTRIBUTING|DECISIONS|PRINCIPLES|README|SECURITY)\.md)$"
)


def _workflow() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))


def _steps(job: str) -> list[dict]:
    return _workflow()["jobs"][job]["steps"]


def _pattern(job: str, step_id: str) -> str:
    for step in _steps(job):
        if step.get("id") == step_id:
            assert step.get("uses") == SCOPE_ACTION, (
                f"{job}: step {step_id} is not the decision"
            )
            return step["with"]["pattern"]
    raise AssertionError(f"{job}: no step with id {step_id}")


@pytest.mark.parametrize("job", sorted(ALWAYS))
def test_the_decision_precedes_every_gated_step_and_nothing_is_ungated(
    job: str,
) -> None:
    """A step added after the decision is gated, or it is declared as always-on."""
    steps = _steps(job)
    names = [step.get("name", "") for step in steps]
    decision = next(i for i, step in enumerate(steps) if step.get("id") == "scope")
    unknown_always = ALWAYS[job] - set(names)
    assert not unknown_always, (
        f"{job}: ALWAYS names steps that do not exist: {unknown_always}"
    )
    offenders: list[str] = []
    for i, step in enumerate(steps):
        name = step.get("name", "")
        if name in ALWAYS[job] or name == DOCS_STEP:
            continue
        condition = str(step.get("if", ""))
        if i < decision:
            offenders.append(f"{name!r} runs before the decision")
        elif f"{GATE} == 'true'" not in condition:
            offenders.append(f"{name!r} is not gated on {GATE}")
    assert not offenders, (
        f"{job}: {offenders}. Gate the step on the decision, or add it to ALWAYS with "
        "the reason it must run for every change."
    )


def test_the_docs_step_runs_only_when_documents_changed_and_nothing_else_did() -> None:
    step = next(s for s in _steps("test") if s.get("name") == DOCS_STEP)
    assert step["if"] == f"{GATE} != 'true' && steps.docs.outputs.run == 'true'"


def test_every_scenario_reaches_exactly_the_jobs_it_must() -> None:
    patterns = {job: _pattern(job, "scope") for job in ALWAYS}
    failures: list[str] = []
    for path, expected in SCENARIOS:
        want = set(patterns) if expected == "ALL" else set(expected)
        got = {job for job, pattern in patterns.items() if re.search(pattern, path)}
        for job in sorted(want - got):
            failures.append(
                f"{path!r} must reach {job!r} and its pattern does not match"
            )
        for job in sorted(got - want):
            failures.append(
                f"{path!r} reaches {job!r}, which the scenario does not expect"
            )
    assert not failures, failures


def test_every_top_level_entry_is_placed() -> None:
    """A new top-level tree reaches some job, or is a document, or is declared outside."""
    entries = subprocess.run(
        ["git", "ls-tree", "--name-only", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert entries, "git ls-tree returned nothing; the scan would pass vacuously"
    code = _pattern("test", "scope")
    docs = _pattern("test", "docs")
    unplaced = sorted(
        entry
        for entry in entries
        if not re.search(code, entry + "/")
        and not re.search(code, entry)
        and not re.search(docs, entry + "/")
        and not re.search(docs, entry)
        and entry not in OUTSIDE_EVERY_JOB
    )
    assert not unplaced, (
        f"top-level entries no decision places: {unplaced}. Add each to the test job's "
        "pattern, the docs pattern, or OUTSIDE_EVERY_JOB with the reason nothing reads it."
    )


def _tests_that_read_documents() -> set[str]:
    """Test modules holding a document path as a string the code uses, not as prose."""
    found: set[str] = set()
    for path in sorted((ROOT / "tests").rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = {
            id(node.value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docstrings
                and _DOCUMENT.match(node.value)
            ):
                found.add(path.relative_to(ROOT).as_posix())
                break
    return found


def test_the_docs_step_runs_every_test_that_reads_a_document() -> None:
    step = next(s for s in _steps("test") if s.get("name") == DOCS_STEP)
    listed = set(re.findall(r"tests/[\w/]+\.py", step["run"]))
    reading = _tests_that_read_documents()
    assert reading, "no test reads a document; the derivation is broken"
    assert listed == reading, (
        f"the docs step lists {sorted(listed)} but the tests that hold a document path "
        f"are {sorted(reading)}. A test that reads a document must run when only "
        "documents change."
    )


# ─── The decision's own logic, on a real repository ─────────────────────────


def _decision_script() -> str:
    action = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    (step,) = action["runs"]["steps"]
    return step["run"]


def _repo(tmp_path: Path) -> tuple[Path, str, str]:
    """A repository with two commits: docs and code, then docs only."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(repo)]
    subprocess.run(git + ["init", "-q", "-b", "main"], check=True)
    (repo / "docs").mkdir()
    (repo / "docs" / "a.md").write_text("one\n")
    (repo / "ori").mkdir()
    (repo / "ori" / "x.py").write_text("x = 1\n")
    subprocess.run(git + ["add", "."], check=True)
    subprocess.run(git + ["commit", "-q", "-m", "base"], check=True)
    base = subprocess.run(
        git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    (repo / "docs" / "a.md").write_text("two\n")
    subprocess.run(git + ["commit", "-q", "-am", "docs"], check=True)
    head = subprocess.run(
        git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    # The action fetches the base from `origin`; here the repository is its own origin.
    subprocess.run(git + ["remote", "add", "origin", str(repo)], check=True)
    return repo, base, head


def _decide(repo: Path, tmp_path: Path, **env: str) -> tuple[str, str]:
    out = tmp_path / "output"
    out.write_text("")
    proc = subprocess.run(
        ["bash", "-c", _decision_script()],
        cwd=repo,
        env={**os.environ, "GITHUB_OUTPUT": str(out), "REASON": "testing", **env},
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    value = dict(line.split("=", 1) for line in out.read_text().splitlines())["run"]
    return value, proc.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="the decision runs under bash")
def test_the_decision_leaves_a_full_clone_able_to_find_a_merge_base(
    tmp_path: Path,
) -> None:
    """A depth-1 fetch of a base the clone already holds marks it shallow, and the
    capability-matrix guard then finds no merge base for a branch behind it."""
    upstream, _, _ = _repo(tmp_path)
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(upstream)]
    (upstream / "ori" / "x.py").write_text("x = 2\n")
    subprocess.run(git + ["commit", "-q", "-am", "main moves on"], check=True)
    base = subprocess.run(
        git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--no-local", str(upstream), str(clone)], check=True
    )
    branch = subprocess.run(
        ["git", "-C", str(clone), "rev-parse", "HEAD~1"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    subprocess.run(["git", "-C", str(clone), "checkout", "-q", branch], check=True)

    _decide(
        clone, tmp_path, EVENT_NAME="pull_request", PR_BASE_SHA=base, PATTERN="^ori/"
    )

    assert not (clone / ".git" / "shallow").exists()
    merge_base = subprocess.run(
        ["git", "-C", str(clone), "merge-base", base, branch],
        capture_output=True,
        text=True,
    )
    assert merge_base.returncode == 0 and merge_base.stdout.strip() == branch


@pytest.mark.skipif(sys.platform == "win32", reason="the decision runs under bash")
def test_the_decision_skips_a_job_whose_paths_did_not_change(tmp_path: Path) -> None:
    repo, base, _ = _repo(tmp_path)
    run, log = _decide(
        repo, tmp_path, EVENT_NAME="pull_request", PR_BASE_SHA=base, PATTERN="^ori/"
    )
    assert run == "false", log
    run, log = _decide(
        repo, tmp_path, EVENT_NAME="pull_request", PR_BASE_SHA=base, PATTERN="^docs/"
    )
    assert run == "true", log
    run, log = _decide(
        repo, tmp_path, EVENT_NAME="push", PUSH_BEFORE_SHA=base, PATTERN="^ori/"
    )
    assert run == "false", log
    run, log = _decide(
        repo,
        tmp_path,
        EVENT_NAME="merge_group",
        MERGE_GROUP_BASE_SHA=base,
        PATTERN="^ori/",
    )
    assert run == "false", log
    run, log = _decide(
        repo,
        tmp_path,
        EVENT_NAME="merge_group",
        MERGE_GROUP_BASE_SHA=base,
        PATTERN="^docs/",
    )
    assert run == "true", log


@pytest.mark.skipif(sys.platform == "win32", reason="the decision runs under bash")
@pytest.mark.parametrize(
    "env",
    [
        {"EVENT_NAME": "workflow_dispatch"},
        {"EVENT_NAME": "push", "PUSH_BEFORE_SHA": "0" * 40},
        {"EVENT_NAME": "pull_request", "PR_BASE_SHA": "f" * 40},
        {"EVENT_NAME": "merge_group"},
    ],
    ids=["no-base-event", "first-push", "unreachable-base", "queue-without-base"],
)
def test_the_decision_fails_open_without_a_usable_base(
    tmp_path: Path, env: dict[str, str]
) -> None:
    repo, _, _ = _repo(tmp_path)
    run, log = _decide(repo, tmp_path, PATTERN="^ori/", **env)
    assert run == "true", log


SUITE_ON_PULL_REQUEST = (
    "(github.event_name != 'pull_request' || matrix.python-version == '3.13')"
)


def test_a_pull_request_runs_the_suite_on_one_interpreter_and_main_on_all() -> None:
    """The suite and its broker run on 3.13 for a pull request; nothing else is held."""
    steps = {step.get("name", ""): str(step.get("if", "")) for step in _steps("test")}
    suite = [
        name for name, condition in steps.items() if SUITE_ON_PULL_REQUEST in condition
    ]
    assert "Run tests" in suite
    assert all("broker" in name.lower() or name == "Run tests" for name in suite), suite
    assert sorted(_suite_shards()) == ["3.11", "3.12", "3.13"]


def _suite_shards() -> dict[str, list[tuple[int, int]]]:
    """(shard, shards) of each test entry, by interpreter."""
    matrix = _workflow()["jobs"]["test"]["strategy"]["matrix"]
    # Any key beside `include` would multiply the entries listed there.
    assert list(matrix) == ["include"], matrix
    by_version: dict[str, list[tuple[int, int]]] = {}
    for entry in matrix["include"]:
        if entry["role"] == "tests":
            by_version.setdefault(entry["python-version"], []).append(
                (entry["shard"], entry["shards"])
            )
    return by_version


def test_each_interpreters_shards_cover_its_whole_suite() -> None:
    """A shard entry missing, repeated or miscounted would leave tests unrun."""
    for version, shards in _suite_shards().items():
        count = len(shards)
        assert sorted(shards) == [(k, count) for k in range(1, count + 1)], (
            f"Python {version}'s test entries must be shards 1 to N of N: {shards}"
        )
    run = next(step for step in _steps("test") if step.get("name") == "Run tests")
    assert run["env"]["SHARD"] == "${{ matrix.shard }}/${{ matrix.shards }}"
    assert '--ori-shard="${SHARD}"' in run["run"]


def test_every_role_a_step_names_has_an_entry_and_every_entry_runs_one() -> None:
    """A role misspelt on either side would skip its steps and read as green."""
    entries = _workflow()["jobs"]["test"]["strategy"]["matrix"]["include"]
    declared = {entry["role"] for entry in entries}
    named = {
        role
        for step in _steps("test")
        for role in re.findall(r"matrix\.role == '([^']*)'", str(step.get("if", "")))
    }
    assert named == declared, (
        f"roles only in steps: {sorted(named - declared)}; "
        f"roles no step runs: {sorted(declared - named)}"
    )
    assert re.findall(r"matrix\.role != ", CI.read_text(encoding="utf-8")) == []


#: The only shapes a test-job condition naming the matrix may take, whole. A
#: step runs on every shard only as part of the suite, its broker or its
#: coverage upload; anything else outside the suite runs on the first shard or
#: the last, and the 3.12-only work on its own role's entry.
MATRIX_CONDITIONS = [
    rf"{GATE} == 'true' && matrix\.role == '(checks|phone|latency)'",
    rf"{GATE} == 'true' && matrix\.role == 'tests' && matrix\.shard == 1",
    rf"{GATE} == 'true' && matrix\.role == 'tests' && "
    + re.escape(SUITE_ON_PULL_REQUEST)
    + r"( && steps\.broker-cache\.outputs\.cache-hit != 'true')?",
    rf"{GATE} == 'true' && matrix\.python-version == '3\.13'",
    rf"{GATE} == 'true' && matrix\.role == 'tests' && matrix\.shard == matrix\.shards",
]


#: Every name a test-job condition may use. Any other spelling, `matrix['role']`
#: or a function over the matrix, would pass the shapes below unread.
CONDITION_NAMES = {
    "github.event_name",
    "matrix.python-version",
    "matrix.role",
    "matrix.shard",
    "matrix.shards",
    "steps.broker-cache.outputs.cache-hit",
    "steps.docs.outputs.run",
    "steps.scope.outputs.run",
}
#: The steps with a condition that runs them on every entry, by design.
EVERY_ENTRY = {
    "Guard supply-chain invariants",
    "Type check runtime contract boundaries",
    "Type check the whole package",
    "Guard Capability Matrix Updated",
    DOCS_STEP,
}


def test_every_condition_uses_only_the_names_the_guards_read() -> None:
    for step in _steps("test"):
        condition = str(step.get("if", ""))
        bare = re.sub(r"'[^']*'", "''", condition)
        names = set(re.findall(r"[A-Za-z_][\w.\-]*", bare))
        assert names <= CONDITION_NAMES, (
            f"{step.get('name')!r} uses {sorted(names - CONDITION_NAMES)}: "
            "spell a condition with the names in CONDITION_NAMES"
        )
        assert re.fullmatch(r"[\w.\-' ()=!&|]*", condition), (
            f"{step.get('name')!r}: {condition}"
        )


def test_a_condition_without_the_matrix_is_meant_for_every_entry() -> None:
    everywhere = {
        step["name"]
        for step in _steps("test")
        if "if" in step and "matrix." not in str(step["if"])
    }
    assert everywhere == EVERY_ENTRY, (
        f"runs on every entry unlisted: {sorted(everywhere - EVERY_ENTRY)}; "
        f"listed but gated: {sorted(EVERY_ENTRY - everywhere)}"
    )
    assert not [s for s in _steps("test") if "continue-on-error" in s]


def test_every_matrix_condition_has_an_allowed_shape() -> None:
    """Read whole, so `|| true` or a dropped role cannot pass as a shard gate."""
    odd = [
        f"{step.get('name')!r}: {step['if']}"
        for step in _steps("test")
        if "matrix." in str(step.get("if", ""))
        and not any(
            re.fullmatch(shape, str(step["if"]).strip()) for shape in MATRIX_CONDITIONS
        )
    ]
    assert not odd, f"conditions of no allowed shape: {odd}"
    per_shard = [
        step["name"]
        for step in _steps("test")
        if re.fullmatch(MATRIX_CONDITIONS[3], str(step.get("if", "")).strip())
    ]
    assert per_shard == ["Upload coverage report"], per_shard


def test_the_one_process_suite_reaches_what_the_test_job_reaches() -> None:
    """It is the release's run of the same suite, so it skips exactly when the suite does."""
    job = _workflow()["jobs"]["serial-suite"]
    assert _pattern("serial-suite", "scope") == _pattern("test", "scope")
    assert job["if"] == "github.event_name != 'pull_request'"
    ungated = [
        step["name"]
        for step in job["steps"]
        if step.get("id") != "scope"
        and step["name"] not in {"Harden runner", "Checkout"}
        and step.get("if") != f"{GATE} == 'true'"
    ]
    assert not ungated, ungated
    names = [step["name"] for step in job["steps"]]
    scope_at = next(i for i, s in enumerate(job["steps"]) if s.get("id") == "scope")
    assert all(
        step.get("if") != f"{GATE} == 'true'" for step in job["steps"][:scope_at]
    ), names
    release = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    )["jobs"]["test"]
    assert job["runs-on"] == release["runs-on"]
    assert (
        job["strategy"]["matrix"]["python-version"]
        == (release["strategy"]["matrix"]["python-version"])
    )
    assert "env" not in job

    def step(steps: list[dict], name: str) -> dict:
        return next(s for s in steps if s.get("name") == name)

    run = step(job["steps"], "Run the suite as the release does")
    assert run["run"] == step(release["steps"], "Run test suite")["run"]
    assert "env" not in run
    install = step(job["steps"], "Install hash-locked dependencies")
    assert install["run"] == step(release["steps"], "Install dependencies")["run"]
