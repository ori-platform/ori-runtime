# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The ratchet that holds the stricter ruff rules to a committed list of violations.

Driven as a module with ruff's output stubbed, as tests/test_pyright_ratchet.py
drives its ratchet: a test that ran ruff over the tree would fail whenever the
tree's real counts moved, which is what the baseline exists to record.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest
import yaml

from scripts import ruff_ratchet

REPO_ROOT = Path(__file__).resolve().parents[1]
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _violation(path: str = "ori/x.py", code: str = "ANN401") -> dict:
    return {"filename": str(REPO_ROOT / path), "code": code}


def _fixed(monkeypatch: pytest.MonkeyPatch, violations: list[dict]) -> None:
    monkeypatch.setattr(ruff_ratchet, "run_ruff", lambda: violations)


def _baseline(tmp_path: Path, files: dict[str, dict[str, int]]) -> Path:
    target = tmp_path / "ruff-baseline.json"
    target.write_text(json.dumps({"rules": list(ruff_ratchet.RULES), "files": files}))
    return target


def test_violations_are_counted_per_file_and_rule() -> None:
    counted = ruff_ratchet.count(
        [
            _violation("ori/a.py", "ANN401"),
            _violation("ori/a.py", "ANN401"),
            _violation("ori/a.py", "SIM102"),
            _violation("tests/b.py", "RET504"),
        ]
    )
    assert counted == {
        "ori/a.py": {"ANN401": 2, "SIM102": 1},
        "tests/b.py": {"RET504": 1},
    }


def test_an_unchanged_tree_passes(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    target = _baseline(tmp_path, {"ori/x.py": {"ANN401": 2}})
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", target)
    _fixed(monkeypatch, [_violation(), _violation()])

    assert ruff_ratchet.main([]) == 0


@pytest.mark.parametrize(
    "violations",
    [
        [_violation(), _violation(), _violation()],  # more of a recorded rule
        [_violation(), _violation(), _violation(code="SIM102")],  # a new rule
        [_violation(), _violation(), _violation("ori/new.py")],  # a new file
    ],
)
def test_a_rise_fails_and_names_where(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
    violations: list[dict],
) -> None:
    """A rise in one file is never absorbed by a fall in another."""
    target = _baseline(tmp_path, {"ori/x.py": {"ANN401": 2}})
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", target)
    _fixed(monkeypatch, violations)

    assert ruff_ratchet.main([]) == 1
    assert "rose" in capsys.readouterr().err


def test_a_rise_in_one_file_is_not_paid_for_by_a_fall_in_another(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    target = _baseline(tmp_path, {"ori/x.py": {"ANN401": 2}, "ori/y.py": {"ANN401": 1}})
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", target)
    _fixed(monkeypatch, [_violation(), _violation(), _violation()])

    assert ruff_ratchet.main([]) == 1


def test_a_fall_fails_until_recorded(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Room a fix made is recorded at once, so it cannot be spent later."""
    target = _baseline(tmp_path, {"ori/x.py": {"ANN401": 2}})
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", target)
    _fixed(monkeypatch, [_violation()])

    assert ruff_ratchet.main([]) == 1
    assert "--update" in capsys.readouterr().err
    assert ruff_ratchet.main(["--update"]) == 0
    assert json.loads(target.read_text())["files"] == {"ori/x.py": {"ANN401": 1}}
    assert ruff_ratchet.main([]) == 0


def test_update_refuses_to_record_a_rise(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """The printed fix for a fall must not be a way to bank a rise beside it."""
    target = _baseline(tmp_path, {"ori/x.py": {"ANN401": 2}, "ori/y.py": {"SIM102": 1}})
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", target)
    _fixed(monkeypatch, [_violation(), _violation(), _violation()])

    assert ruff_ratchet.main(["--update"]) == 1
    assert json.loads(target.read_text())["files"]["ori/x.py"] == {"ANN401": 2}
    assert ruff_ratchet.main(["--update", "--allow-raise"]) == 0
    assert json.loads(target.read_text())["files"] == {"ori/x.py": {"ANN401": 3}}


def test_a_baseline_for_other_rules_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    target = tmp_path / "ruff-baseline.json"
    target.write_text(json.dumps({"rules": ["ANN401"], "files": {}}))
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", target)
    _fixed(monkeypatch, [])

    with pytest.raises(SystemExit) as refused:
        ruff_ratchet.main([])
    assert refused.value.code == 2


def test_a_missing_baseline_is_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    monkeypatch.setattr(ruff_ratchet, "BASELINE_PATH", tmp_path / "absent.json")
    _fixed(monkeypatch, [])

    with pytest.raises(SystemExit) as refused:
        ruff_ratchet.main([])
    assert refused.value.code == 2


def test_the_committed_baseline_is_for_these_rules() -> None:
    baseline = json.loads((REPO_ROOT / "ruff-baseline.json").read_text())
    assert baseline["rules"] == list(ruff_ratchet.RULES)
    assert baseline["total"] == sum(
        sum(rules.values()) for rules in baseline["files"].values()
    )


def test_no_ratcheted_rule_is_also_selected_outright() -> None:
    """A rule in both places would fail every file the ratchet holds as it stands."""
    lint = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["tool"]["ruff"][
        "lint"
    ]
    selected = set(lint.get("select", []))
    for rule in ruff_ratchet.RULES:
        assert not any(rule.startswith(s) or s.startswith(rule) for s in selected), rule


def test_ci_runs_the_ratchet() -> None:
    workflow = yaml.safe_load(CI.read_text())
    runs = [
        str(step.get("run", "")).strip()
        for job in workflow["jobs"].values()
        for step in job.get("steps") or []
        if str(step.get("if", "")).strip().lower() not in {"false", "${{ false }}"}
    ]
    assert "python scripts/ruff_ratchet.py" in runs
