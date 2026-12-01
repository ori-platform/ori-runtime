# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A test that never yields fails named, and the run still ends.

Driven through CI's own invocation (`-n auto --dist loadgroup`) with the
repository's configuration, lowering only the ceiling. A worker killed by the
ceiling leaves the xdist controller waiting forever under `loadgroup`, so the
run is bounded here and a hang fails this test rather than the job.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

SPINNING = """
import asyncio


def test_spins():
    while True:
        pass


async def test_a_loop_that_never_yields():
    while True:
        pass


def test_after_the_spinners():
    pass
"""


def test_the_suite_sets_a_signal_ceiling(pytestconfig: pytest.Config) -> None:
    assert float(pytestconfig.getini("timeout")) > 0
    assert pytestconfig.getini("timeout_method") == "signal"


def test_a_spinning_test_fails_named_and_the_run_ends(tmp_path: Path) -> None:
    (tmp_path / "test_spinning.py").write_text(SPINNING)
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(ROOT / "pyproject.toml"),
            "--rootdir",
            str(tmp_path),
            "-p",
            "no:cacheprovider",
            "-n",
            "2",
            "--dist",
            "loadgroup",
            "-o",
            "timeout=2",
            "-q",
            str(tmp_path / "test_spinning.py"),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=tmp_path,
    )
    out = run.stdout + run.stderr
    assert run.returncode == 1, out
    assert "FAILED test_spinning.py::test_spins" in out, out
    assert "FAILED test_spinning.py::test_a_loop_that_never_yields" in out, out
    assert "Timeout" in out, out
    assert "2 failed, 1 passed" in out, out
