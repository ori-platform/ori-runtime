# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The record has one writer, and only the runtime's start step reaches it.

Validation, the doctor, dry runs and candidate loads never advance the latch or
the generation, because nothing but `ori/config_set/start.py` names the writer.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {"ori/config_set/_commit.py", "ori/config_set/start.py"}


def _names_the_writer(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.module.endswith("config_set._commit"):
                return True
            if node.module.endswith("config_set") and any(
                alias.name == "_commit" for alias in node.names
            ):
                return True
        if isinstance(node, ast.Import) and any(
            alias.name.endswith("config_set._commit") for alias in node.names
        ):
            return True
        if isinstance(node, ast.Name | ast.Attribute):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name == "commit_record":
                return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if "commit_record" in node.value or "config_set._commit" in node.value:
                return True
    return False


def test_only_the_start_step_names_the_record_writer() -> None:
    offenders = []
    for top in ("ori", "scripts"):
        for path in sorted((ROOT / top).rglob("*.py")):
            relative = path.relative_to(ROOT).as_posix()
            if relative in ALLOWED:
                continue
            if _names_the_writer(ast.parse(path.read_text(encoding="utf-8"))):
                offenders.append(relative)
    assert offenders == []


def test_the_scan_sees_each_spelling() -> None:
    for source in (
        "from ori.config_set._commit import commit_record",
        "from ori.config_set import _commit",
        "import ori.config_set._commit as c",
        "x.commit_record(lock, r)",
        "getattr(module, 'commit_record')",
        "importlib.import_module('ori.config_set._commit')",
    ):
        assert _names_the_writer(ast.parse(source)), source
