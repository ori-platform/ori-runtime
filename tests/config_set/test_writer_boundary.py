# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The record has one writer, and only the runtime's start step reaches it.

Validation, the doctor, dry runs and candidate loads never advance the latch or
the generation, because nothing but `ori/config_set/start.py` names the writer,
and nothing yet names the start step's two committing entry points.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {"ori/config_set/_commit.py", "ori/config_set/start.py"}
#: Who may call `accept_presented` or `accept_binding`: nobody yet.
ENTRY_CALLERS: set[str] = set()
ENTRY_POINTS = ("accept_presented", "accept_binding")
LIMIT = (
    "this scan is lexical: it sees imports, names, attributes and string "
    "constants in ori/ and scripts/, never a name built at run time"
)


def _names_an_entry_point(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(
            alias.name in ENTRY_POINTS for alias in node.names
        ):
            return True
        if isinstance(node, ast.Name | ast.Attribute):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name in ENTRY_POINTS:
                return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if any(entry in node.value for entry in ENTRY_POINTS):
                return True
    return False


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


def _sources() -> list[tuple[str, ast.AST]]:
    return [
        (path.relative_to(ROOT).as_posix(), ast.parse(path.read_text("utf-8")))
        for top in ("ori", "scripts")
        for path in sorted((ROOT / top).rglob("*.py"))
    ]


def test_only_the_start_step_names_the_record_writer() -> None:
    offenders = [
        relative
        for relative, tree in _sources()
        if relative not in ALLOWED and _names_the_writer(tree)
    ]
    assert offenders == [], f"{offenders} name the record writer; {LIMIT}"


def test_nothing_calls_the_committing_entry_points_yet() -> None:
    offenders = [
        relative
        for relative, tree in _sources()
        if relative != "ori/config_set/start.py"
        and relative not in ENTRY_CALLERS
        and _names_an_entry_point(tree)
    ]
    assert offenders == [], f"{offenders} reach a committing entry point; {LIMIT}"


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


def test_the_entry_point_scan_sees_each_spelling() -> None:
    for source in (
        "from ori.config_set.start import accept_presented",
        "start.accept_binding(directory=d)",
        "getattr(start, 'accept_presented')",
    ):
        assert _names_an_entry_point(ast.parse(source)), source
