# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Context managers are annotated as generators, never as the deprecated Iterator."""

from __future__ import annotations

import ast
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_TREES = ("ori", "tests", "scripts")


def _decorator_name(node: ast.expr) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Name):
        return target.id
    return ""


def _offenders() -> list[str]:
    found: list[str] = []
    for tree_name in _TREES:
        for path in sorted((_ROOT / tree_name).rglob("*.py")):
            module = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(module):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if node.returns is None:
                    continue
                if not any(
                    _decorator_name(d).endswith("contextmanager")
                    for d in node.decorator_list
                ):
                    continue
                if "Iterator" in ast.unparse(node.returns):
                    found.append(f"{path.relative_to(_ROOT)}:{node.lineno} {node.name}")
    return found


def test_context_managers_are_not_annotated_as_iterators() -> None:
    assert _offenders() == []
