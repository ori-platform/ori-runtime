# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The record has one writer, and only the runtime's start step reaches it.

Validation, the doctor, dry runs and candidate loads never advance the latch or
the generation, because nothing but `ori/config_set/start.py` names the writer,
and only the runtime's start names the start step's committing entry points.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {"ori/config_set/_commit.py", "ori/config_set/start.py"}
#: Who may call `accept_presented` or `accept_binding`: the runtime's start.
ENTRY_CALLERS = {"ori/runtime/_config_set_wiring.py"}
ENTRY_POINTS = ("accept_presented", "accept_binding")
#: The runtime's wrapper of `accept_presented`, and who may name it: the
#: module defining it and the configuration stage.
WRAPPER = ("accept_configuration",)
WRAPPER_CALLERS = {
    "ori/runtime/_config_set_wiring.py",
    "ori/runtime/_startup_foundation.py",
}
LIMIT = (
    "this scan is lexical: it sees imports, names, attributes and string "
    "constants in ori/ and scripts/, never a name built at run time"
)


def _names_an_entry_point(
    tree: ast.AST, entry_points: tuple[str, ...] = ENTRY_POINTS
) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(
            alias.name in entry_points for alias in node.names
        ):
            return True
        if isinstance(node, ast.Name | ast.Attribute):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name in entry_points:
                return True
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and any(entry in node.value for entry in entry_points)
        ):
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
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and ("commit_record" in node.value or "config_set._commit" in node.value)
        ):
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


def test_only_the_runtime_start_calls_the_committing_entry_points() -> None:
    offenders = [
        relative
        for relative, tree in _sources()
        if relative != "ori/config_set/start.py"
        and relative not in ENTRY_CALLERS
        and _names_an_entry_point(tree)
    ]
    assert offenders == [], f"{offenders} reach a committing entry point; {LIMIT}"


def test_only_the_configuration_stage_calls_the_runtime_wrapper() -> None:
    offenders = [
        relative
        for relative, tree in _sources()
        if relative not in WRAPPER_CALLERS and _names_an_entry_point(tree, WRAPPER)
    ]
    assert offenders == [], f"{offenders} reach accept_configuration; {LIMIT}"


def test_the_wrapper_scan_sees_each_spelling() -> None:
    for source in (
        "from ori.runtime._config_set_wiring import accept_configuration",
        "wiring.accept_configuration(path, admit=check)",
        "getattr(wiring, 'accept_configuration')",
    ):
        assert _names_an_entry_point(ast.parse(source), WRAPPER), source
    assert not _names_an_entry_point(ast.parse("accept_presented(d)"), WRAPPER)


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


#: Who may hand `Config.load` an already-decided document, skipping its own
#: verification of the file: only the start step, which decided it.
DECIDED_LOADERS = {"ori/config_set/start.py"}


def _passes_a_decided_document(tree: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "load"
        and any(keyword.arg == "provisioning" for keyword in node.keywords)
        for node in ast.walk(tree)
    )


def test_only_the_start_step_loads_a_decided_document() -> None:
    offenders = sorted(
        str(path.relative_to(ROOT))
        for top in ("ori", "scripts")
        for path in (ROOT / top).rglob("*.py")
        if str(path.relative_to(ROOT)) not in DECIDED_LOADERS
        and _passes_a_decided_document(ast.parse(path.read_text(encoding="utf-8")))
    )
    assert offenders == [], (
        f"only {sorted(DECIDED_LOADERS)} may pass provisioning= to a .load call, since "
        f"that skips the file's own verification: {offenders}. The limit: "
        "this sees a provisioning= keyword on an attribute call named load, never "
        "one passed through **kwargs or an alias of Config.load"
    )


def test_the_decided_document_scan_sees_the_keyword() -> None:
    assert _passes_a_decided_document(ast.parse("Config.load(p, provisioning=d)"))
    assert not _passes_a_decided_document(ast.parse("Config.load(p)"))
    assert not _passes_a_decided_document(ast.parse("Record(provisioning=d)"))
