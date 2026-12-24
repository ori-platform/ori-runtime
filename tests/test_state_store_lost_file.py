# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Only the runtime's start creates the state database. Anything else that
created it would hide a lost one from the next start's reset check
(alert-delivery/v1 *Destructive reset*): reads, hooks, the signing clock, the
replay store, the CLIs, and a store that is closed."""

from __future__ import annotations

import ast
import asyncio
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from ori.security.gateway_messages import GatewayReplayCache
from ori.security.replay_ownership import ReplayStoreAccessError, own_replay_store
from ori.security.signing_clock import SigningClock
from ori.state._core import _READ_WORKERS
from ori.state.store import StateStore

_SIDECARS = ("-wal", "-shm", "-journal")


def _select_one(conn: sqlite3.Connection) -> Any:
    return conn.execute("SELECT 1").fetchone()[0]


def _lose(path: Path) -> None:
    for suffix in ("", *_SIDECARS):
        Path(f"{path}{suffix}").unlink(missing_ok=True)


@pytest.fixture
async def store(tmp_path: Path) -> Any:
    opened = StateStore(db_path=str(tmp_path / "ori.db"))
    await opened.open()
    yield opened
    await opened.close()


async def test_a_read_after_the_file_is_lost_fails_and_creates_nothing(store) -> None:
    path = Path(store._db_path)
    _lose(path)
    with pytest.raises(sqlite3.OperationalError):
        await store._run_read(_select_one)
    assert not path.exists()


async def test_a_hook_read_after_the_file_is_lost_creates_nothing(store) -> None:
    path = Path(store._db_path)
    _lose(path)
    with pytest.raises(sqlite3.OperationalError):
        store._run_hook(_select_one)
    assert not path.exists()


async def test_a_read_admitted_after_a_close_is_refused_and_builds_no_pool(
    store,
) -> None:
    assert await store._run_read(_select_one) == 1
    admission = store._read_admission
    for _ in range(_READ_WORKERS):
        await admission.acquire()
    waiting = asyncio.ensure_future(
        store._run_read(lambda _conn: threading.current_thread().name)
    )
    await asyncio.sleep(0)
    await store.close()
    for _ in range(_READ_WORKERS):
        admission.release()
    with pytest.raises(sqlite3.ProgrammingError, match="not open"):
        await waiting
    assert store._read_executor is None


async def test_a_closed_store_refuses_a_read(store) -> None:
    await store.close()
    with pytest.raises(sqlite3.ProgrammingError, match="not open"):
        await store._run_read(_select_one)
    assert store._read_executor is None


async def test_a_closed_store_refuses_a_write_and_builds_no_writer(store) -> None:
    await store.close()
    with pytest.raises(sqlite3.ProgrammingError, match="not open"):
        await store._run_write(lambda: "written")
    assert store._write_executor is None


async def test_a_closed_in_memory_store_refuses_a_read() -> None:
    store = StateStore(db_path=":memory:")
    await store.open()
    assert await store._run_read(_select_one) == 1
    await store.close()
    with pytest.raises(sqlite3.ProgrammingError, match="not open"):
        await store._run_read(_select_one)


async def test_a_store_that_must_not_create_refuses_an_absent_file(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ori.db"
    store = StateStore(db_path=str(path), create=False)
    with pytest.raises(sqlite3.OperationalError):
        await store.open()
    assert not path.exists()
    await StateStore(db_path=str(path)).open()
    reopened = StateStore(db_path=str(path), create=False)
    await reopened.open()
    await reopened.close()


async def test_a_store_that_must_not_create_refuses_an_empty_file(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ori.db"
    path.touch()
    with pytest.raises(sqlite3.OperationalError):
        await StateStore(db_path=str(path), create=False).open()
    assert path.stat().st_size == 0


async def test_no_caller_writes_into_an_emptied_database(store) -> None:
    """A write would make an empty file look present to the next start."""
    path = Path(store._db_path)
    _lose(path)
    path.touch()
    with pytest.raises(sqlite3.OperationalError):
        await store._run_read(_select_one)
    with pytest.raises(sqlite3.OperationalError):
        store._run_hook(_select_one)
    clock = SigningClock(str(path))
    try:
        assert clock._open() is None
    finally:
        clock.stop()
    cache = GatewayReplayCache(
        ttl_ms=1000, max_skew_ms=1000, db_path=str(path), stores=True
    )
    assert cache.unreadable
    cache.close()
    assert path.stat().st_size == 0


def test_the_signing_clock_never_creates_the_state_database(tmp_path: Path) -> None:
    path = tmp_path / "ori.db"
    clock = SigningClock(str(path))
    try:
        assert clock._open() is None
        assert not path.exists()
    finally:
        clock.stop()


def test_replay_ownership_never_creates_the_state_database(tmp_path: Path) -> None:
    path = tmp_path / "ori.db"
    with pytest.raises(ReplayStoreAccessError):
        lock = own_replay_store(str(path))
        if lock is not None:
            lock.close()
    assert not path.exists()


def test_a_replay_cache_never_creates_the_state_database(tmp_path: Path) -> None:
    path = tmp_path / "ori.db"
    cache = GatewayReplayCache(
        ttl_ms=1000, max_skew_ms=1000, db_path=str(path), stores=True
    )
    cache.close()
    assert not path.exists()


#: Every `sqlite3.connect` in the package, by file and function, with text its
#: function must hold that keeps it from creating the state database.
_CONNECTS = {
    # The runtime's open creates only when constructed to (`create`).
    ("ori/state/_core.py", "_open_sync"): "if self._create:",
    ("ori/state/_core.py", "_connect_read_only"): "mode = 'ro' if",
    (
        "ori/state/_migrations.py",
        "_refuse_unreceipted_history_unless_allowed",
    ): "?mode=ro'",
    ("ori/security/gateway_messages.py", "_read_earlier_floor"): "?mode=ro'",
    ("ori/utils/sqlite_utils.py", "connect_existing"): "?mode=rw'",
    # The reset database, under its staging name.
    ("ori/state/_alert_report_migrations.py", "create_reset_database"): "(staging)",
    # The evidence database, a file of its own.
    ("ori/security/evidence/store.py", "__init__"): "self._path",
    ("ori/security/evidence/store.py", "_reopen"): "self._path",
}

#: Every `O_CREAT`, and every builtin `open` that can create a file: none names
#: the state database.
_CREATES = {
    ("ori/firmware_provisioner.py", "_write_secret"),
    ("ori/installer/linux.py", "release_lifecycle_lock"),
    ("ori/installer/linux.py", "provision_runtime_config"),
    ("ori/installer/linux.py", "_rewrite_preserving_mode"),
    ("ori/installer/runtime_config.py", "restore_config"),
    ("ori/installer/linux.py", "_atomic_write"),
    ("ori/installer/evidence_secret.py", "_replace"),  # the env file's temp
    ("ori/installer/operator_identity.py", "_replace"),  # operator-uid's temp
    ("ori/installer/release_policies.py", "record_kept"),
    ("ori/security/evidence/device_key.py", "load_or_create"),
    ("ori/security/replay_ownership.py", "own_replay_store"),  # the lock file
    ("ori/runtime/_loops.py", "_watchdog_loop"),  # the watchdog device
    ("ori/config_set/_commit.py", "commit_record"),  # the set record's temp file
}

#: The one `StateStore` the package builds that may create its file.
_CREATING_STORE = ("ori/runtime/_startup_foundation.py", "_stage_store")


def _creates_by_open(node: ast.Call) -> bool:
    """A builtin `open` whose mode can create: any mode but a read."""
    if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
        return False
    mode = node.args[1] if len(node.args) > 1 else None
    for keyword in node.keywords:
        if keyword.arg == "mode":
            mode = keyword.value
    if mode is None:
        return False
    return not (
        isinstance(mode, ast.Constant) and set(str(mode.value)) <= {"r", "b", "t"}
    )


def _package_uses() -> tuple[
    dict[tuple[str, str], list[str]], set[tuple[str, str]], list[str]
]:
    root = Path(__file__).resolve().parent.parent
    connects: dict[tuple[str, str], list[str]] = {}
    creates: set[tuple[str, str]] = set()
    refused: list[str] = []
    for source in sorted((root / "ori").rglob("*.py")):
        name = source.relative_to(root).as_posix()
        tree = ast.parse(source.read_text(encoding="utf-8"))
        owner: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for inner in ast.walk(node):
                    owner[inner] = node  # the innermost function wins
        for node in ast.walk(tree):
            function = owner.get(node)
            where = (name, getattr(function, "name", "<module>"))
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith(
                "sqlite3"
            ):
                refused.append(f"{name}: from {node.module} import")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("sqlite3") and (
                        alias.asname or alias.name != "sqlite3"
                    ):
                        refused.append(f"{name}: import {alias.name} as {alias.asname}")
            if isinstance(node, ast.Attribute) and node.attr == "connect":
                if isinstance(node.value, ast.Name) and node.value.id == "sqlite3":
                    text = ast.unparse(function) if function is not None else ""
                    connects.setdefault(where, []).append(text)
                elif (
                    isinstance(node.value, ast.Attribute)
                    and node.value.attr == "dbapi2"
                ):
                    refused.append(f"{name}: sqlite3.dbapi2.connect")
            if isinstance(node, ast.Attribute) and node.attr == "touch":
                refused.append(f"{where}: Path.touch creates a file")
            if (isinstance(node, ast.Attribute) and node.attr == "O_CREAT") or (
                isinstance(node, ast.Name) and node.id == "O_CREAT"
            ):
                creates.add(where)
            if isinstance(node, ast.Call) and _creates_by_open(node):
                creates.add(where)
            callee = node.func if isinstance(node, ast.Call) else None
            if (
                (isinstance(callee, ast.Name) and callee.id == "StateStore")
                or (isinstance(callee, ast.Attribute) and callee.attr == "StateStore")
            ) and where != _CREATING_STORE:
                assert isinstance(node, ast.Call)
                keywords = {
                    k.arg: k.value.value
                    for k in node.keywords
                    if isinstance(k.value, ast.Constant)
                }
                if (
                    keywords.get("create") is not False
                    and keywords.get("read_only") is not True
                ):
                    refused.append(f"{where}: a StateStore that may create its file")
    return connects, creates, refused


def test_nothing_but_the_runtime_start_can_create_the_state_database() -> None:
    connects, creates, refused = _package_uses()
    assert refused == []
    # One connect per listed function, each still holding what keeps it from
    # creating the state database.
    assert set(connects) == set(_CONNECTS)
    for where, texts in connects.items():
        assert len(texts) == 1, where
        assert _CONNECTS[where] in texts[0], where
    assert creates == _CREATES
