# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""alert-delivery/v1 *Destructive reset*: a state database created at a start
while the evidence key already existed signs no alert report under any key,
through every later restart, until the re-commission act clears it."""

from __future__ import annotations

import asyncio
import itertools
import os
import secrets
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.config import Config
from ori.gateway.alert_delivery_publisher import AlertReportSigning
from ori.runtime import OriRuntime
from ori.runtime._startup_foundation import _store_reset_under_existing_key
from ori.security.alert_delivery_record import report_month
from ori.security.evidence.authority_keys import ReleaseAuthorityKeys
from ori.startup_stages import STARTUP_STAGES
from ori.state import _alert_report_migrations, _alert_reports
from ori.state.store import StateStore
from tests.package_layout import patch_runtime
from tests.test_runtime import (
    _patch_external,
    _stop_and_join,
    _treat_scratch_skills_as_packaged,
    _until_started,
    minimal_config,  # noqa: F401  (a fixture)
)

_ALERT_TABLES = (
    "alert_report_reset",
    "alert_report_counters",
    "alert_report_queue",
    "alert_withheld_tallies",
    "alert_observations",
    "alert_attempts",
)


@pytest.fixture
def config(minimal_config, monkeypatch, tmp_path) -> Config:  # noqa: F811
    _patch_external(monkeypatch)
    _treat_scratch_skills_as_packaged(monkeypatch)
    monkeypatch.setenv("ORI_EVIDENCE_DEVICE_SECRET", "install-secret-for-test")
    loaded = Config.load(str(minimal_config))
    loaded.device.deployment_profile = "development"
    loaded.reasoning.default_tier = "rule"
    loaded.evidence.enabled = True
    loaded.evidence.db_path = str(tmp_path / "evidence.db")
    loaded.evidence.key_path = str(tmp_path / "evidence.key")
    monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: loaded)
    patch_runtime(
        monkeypatch, "_load_authority_keys", lambda: ReleaseAuthorityKeys(keys={})
    )
    loaded.config_path = str(minimal_config)  # type: ignore[attr-defined]
    return loaded


async def _a_start(config: Config, *, sign: bool = True) -> dict[str, Any]:
    """Start the runtime, record one observation and one withheld notice
    under the loaded key, try to sign them unless *sign* is False, and stop."""
    runtime = OriRuntime(config_path=config.config_path)  # type: ignore[attr-defined]
    task = asyncio.ensure_future(runtime.start())
    try:
        await _until_started(runtime)
        store: StateStore = runtime._state_store  # type: ignore[assignment]
        attestor = runtime._evidence_attestor
        assert attestor is not None
        clock = itertools.count(1_787_000_000_000)
        signing = AlertReportSigning(
            store,
            device_id=config.device.id,
            signer=attestor,
            issue_time=lambda: next(clock),
        )
        key = signing.key_identity()
        assert key is not None
        attempt = secrets.token_hex(16)
        seq = await store.record_alert_attempt(
            delivery_attempt_id=attempt,
            alert_id="row",
            report_alert_id="c" * 32,
            notice="tier_d",
            alert_class=None,
            channel="sms",
            attempted_at_ms=5,
            key_identity=key,
        )
        assert await store.record_alert_observation(
            attempt, outcome="accepted", detail=None
        )
        await store.count_withheld_notice(
            key_identity=key,
            channel="sms",
            alert_class=None,
            reason="capped",
            month=report_month(1_787_000_000_000),
        )
        signed = await signing.sign_pending() if sign else 0

        def flag(conn: Any) -> bool:
            return bool(
                conn.execute("SELECT COUNT(*) FROM alert_report_reset").fetchone()[0]
            )

        return {
            "key": key,
            "attempt_seq": seq,
            "signed": signed,
            "held": len(await store.signed_alert_reports(4096)),
            "flag": await store._run_read(flag),
            "counters": await store.alert_report_counters(),
        }
    finally:
        await _stop_and_join(runtime, task)


_SIDECARS = ("-journal", "-wal", "-shm")


def _remove_database(config: Config) -> None:
    for suffix in ("", *_SIDECARS):
        Path(config.database_path + suffix).unlink(missing_ok=True)


def _leave_wal(path: str) -> None:
    """Switch the database at *path* out of WAL mode.

    A read the stopped runtime queued before closing may still hold a
    connection (`StateStore.close` waits for no read), and the busy timeout
    does not cover leaving WAL. Retry until a fresh connection, as the
    writer's will be, reads the mode as `delete`, or a bounded deadline
    passes: a writer left in WAL leaves no `-journal` to read.
    """
    deadline = time.monotonic() + 10
    while True:
        locked: sqlite3.OperationalError | None = None
        try:
            for statement in ("PRAGMA journal_mode=DELETE", "PRAGMA journal_mode"):
                conn = sqlite3.connect(path, isolation_level=None, timeout=1)
                try:
                    (mode,) = conn.execute(statement).fetchone()
                finally:
                    conn.close()
            if str(mode).lower() == "delete":
                return
        except sqlite3.OperationalError as error:
            if "locked" not in str(error):
                raise
            locked = error
        if time.monotonic() >= deadline:
            raise AssertionError(f"{path} did not leave WAL in time") from locked
        time.sleep(0.05)


def _sidecar_holding_the_whole_database(path: str, suffix: str) -> bytes:
    """The *suffix* sidecar a writer stopped mid-transaction leaves beside
    the database at *path*, holding every one of its pages."""
    if suffix == "-journal":
        # A hot journal from a writer that died before committing: secure
        # delete journals every page it frees, and with synchronous off the
        # header lets the journal's whole length replay.
        _leave_wal(path)
        writer = (
            "import os, sqlite3, sys\n"
            "c = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
            "c.execute('PRAGMA secure_delete=ON')\n"
            "c.execute('PRAGMA synchronous=OFF')\n"
            "c.execute('BEGIN IMMEDIATE')\n"
            "for (t,) in c.execute(\"SELECT name FROM sqlite_master WHERE type='table'"
            " AND name NOT LIKE 'sqlite_%'\").fetchall():\n"
            "    c.execute(f'DROP TABLE \"{t}\"')\n"
            "os._exit(0)\n"
        )
        subprocess.run([sys.executable, "-c", writer, path], check=True)
        return Path(path + suffix).read_bytes()
    conn = sqlite3.connect(path, isolation_level=None, timeout=30)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("VACUUM")
        return Path(path + suffix).read_bytes()
    finally:
        conn.close()


async def test_a_fresh_install_is_no_reset_and_signs(config):
    assert not Path(config.evidence.key_path).exists()
    first = await _a_start(config)
    assert first["flag"] is False
    assert first["signed"] == 2
    assert first["counters"] == {}


async def test_a_database_lost_under_an_existing_key_signs_nothing_through_restarts(
    config,
):
    before = await _a_start(config)
    assert before["signed"] == 2
    _remove_database(config)

    reset = await _a_start(config)
    # The lost store hands out its sequence again, under the same key.
    assert reset["attempt_seq"] == before["attempt_seq"] == 1
    assert reset["key"] == before["key"]
    assert reset["flag"] is True
    assert reset["signed"] == 0
    assert reset["held"] == 0
    counters = reset["counters"]
    assert counters[_alert_reports.UNREPORTED_OBSERVATIONS] == 1
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 1

    again = await _a_start(config)
    assert again["flag"] is True
    assert again["signed"] == 0
    assert again["held"] == 0
    assert again["counters"][_alert_reports.UNREPORTED_OBSERVATIONS] == 2
    assert again["counters"][_alert_reports.UNREPORTED_WITHHOLDINGS] == 2


async def test_an_empty_database_under_an_existing_key_is_a_reset(config):
    """An empty file holds no state: it is the database lost, not kept."""
    before = await _a_start(config)
    _remove_database(config)
    Path(config.database_path).touch()

    reset = await _a_start(config)
    assert reset["key"] == before["key"]
    assert (reset["flag"], reset["signed"], reset["held"]) == (True, 0, 0)


async def test_a_database_migrated_from_before_the_alert_tables_is_no_reset(config):
    await _a_start(config)

    def to_pre_alert_schema(path: str) -> None:
        conn = sqlite3.connect(path)
        for table in _ALERT_TABLES:
            conn.execute(f"DROP TABLE IF EXISTS {table}")
        conn.execute("ALTER TABLE alert_outbox DROP COLUMN report_alert_id")
        conn.execute("ALTER TABLE alert_outbox DROP COLUMN alert_class")
        conn.commit()
        conn.close()

    to_pre_alert_schema(config.database_path)
    upgraded = await _a_start(config)
    assert upgraded["flag"] is False
    assert upgraded["signed"] == 2


@pytest.mark.parametrize("suffix", _SIDECARS)
async def test_a_sidecar_left_by_the_lost_database_never_restores_it(config, suffix):
    """SQLite replays a WAL or a hot journal it finds beside a database, so
    one the lost database left behind must not restore it over the reset."""
    before = await _a_start(config)
    retained = _sidecar_holding_the_whole_database(config.database_path, suffix)
    _remove_database(config)
    Path(config.database_path + suffix).write_bytes(retained)

    reset = await _a_start(config)
    assert reset["key"] == before["key"]
    assert (reset["flag"], reset["signed"], reset["held"]) == (True, 0, 0)
    again = await _a_start(config)
    assert (again["flag"], again["signed"], again["held"]) == (True, 0, 0)


async def test_no_key_signs_after_a_reset_neither_a_replacement_nor_the_original(
    config,
):
    """The reset is detected under key A, A is replaced by B before any
    signing pass, then A is restored: no key signs at any point."""
    first = await _a_start(config)
    original = Path(config.evidence.key_path).read_bytes()
    _remove_database(config)
    detected = await _a_start(config, sign=False)
    assert detected["flag"] is True
    assert detected["key"] == first["key"]

    # A new key, as a rotation or a hand-made replacement would load.
    Path(config.evidence.key_path).unlink()
    replaced = await _a_start(config)
    assert replaced["key"] != first["key"]
    assert (replaced["signed"], replaced["held"]) == (0, 0)

    Path(config.evidence.key_path).write_bytes(original)
    restored = await _a_start(config)
    assert restored["key"] == first["key"]
    assert (restored["signed"], restored["held"]) == (0, 0)
    assert restored["flag"] is True


class _InterruptedError(Exception):
    pass


class _Steps:
    """Each step of the reset database's creation; one of them is the last."""

    def __init__(self, fail_at: int) -> None:
        self.taken: list[str] = []
        self._fail_at = fail_at

    def step(self, name: str) -> None:
        self.taken.append(name)
        if len(self.taken) == self._fail_at:
            raise _InterruptedError(name)


class _Connection:
    def __init__(self, conn: sqlite3.Connection, steps: _Steps) -> None:
        self._conn, self._steps = conn, steps

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._conn, name)

        def stepped(*args: Any) -> Any:
            self._steps.step(name)
            return method(*args)

        return stepped


def _interrupt_at(monkeypatch: pytest.MonkeyPatch, steps: _Steps) -> None:
    """Route every step from detection to the opened store through *steps*."""

    class StagingPath(type(Path())):  # type: ignore[misc]
        def unlink(self, missing_ok: bool = False) -> None:
            steps.step("unlink")
            super().unlink(missing_ok=missing_ok)

    def chmod(path: str, mode: int) -> None:
        steps.step("chmod")
        os.chmod(path, mode)

    def replace(src: str, dst: str) -> None:
        steps.step("replace")
        os.replace(src, dst)

    def connect(path: str) -> _Connection:
        steps.step("connect")
        return _Connection(sqlite3.connect(path), steps)

    real_open = StateStore.open

    async def open_(self: StateStore) -> None:
        steps.step("open")
        await real_open(self)

    monkeypatch.setattr(_alert_report_migrations, "Path", StagingPath)

    def fsync(fd: int) -> None:
        steps.step("fsync")
        os.fsync(fd)

    staged_os = SimpleNamespace(
        chmod=chmod,
        replace=replace,
        fsync=fsync,
        open=os.open,
        close=os.close,
        O_RDONLY=os.O_RDONLY,
    )
    monkeypatch.setattr(_alert_report_migrations, "os", staged_os)
    monkeypatch.setattr(
        _alert_report_migrations, "sqlite3", SimpleNamespace(connect=connect)
    )
    monkeypatch.setattr(StateStore, "open", open_)


async def _an_interrupted_start(config: Config) -> None:
    runtime = OriRuntime(config_path=config.config_path)  # type: ignore[attr-defined]
    task = asyncio.ensure_future(runtime.start())
    try:
        with pytest.raises(_InterruptedError):
            await asyncio.wait_for(asyncio.shield(task), 30.0)
    finally:
        await _stop_and_join(runtime, task)


_CREATION_STEPS = [
    *["unlink"] * 4,
    "connect",
    "executescript",
    "execute",
    "commit",
    "close",
    "chmod",
    *["unlink"] * 3,
    "fsync",
    "replace",
    "open",
]


async def test_a_start_interrupted_at_any_step_of_the_reset_leaves_it_detected(
    config, monkeypatch
):
    """However the start that detects a reset is interrupted, from detection
    to the opened store, and with the lost database's WAL left beside it,
    the next start signs nothing under the old key."""
    first = await _a_start(config)
    wal = _sidecar_holding_the_whole_database(config.database_path, "-wal")
    for fail_at in range(1, len(_CREATION_STEPS) + 2):
        _remove_database(config)
        Path(config.database_path + "-wal").write_bytes(wal)
        steps = _Steps(fail_at)
        with monkeypatch.context() as patch:
            _interrupt_at(patch, steps)
            if fail_at <= len(_CREATION_STEPS):
                await _an_interrupted_start(config)
            else:
                await _a_start(config, sign=False)
        assert steps.taken[:fail_at] == _CREATION_STEPS[:fail_at], fail_at
        after = await _a_start(config)
        assert after["key"] == first["key"]
        assert (after["flag"], after["signed"], after["held"]) == (True, 0, 0), fail_at


def test_the_key_is_observed_before_the_stage_that_creates_it() -> None:
    names = [stage.name for stage in STARTUP_STAGES]
    assert names.index("store") < names.index("evidence")


def test_an_in_memory_database_is_never_a_reset(tmp_path) -> None:
    key = tmp_path / "evidence.key"
    key.write_bytes(b"k")
    config = SimpleNamespace(
        database_path=":memory:", evidence=SimpleNamespace(key_path=str(key))
    )
    assert not _store_reset_under_existing_key(config)
    config.database_path = str(tmp_path / "absent.db")
    assert _store_reset_under_existing_key(config)
