# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A started runtime registers itself: the command records, the runtime seals.

The runtime is started for real, binds its own operator socket and holds its
own store; `evidence commission` runs as a subprocess of an installation whose
service identity is this process and submits over that socket; the runtime's
reconciliation loop seals the registration without a restart; and a second
start reports the same pending-since time.
"""

from __future__ import annotations

import asyncio
import functools
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

from ori import operator_socket as op
from ori.operator_socket import OperatorSocketServer
from ori.runtime import OriRuntime
from ori.security.evidence.disposition import (
    DispositionScope,
    DispositionValue,
    VerifiedDisposition,
)
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor
from tests.config_record import record_a_previous_start
from tests.package_layout import patch_runtime
from tests.test_evidence_commission import run_installed_bridge
from tests.waiting import settle

REPO = Path(__file__).resolve().parent.parent.parent
DEVICE = "bench-01"
SECRET_ENV = "ORI_TEST_REGISTRATION_SECRET"
REFERENCE = "sha256:" + "ef" * 32


def _config(root: Path) -> Path:
    path = root / "ori.yaml"
    path.write_text(
        textwrap.dedent(f"""\
            device:
              id: {DEVICE}
              name: Bench
              location: Test Lab
              deployment_profile: development
            sensors:
              - id: cpu
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 1000
            skills: []
            reasoning:
              default_tier: rule
            health_socket:
              path: {root / "h.sock"}
            evidence:
              enabled: true
              device_secret_env: {SECRET_ENV}
            logging:
              level: INFO
              file: {root / "ori.log"}
            """),
        encoding="utf-8",
    )
    return path


async def _started(config: Path) -> tuple[OriRuntime, asyncio.Task[None]]:
    runtime = OriRuntime(config_path=str(config))
    task = asyncio.create_task(runtime.start())
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if task.done():
            raise AssertionError(f"the runtime did not start: {task.exception()!r}")
        if (
            (config.parent / "h.sock").exists()
            and runtime._evidence_attestor
            and runtime._operator_socket_server is not None
        ):
            return runtime, task
        await asyncio.sleep(0.05)
    raise AssertionError("the runtime never served health")


async def _stopped(runtime: OriRuntime, task: asyncio.Task[None]) -> None:
    await runtime.stop()
    task.cancel()
    await settle({task}, what="the runtime task to stop")


async def _until_status(runtime: OriRuntime, status: str) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        health = await runtime._evidence_health()
        if health.get("registration_status") == status:
            return health
        await asyncio.sleep(0.05)
    raise AssertionError(f"registration never reached {status}")


@pytest.fixture
def root(monkeypatch):
    path = Path(tempfile.mkdtemp(prefix="ori-rr-", dir="/tmp"))
    monkeypatch.setenv(SECRET_ENV, "install-secret-for-runtime-registration")
    patch_runtime(monkeypatch, "RECONCILE_INTERVAL_S", 0.1)
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(path / "run"))
    # This process is the installed operator. Access-control lists are
    # Linux's, and granting is the operator socket tests' concern.
    monkeypatch.setattr(
        "ori.operator_socket.read_operator_uid",
        lambda _root, *, service_uid: os.geteuid(),
    )
    patch_runtime(
        monkeypatch,
        "OperatorSocketServer",
        functools.partial(OperatorSocketServer, grant=lambda _d, _s, _u: None),
    )
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


async def test_a_started_runtime_registers_itself_and_the_state_survives_restart(root):
    config = _config(root)
    runtime, task = await _started(config)
    try:
        before = await _until_status(runtime, "pending_authorisation")
        assert before["anchor_epoch_id"].startswith("sha256:")

        run = await run_installed_bridge(
            root / "run" / op.SOCKET_NAME,
            root,
            "evidence",
            "commission",
            "--reference",
            REFERENCE,
        )
        assert run.rc == 0, run.payload
        assert run.touched("sqlite3.connect") == [] and run.touched("open") == []
        result = run.payload["result"]
        assert result["anchor_epoch_id"] == before["anchor_epoch_id"]
        assert result["registration_status"] == "pending_confirmation"

        # The whole snapshot a started runtime serves, measured against the
        # bridge's read limit rather than assumed to fit.
        from ori.cli_bridge import _HEALTH_REPLY_LIMIT_BYTES

        env = {k: v for k, v in os.environ.items() if k != SECRET_ENV}
        env["PYTHONPATH"] = str(REPO)
        probe = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "ori.cli_bridge",
            "health",
            "snapshot",
            "--socket",
            str(root / "h.sock"),
            cwd=str(root),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        snapshot, _ = await asyncio.wait_for(probe.communicate(), timeout=60)
        assert probe.returncode == 0, snapshot
        assert "sensors" in json.loads(snapshot)["result"]["health"]
        assert len(snapshot) * 16 < _HEALTH_REPLY_LIMIT_BYTES, len(snapshot)

        after = await _until_status(runtime, "pending_confirmation")
        since = after["registration_pending_since_ms"]
        assert isinstance(since, int)
        assert after["registration_confirmation_overdue"] is False
        attestor = runtime._evidence_attestor
        assert attestor is not None and attestor.outbound is not None
        [carried] = await attestor.outbound.pending_artifacts()
        assert json.loads(carried["artifact_json"])["commissioning_digest"] == REFERENCE
    finally:
        await _stopped(runtime, task)

    runtime, task = await _started(config)
    try:
        again = await _until_status(runtime, "pending_confirmation")
        assert again["registration_pending_since_ms"] == since
        assert again["anchor_epoch_id"] == before["anchor_epoch_id"]
    finally:
        await _stopped(runtime, task)


def _registration_digest(conn: sqlite3.Connection) -> str:
    [(digest,)] = conn.execute(
        "SELECT artifact_digest FROM evidence_registration_obligation"
    ).fetchall()
    return str(digest)


class _StubVerifier:
    """The disposition seam's stand-in: production ships one that verifies none."""

    def __init__(self) -> None:
        self.next: Any = None

    def verify_disposition(self, artifact: object) -> Any:
        return self.next


async def test_the_snapshot_serves_stopped_local_evidence_for_this_identity_only(
    root, monkeypatch
):
    """Counted, sized and dated through the snapshot; a replacement owes none."""
    verifier = _StubVerifier()
    patch_runtime(
        monkeypatch,
        "FirstPartyEvidenceAttestor",
        functools.partial(FirstPartyEvidenceAttestor, disposition_verifier=verifier),
    )
    config = _config(root)
    runtime, task = await _started(config)
    try:
        attestor = runtime._evidence_attestor
        assert attestor is not None and attestor.anchor is not None
        assert attestor.ingest is not None
        await attestor.reconcile_registration(REFERENCE)
        checkpoint = await attestor.issue_checkpoint()
        assert checkpoint is not None
        verifier.next = VerifiedDisposition(
            digest="sha256:" + "d" * 64,
            triggering_digest=str(checkpoint["artifact_digest"]),
            device_id=DEVICE,
            anchor_epoch_id=attestor.anchor.anchor_epoch_id,
            scope=DispositionScope.EPOCH,
            value=DispositionValue.EPOCH_REPROVISIONING_REQUIRED,
            decided_at_ms=1787000009000,
            key_id="authority-disposition-1",
        )
        assert attestor.ingest.accept_disposition({"opaque": True}).accepted
        evidence = (await runtime._build_health_snapshot())["evidence"]
        assert evidence["delivery_stop_status"] == "epoch_stopped"
        assert evidence["stopped_local_artifact_count"] == 2
        conn = sqlite3.connect(str(root / "ori_evidence.db"))
        try:
            copies = conn.execute(
                "SELECT artifact_json FROM evidence_outbox"
                " WHERE artifact_digest IN (?, ?)",
                (
                    str(checkpoint["artifact_digest"]),
                    _registration_digest(conn),
                ),
            ).fetchall()
        finally:
            conn.close()
        assert len(copies) == 2
        stored = sum(len(str(text).encode("utf-8")) for (text,) in copies)
        assert evidence["stopped_local_bytes"] == stored
        assert isinstance(evidence["oldest_stopped_local_since_ms"], int)
    finally:
        await _stopped(runtime, task)

    config.write_text(
        config.read_text().replace(f"id: {DEVICE}", "id: replacement-01", 1)
    )
    # Unreachable in the product: the configuration record refuses a second
    # device on one installation. Kept as a defence-in-depth test of the
    # evidence layer's own identity check, with the record rebound by hand.
    record_a_previous_start("replacement-01")
    runtime, task = await _started(config)
    try:
        evidence = (await runtime._build_health_snapshot())["evidence"]
        assert evidence["stopped_local_artifact_count"] == 0
        assert evidence["stopped_local_bytes"] == 0
        assert evidence["oldest_stopped_local_since_ms"] is None
        assert evidence["foreign_identity_pending_count"] == 2
    finally:
        await _stopped(runtime, task)
