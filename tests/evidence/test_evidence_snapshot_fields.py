# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""runtime-health/v3 evidence fields, read from the snapshot a started runtime serves.

Each value is reached through the producer that sets it, so a producer that
stops setting one fails here; a presence-and-type check would not. Production
installs `NoDispositionVerifier`, so a disposition is reached only with a stub
verifier at the attestor's construction seam, which these tests install.
"""

from __future__ import annotations

import asyncio
import functools
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ori import cli
from ori.runtime import OriRuntime
from ori.security.evidence.disposition import (
    DispositionScope,
    DispositionValue,
    VerifiedDisposition,
)
from ori.security.evidence.first_party import (
    FirstPartyEvidenceAttestor,
    RegistrationUnreadableError,
)
from ori.security.evidence.registration import CONFIRMATION_OVERDUE_MS
from tests.evidence.test_registration_runtime import (  # noqa: F401 (fixture)
    DEVICE,
    REFERENCE,
    _config,
    _started,
    _stopped,
    root,
)
from tests.package_layout import patch_runtime


class _StubVerifier:
    """The disposition seam's stand-in; it returns what a signature check would."""

    def __init__(self) -> None:
        self.next: VerifiedDisposition | None = None

    def verify_disposition(self, artifact: object) -> VerifiedDisposition | None:
        return self.next


@pytest.fixture
def site_root(root: Path) -> Path:  # noqa: F811
    """`root` from test_registration_runtime: the runtime's files and socket."""
    return root


@pytest.fixture
def verifier(monkeypatch: pytest.MonkeyPatch) -> _StubVerifier:
    stub = _StubVerifier()
    patch_runtime(
        monkeypatch,
        "FirstPartyEvidenceAttestor",
        functools.partial(FirstPartyEvidenceAttestor, disposition_verifier=stub),
    )
    return stub


async def _evidence(runtime: OriRuntime) -> dict[str, Any]:
    return (await runtime._build_health_snapshot())["evidence"]


def _registration_digest(files: Path) -> str:
    conn = sqlite3.connect(str(files / "ori_evidence.db"))
    try:
        [(digest,)] = conn.execute(
            "SELECT artifact_digest FROM evidence_registration_obligation"
        ).fetchall()
    finally:
        conn.close()
    return str(digest)


def _attestor(runtime: OriRuntime) -> FirstPartyEvidenceAttestor:
    attestor = runtime._evidence_attestor
    assert attestor is not None and attestor.anchor is not None
    assert attestor.ingest is not None
    return attestor


def _apply(
    attestor: FirstPartyEvidenceAttestor,
    verifier: _StubVerifier,
    digest: str,
    value: DispositionValue,
    scope: DispositionScope,
) -> None:
    assert attestor.anchor is not None and attestor.ingest is not None
    verifier.next = VerifiedDisposition(
        digest="sha256:" + value.value.encode().hex()[:64].ljust(64, "0"),
        triggering_digest=digest,
        device_id=DEVICE,
        anchor_epoch_id=attestor.anchor.anchor_epoch_id,
        scope=scope,
        value=value,
        decided_at_ms=1787000009000,
        key_id="authority-disposition-1",
    )
    assert attestor.ingest.accept_disposition({"opaque": True}).accepted


async def test_an_overdue_registration_is_served_as_overdue(
    site_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime, task = await _started(_config(site_root))
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        before = await _evidence(runtime)
        assert before["registration_status"] == "pending_confirmation"
        assert before["registration_confirmation_overdue"] is False
        since = before["registration_pending_since_ms"]
        assert isinstance(since, int)

        patch_runtime(
            monkeypatch, "now_ms", lambda: since + CONFIRMATION_OVERDUE_MS + 1
        )
        after = await _evidence(runtime)
        assert after["registration_confirmation_overdue"] is True
        assert after["registration_pending_since_ms"] == since
    finally:
        await _stopped(runtime, task)


async def test_a_suspended_registration_and_its_disposition_are_served(
    site_root: Path, verifier: _StubVerifier
) -> None:
    runtime, task = await _started(_config(site_root))
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        assert (await _evidence(runtime))["registration_offer"] == "offering"
        _apply(
            attestor,
            verifier,
            _registration_digest(site_root),
            DispositionValue.RETAINED_PENDING,
            DispositionScope.ARTIFACT,
        )
        evidence = await _evidence(runtime)
        assert evidence["registration_offer"] == "suspended"
        # A negative control: suspension is not a stop.
        assert evidence["delivery_stop_status"] == "not_stopped"
        last = evidence["last_disposition"]
        assert last["disposition"] == "retained_pending"
        assert last["scope"] == "artifact"
        assert isinstance(last["observed_at_ms"], int)
    finally:
        await _stopped(runtime, task)


async def test_an_epoch_stop_is_served_as_stopped_and_closed(
    site_root: Path, verifier: _StubVerifier
) -> None:
    runtime, task = await _started(_config(site_root))
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        checkpoint = await attestor.issue_checkpoint()
        assert checkpoint is not None
        _apply(
            attestor,
            verifier,
            str(checkpoint["artifact_digest"]),
            DispositionValue.EPOCH_REPROVISIONING_REQUIRED,
            DispositionScope.EPOCH,
        )
        evidence = await _evidence(runtime)
        assert evidence["delivery_stop_status"] == "epoch_stopped"
        assert evidence["registration_offer"] == "closed"
        assert evidence["last_disposition"]["disposition"] == (
            "epoch_reprovisioning_required"
        )
        assert evidence["last_disposition"]["scope"] == "epoch"
    finally:
        await _stopped(runtime, task)


async def test_another_identitys_copies_are_served_as_foreign(site_root: Path) -> None:
    config = _config(site_root)
    runtime, task = await _started(config)
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        assert await attestor.issue_checkpoint() is not None
        assert (await _evidence(runtime))["foreign_identity_pending_count"] == 0
    finally:
        await _stopped(runtime, task)
    conn = sqlite3.connect(str(site_root / "ori_evidence.db"))
    try:
        waiting_ids = [
            json.loads(artifact)["device_id"]
            for (artifact,) in conn.execute(
                "SELECT artifact_json FROM evidence_outbox"
                " WHERE retired_at_ms IS NULL AND withdrawn_at_ms IS NULL"
            )
        ]
    finally:
        conn.close()
    assert waiting_ids == [DEVICE] * len(waiting_ids) and len(waiting_ids) >= 2
    waiting = len(waiting_ids)

    await _replace_identity(config)
    runtime, task = await _started(config)
    try:
        assert (await _evidence(runtime))["foreign_identity_pending_count"] == waiting
    finally:
        await _stopped(runtime, task)


# runtime-health/v4 tokens for the two evidence conditions, adopted under the
# gateway floor: each named while its member holds and gone once it clears.

REGISTRATION_OVERDUE = "evidence_registration_overdue"
DELIVERY_STOPPED = "evidence_delivery_stopped"


async def _snapshot(runtime: OriRuntime) -> dict[str, Any]:
    return await runtime._build_health_snapshot()


async def test_an_overdue_registration_is_named_until_it_is_not(
    site_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime, task = await _started(_config(site_root))
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        since = (await _evidence(runtime))["registration_pending_since_ms"]
        assert (
            REGISTRATION_OVERDUE
            not in (await _snapshot(runtime))["degradation_reasons"]
        )

        patch_runtime(monkeypatch, "now_ms", lambda: since + CONFIRMATION_OVERDUE_MS)
        held = await _snapshot(runtime)
        assert REGISTRATION_OVERDUE in held["degradation_reasons"]
        assert held["status"] == "degraded"

        # Coexists with a critical condition: named, and status stays critical.
        runtime._decision_records_lost = lambda: 1  # type: ignore[method-assign]
        both = await _snapshot(runtime)
        assert both["status"] == "critical"
        assert REGISTRATION_OVERDUE in both["degradation_reasons"]
        del runtime._decision_records_lost

        patch_runtime(
            monkeypatch, "now_ms", lambda: since + CONFIRMATION_OVERDUE_MS - 1
        )
        cleared = await _snapshot(runtime)
        assert cleared["evidence"]["registration_confirmation_overdue"] is False
        assert REGISTRATION_OVERDUE not in cleared["degradation_reasons"]
    finally:
        await _stopped(runtime, task)


async def test_an_unread_registration_section_names_neither_token(
    site_root: Path, verifier: _StubVerifier, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime, task = await _started(_config(site_root))
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        checkpoint = await attestor.issue_checkpoint()
        assert checkpoint is not None
        _apply(
            attestor,
            verifier,
            str(checkpoint["artifact_digest"]),
            DispositionValue.EPOCH_REPROVISIONING_REQUIRED,
            DispositionScope.EPOCH,
        )
        since = (await _evidence(runtime))["registration_pending_since_ms"]
        patch_runtime(monkeypatch, "now_ms", lambda: since + CONFIRMATION_OVERDUE_MS)
        held = await _snapshot(runtime)
        assert {REGISTRATION_OVERDUE, DELIVERY_STOPPED} <= set(
            held["degradation_reasons"]
        )

        async def _unreadable(at_ms: int) -> dict[str, Any]:
            raise RegistrationUnreadableError("disk I/O error")

        monkeypatch.setattr(attestor, "read_registration_health", _unreadable)
        unread = await _snapshot(runtime)
        assert "registration_confirmation_overdue" not in unread["evidence"]
        assert "delivery_stop_status" not in unread["evidence"]
        assert not {REGISTRATION_OVERDUE, DELIVERY_STOPPED} & set(
            unread["degradation_reasons"]
        )
    finally:
        await _stopped(runtime, task)


async def test_a_stop_is_named_and_a_replacement_identity_recovers(
    site_root: Path, verifier: _StubVerifier
) -> None:
    config = _config(site_root)
    runtime, task = await _started(config)
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        checkpoint = await attestor.issue_checkpoint()
        assert checkpoint is not None
        _apply(
            attestor,
            verifier,
            str(checkpoint["artifact_digest"]),
            DispositionValue.IDENTITY_REPLACEMENT_REQUIRED,
            DispositionScope.IDENTITY,
        )
        stopped = await _snapshot(runtime)
        assert stopped["evidence"]["delivery_stop_status"] == "identity_stopped"
        assert DELIVERY_STOPPED in stopped["degradation_reasons"]
        assert stopped["status"] == "degraded"
    finally:
        await _stopped(runtime, task)
    retained = _outbox_rows(site_root)
    assert retained

    await _replace_identity(config)
    runtime, task = await _started(config)
    try:
        replaced = await _snapshot(runtime)
        evidence = replaced["evidence"]
        assert evidence["delivery_stop_status"] == "not_stopped"
        assert evidence["foreign_identity_pending_count"] == len(retained)
        assert DELIVERY_STOPPED not in replaced["degradation_reasons"]
        assert "status" not in replaced, replaced.get("degradation_reasons")
    finally:
        await _stopped(runtime, task)
    assert set(_outbox_rows(site_root)) >= set(retained)


async def _replace_identity(config: Path) -> None:
    """Re-provision the device under a replacement identity on this installation.

    Renaming `device.id` under the retired identity's configuration record is
    refused until `ori config-set retire-identity` retires that record.
    """
    config.write_text(
        config.read_text().replace(f"id: {DEVICE}", "id: replacement-01", 1)
    )
    with pytest.raises(AssertionError, match="bound to device"):
        await _started(config)
    assert await asyncio.to_thread(cli.main, ["config-set", "retire-identity"]) == 0


def _outbox_rows(files: Path) -> list[str]:
    conn = sqlite3.connect(str(files / "ori_evidence.db"))
    try:
        return [
            str(digest)
            for (digest,) in conn.execute(
                "SELECT artifact_digest FROM evidence_outbox"
                " WHERE retired_at_ms IS NULL AND withdrawn_at_ms IS NULL"
            )
        ]
    finally:
        conn.close()


APPLICATION_DEFECT = "evidence_application_defect"


async def test_a_receiver_defect_is_named_until_an_application_clears_it(
    site_root: Path, verifier: _StubVerifier, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime, task = await _started(_config(site_root))
    try:
        attestor = _attestor(runtime)
        await attestor.reconcile_registration(REFERENCE)
        assert attestor.ingest is not None
        service = attestor.ingest._service

        def _defect(artifact: object) -> object:
            raise RuntimeError("receiver defect")

        monkeypatch.setattr(service, "_accept_disposition", _defect)
        with pytest.raises(RuntimeError, match="receiver defect"):
            attestor.ingest.accept_disposition({"opaque": True})
        held = await _snapshot(runtime)
        assert held["evidence"]["application_defect_fault"] is True
        assert held["evidence"]["application_storage_fault"] is False
        assert APPLICATION_DEFECT in held["degradation_reasons"]
        assert held["status"] == "degraded"

        monkeypatch.undo()
        _apply(
            attestor,
            verifier,
            _registration_digest(site_root),
            DispositionValue.RETAINED_PENDING,
            DispositionScope.ARTIFACT,
        )
        cleared = await _snapshot(runtime)
        assert cleared["evidence"]["application_defect_fault"] is False
        assert APPLICATION_DEFECT not in cleared["degradation_reasons"]
    finally:
        await _stopped(runtime, task)
