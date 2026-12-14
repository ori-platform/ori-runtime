# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The runtime-owned cross-store confirmation coordinator: read the evidence
side's confirmed anchor_epoch_id and resolve the outbox obligation from it."""

from __future__ import annotations

import json
import logging
from typing import Any, cast

import pytest

from ori.security.evidence.bound import ExecutorBoundConfirmationBackend
from ori.security.evidence.ingest_service import ConfirmedEpochReader
from ori.security.firmware.confirmation import FirmwareConfirmationCoordinator
from ori.security.firmware.telemetry import anchor_epoch_id
from ori.state.store import StateStore

DEVICE = "ori-edge-coord-01"
KEY = "ERERERERERERERERERERERERERERERERERERERERERE="
CAP = "sha256:" + "cc" * 32


def epoch() -> str:
    return anchor_epoch_id(
        device_id=DEVICE, public_key_b64=KEY, posture="development", capability_hash=CAP
    )


class _FakeChain:
    """The evidence side as the coordinator sees it: one read, nothing to write.

    `active` holds epochs a signed confirmation has made active; `unavailable`
    simulates an unreadable evidence store. Any other attribute the coordinator
    reaches for fails the test.
    """

    def __init__(self) -> None:
        self.active: dict[str, str] = {}
        self.unavailable = False
        self.reads: list[str] = []

    def active_anchor_epoch_id(self, device_id: str) -> str | None:
        self.reads.append(device_id)
        if self.unavailable:
            raise RuntimeError("evidence store unreachable")
        return self.active.get(device_id)

    def __getattr__(self, name: str) -> Any:
        if name == "active_anchor_epoch_id_async":
            raise AttributeError(name)  # optional: the sync read stands in
        raise AssertionError(f"the coordinator reached for {name} on the evidence side")


@pytest.fixture
async def wired(tmp_path):
    store = StateStore(db_path=str(tmp_path / "s.db"))
    await store.open()
    chain = _FakeChain()
    coord = FirmwareConfirmationCoordinator(store=store, chain=chain)
    try:
        yield store, chain, coord
    finally:
        await store.close()


async def _approve(store):
    await store.upsert_firmware_device_anchor(
        device_id=DEVICE,
        public_key_b64=KEY,
        posture="development",
        capability_hash=CAP,
        manifest_json=json.dumps({"c": CAP}),
        channel_map_json="{}",
    )
    await store.approve_firmware_device(DEVICE, actor="uid=1:alice", reason="bring-up")


async def test_a_confirmed_matching_epoch_confirms(wired):
    store, chain, coord = wired
    await _approve(store)
    chain.active[DEVICE] = epoch()
    assert await coord.confirm(DEVICE) == "confirmed"
    assert await store.get_firmware_confirmation_status(DEVICE, epoch()) == "confirmed"


async def test_evidence_store_unavailable_stays_pending(wired):
    store, chain, coord = wired
    await _approve(store)
    chain.unavailable = True
    assert await coord.confirm(DEVICE) == "confirmation_pending"
    assert (
        await store.get_firmware_confirmation_status(DEVICE, epoch())
        == "confirmation_pending"
    )
    # The attempt was recorded so the stuck grant is visibly worked.
    pending = await store.list_pending_firmware_confirmations()
    assert pending[0]["attempt_count"] == 1


async def test_no_confirmed_epoch_stays_pending_and_is_not_called_unreachable(
    wired, caplog: pytest.LogCaptureFixture
):
    """Nothing confirmed yet is a pending grant, not an unreachable authority,
    and the coordinator writes nothing to the evidence side to change that."""
    store, chain, coord = wired
    await _approve(store)
    with caplog.at_level(logging.INFO, logger="ori.security.firmware.confirmation"):
        assert await coord.confirm(DEVICE) == "confirmation_pending"
    assert chain.reads == [DEVICE]
    assert not any("unreachable" in r.getMessage() for r in caplog.records)
    assert any("stays confirmation_pending" in r.getMessage() for r in caplog.records)
    pending = await store.list_pending_firmware_confirmations()
    assert pending[0]["attempt_count"] == 1


async def test_a_later_confirmation_settles_a_pending_grant(wired):
    store, chain, coord = wired
    await _approve(store)
    assert await coord.confirm(DEVICE) == "confirmation_pending"
    chain.active[DEVICE] = epoch()
    assert await coord.confirm(DEVICE) == "confirmed"


async def test_different_confirmed_epoch_quarantines(wired):
    store, chain, coord = wired
    await _approve(store)
    chain.active[DEVICE] = "sha256:" + "ff" * 32
    assert await coord.confirm(DEVICE) == "quarantined"
    assert (
        await store.get_firmware_confirmation_status(DEVICE, epoch()) == "quarantined"
    )


async def test_already_confirmed_is_fail_stable(wired):
    store, chain, coord = wired
    await _approve(store)
    chain.active[DEVICE] = epoch()
    assert await coord.confirm(DEVICE) == "confirmed"
    # A second call with the evidence store DOWN must keep it confirmed, not re-open it.
    chain.unavailable = True
    assert await coord.confirm(DEVICE) == "confirmed"
    assert await store.get_firmware_confirmation_status(DEVICE, epoch()) == "confirmed"


async def test_quarantined_is_not_re_resolved_by_retry(wired):
    store, chain, coord = wired
    await _approve(store)
    chain.active[DEVICE] = "sha256:" + "ff" * 32
    assert await coord.confirm(DEVICE) == "quarantined"
    # Even if the evidence store later agrees, a retry must not auto-clear the quarantine.
    chain.active[DEVICE] = epoch()
    assert await coord.confirm(DEVICE) == "quarantined"


async def test_revoked_identity_has_nothing_to_confirm(wired):
    store, chain, coord = wired
    await _approve(store)
    await store.revoke_firmware_device(DEVICE, actor="op", reason="c")
    chain.active[DEVICE] = epoch()
    assert await coord.confirm(DEVICE) == "confirmation_pending"
    assert chain.reads == []


async def test_the_wired_backend_offers_the_coordinator_only_its_read() -> None:
    """The backend production wires is what the coordinator calls; it has no
    write, so a call the coordinator makes cannot be one."""
    public = {n for n in dir(ExecutorBoundConfirmationBackend) if not n.startswith("_")}
    assert public == {"active_anchor_epoch_id", "active_anchor_epoch_id_async"}


async def test_the_wired_reader_with_no_confirmation_leaves_the_grant_pending(
    tmp_path,
):
    class _Ledger:
        def active_anchor_epoch_id(self, device_id: str) -> str | None:
            return None

    store = StateStore(db_path=str(tmp_path / "s.db"))
    await store.open()
    try:
        await _approve(store)
        coord = FirmwareConfirmationCoordinator(
            store=store, chain=ConfirmedEpochReader(cast(Any, _Ledger()))
        )
        assert await coord.confirm(DEVICE) == "confirmation_pending"
        pending = await store.list_pending_firmware_confirmations()
        assert pending[0]["attempt_count"] == 1
    finally:
        await store.close()


async def test_a_grant_with_no_recorded_decision_does_not_confirm(wired, monkeypatch):
    """A matching confirmation does not confirm an epoch no operator decision
    stands behind."""
    store, chain, coord = wired
    await _approve(store)
    chain.active[DEVICE] = epoch()

    async def _none(_device_id: str) -> None:
        return None

    monkeypatch.setattr(store, "firmware_active_promotion_attribution", _none)
    assert await coord.confirm(DEVICE) == "confirmation_pending"
    assert chain.reads == []
