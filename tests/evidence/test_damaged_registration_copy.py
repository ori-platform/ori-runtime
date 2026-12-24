# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A damaged courier copy never holds back its registration's obligation.

The obligation and the copy hold the same bytes separately. Damage to the copy
alone takes the copy off the route, kept and recorded as a fault, while the
obligation's own bytes are offered on the contract's schedule until resolved.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

import pytest

from ori.gateway.evidence_outbound import RETRY_INTERVAL_S
from ori.security.evidence.disposition import DispositionValue
from ori.security.evidence.registration import REOFFER_BASE_S, REOFFER_MAX_S

from .test_registration_disposition import (
    _apply,
    _checkpoint,
    _disposition,
    _epoch,
    _health,
    _sealed,
    _Site,
    _Verifier,
)
from .test_registration_obligation import (
    DEVICE,
    OTHER_REFERENCE,
    Clock,
    _confirmation,
    _queued,
    _router,
    _serve,
    _stop,
)

BASE_MS = int(REOFFER_BASE_S * 1000)
CEILING_MS = int(REOFFER_MAX_S * 1000)

#: One byte of the copy changed, and the fault that is recorded for it.
DAMAGE = {
    "not-text": (b'"signature":"ed25519:', b'"signature":"ed2551\xff:', "unreadable"),
    "not-json": (b'{"', b'["', "digest_mismatch"),
    "signature": (b'"signature":"ed', b'"signature":"eb', "digest_mismatch"),
    "device": (DEVICE.encode(), DEVICE.encode()[:-1] + b"3", "digest_mismatch"),
}


@pytest.fixture
async def site(tmp_path):
    s = _Site(tmp_path, _Verifier())
    await s.start()
    try:
        yield s
    finally:
        if s.attestor is not None:
            s.attestor.close()


def _damage(site: _Site, digest: str, kind: str) -> bytes:
    """Change one byte of the stored copy, as failing storage would."""
    old, new, _ = DAMAGE[kind]
    held = str(site.handoff(digest)["artifact_json"]).encode()
    damaged = held.replace(old, new, 1)
    assert damaged != held and len(damaged) == len(held)
    conn = sqlite3.connect(str(site.root / "evidence.db"))
    try:
        [(trigger,)] = conn.execute(
            "SELECT sql FROM sqlite_master"
            " WHERE name = 'evidence_outbox_no_artifact_update'"
        )
        conn.execute("DROP TRIGGER evidence_outbox_no_artifact_update")
        conn.execute(
            "UPDATE evidence_outbox SET artifact_json = CAST(? AS TEXT)"
            " WHERE artifact_digest = ?",
            (damaged, digest),
        )
        conn.execute(trigger)
        conn.commit()
    finally:
        conn.close()
    return damaged


def _copies(site: _Site) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in site.rows(
            "SELECT CAST(artifact_json AS BLOB), artifact_digest, retire_outcome"
            " FROM evidence_outbox"
        )
    ]


def _faults(site: _Site) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in site.rows(
            "SELECT f.holder, b.artifact_digest, f.reason"
            " FROM evidence_artifact_fault AS f"
            " LEFT JOIN evidence_outbox AS b ON b.id = f.holder_id"
        )
    ]


async def _restart(site: _Site) -> None:
    site.restart_close()
    await site.start()


async def _offered_at(site: _Site, at_ms: int, *, drains: int = 2) -> list[bytes]:
    """The registrations a freshly started route carries at *at_ms*."""
    await _restart(site)
    assert site.attestor is not None
    publisher, client, shutdown, task = await _serve(site.attestor, Clock(at_ms))
    try:
        for _ in range(drains):
            await publisher.drain()
        assert publisher.connected
    finally:
        await _stop(shutdown, task)
    return client.registrations()


@pytest.mark.parametrize("kind", DAMAGE)
async def test_a_copy_damaged_before_any_handoff_leaves_the_obligation_offered(
    site,
    kind,
):
    """The obligation makes the first offer, then keeps the whole schedule."""
    row = await _sealed(site)
    digest, held = row["artifact_digest"], row["artifact_json"].encode()
    damaged = _damage(site, digest, kind)

    at = int(row["sealed_at_ms"]) + 1
    assert await _offered_at(site, at) == [held]
    delays = [BASE_MS * 2**n for n in range(6)] + [CEILING_MS] * 2
    for delay in delays:
        assert await _offered_at(site, at + delay - 1) == []
        at += delay
        assert await _offered_at(site, at) == [held]

    assert _faults(site) == [("outbox", digest, DAMAGE[kind][2])]
    assert _copies(site) == [(damaged, digest, None)]
    assert (await _health(site, at))["foreign_identity_pending_count"] == 0


@pytest.mark.parametrize("kind", DAMAGE)
async def test_a_copy_damaged_after_its_handoff_keeps_the_offers_anchor(
    site,
    kind,
):
    """The first re-offer still runs from the copy's attempted handoff."""
    row = await _sealed(site)
    digest, held = row["artifact_digest"], row["artifact_json"].encode()
    offered = int(row["sealed_at_ms"]) + 1
    assert await _offered_at(site, offered) == [held]
    damaged = _damage(site, digest, kind)

    assert await _offered_at(site, offered + int(RETRY_INTERVAL_S * 1000)) == []
    assert _faults(site) == [("outbox", digest, DAMAGE[kind][2])]
    assert await _offered_at(site, offered + BASE_MS - 1) == []
    assert await _offered_at(site, offered + BASE_MS) == [held]

    # The courier's answer to the intact bytes retires the row, which stays
    # as damaged and as faulted as it was, and the schedule goes on.
    clock = Clock(offered + BASE_MS + 1)
    routed = await _router(site.attestor, clock).handle_ack(_queued(digest))
    assert routed.outcome == "applied"
    assert _copies(site) == [(damaged, digest, "queued")]
    assert await _offered_at(site, offered + 3 * BASE_MS - 1) == []
    assert await _offered_at(site, offered + 3 * BASE_MS) == [held]
    assert _faults(site) == [("outbox", digest, DAMAGE[kind][2])]


async def test_an_intact_unacknowledged_copy_is_never_carried_twice(site):
    """Past the first re-offer delay, the copy's own longer backoff still holds."""
    row = await _sealed(site)
    held = row["artifact_json"].encode()
    offered = int(row["sealed_at_ms"]) + 1
    step = int(RETRY_INTERVAL_S * 1000)
    for at in (0, step, 3 * step):
        assert await _offered_at(site, offered + at) == [held]
    assert await _offered_at(site, offered + 3 * step + BASE_MS) == []
    assert await _offered_at(site, offered + 7 * step) == [held]
    assert site.obligations()[0]["offers"] == 0


@pytest.mark.parametrize("kind", DAMAGE)
async def test_a_confirmation_ends_the_offers_beside_a_damaged_copy(
    site,
    kind,
):
    row = await _sealed(site)
    digest = row["artifact_digest"]
    damaged = _damage(site, digest, kind)
    at = int(row["sealed_at_ms"]) + 1
    assert len(await _offered_at(site, at)) == 1
    # A copy never handed off is not retired by the answer to the re-offer.
    routed = await _router(site.attestor, Clock(at)).handle_ack(_queued(digest))
    assert routed.outcome == "refused"
    assert _copies(site) == [(damaged, digest, None)]

    outcome = site.attestor.ingest.accept_epoch_confirmation(
        _confirmation(site.attestor)
    )
    assert outcome.accepted, outcome
    [obligation] = site.obligations()
    assert obligation["state"] == "confirmed"
    assert await _offered_at(site, at + 10 * CEILING_MS) == []


async def test_a_replacement_is_carried_past_a_damaged_superseded_copy(
    site,
):
    row = await _sealed(site)
    damaged = _damage(site, row["artifact_digest"], "signature")
    at = int(row["sealed_at_ms"]) + 1
    assert len(await _offered_at(site, at)) == 1
    await site.attestor.reconcile_registration(OTHER_REFERENCE)
    [old, new] = site.obligations()
    assert (old["state"], new["state"]) == ("superseded", "open")
    assert await _offered_at(site, at + CEILING_MS) == [new["artifact_json"].encode()]
    assert _copies(site)[0] == (damaged, row["artifact_digest"], None)


@pytest.mark.parametrize("kind", DAMAGE)
async def test_a_stop_ends_the_offers_and_counts_the_damaged_copy(site, kind):
    row = await _sealed(site)
    damaged = _damage(site, row["artifact_digest"], kind)
    at = int(row["sealed_at_ms"]) + 1
    assert len(await _offered_at(site, at)) == 1
    before = (await _health(site))["stopped_local_artifact_count"]
    outcome = await _apply(
        site,
        _disposition(
            row["artifact_digest"],
            _epoch(site),
            DispositionValue.EPOCH_REPROVISIONING_REQUIRED,
        ),
    )
    assert outcome.accepted, outcome
    assert await _offered_at(site, at + CEILING_MS) == []
    health = await _health(site)
    assert (before, health["stopped_local_artifact_count"]) == (0, 1)
    assert health["stopped_local_bytes"] == len(damaged)


@pytest.mark.parametrize("kind", DAMAGE)
async def test_retained_pending_suspends_the_offers_beside_a_damaged_copy(site, kind):
    """The disposition is decided on the obligation's bytes, not the copy's."""
    row = await _sealed(site)
    _damage(site, row["artifact_digest"], kind)
    at = int(row["sealed_at_ms"]) + 1
    assert len(await _offered_at(site, at)) == 1
    outcome = await _apply(
        site,
        _disposition(
            row["artifact_digest"], _epoch(site), DispositionValue.RETAINED_PENDING
        ),
    )
    assert outcome.accepted, outcome
    assert await _offered_at(site, at + CEILING_MS) == []


async def test_a_copy_filed_under_a_damaged_digest_does_not_refuse_a_disposition(site):
    """The obligation still holds the digest, so the artifact was sealed here."""
    digest = (await _sealed(site))["artifact_digest"]
    wrong = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    conn = sqlite3.connect(str(site.root / "evidence.db"))
    try:
        [(trigger,)] = conn.execute(
            "SELECT sql FROM sqlite_master"
            " WHERE name = 'evidence_outbox_no_artifact_update'"
        )
        conn.execute("DROP TRIGGER evidence_outbox_no_artifact_update")
        conn.execute("UPDATE evidence_outbox SET artifact_digest = ?", (wrong,))
        conn.execute(trigger)
        conn.commit()
    finally:
        conn.close()
    await _restart(site)
    outcome = await _apply(
        site, _disposition(digest, _epoch(site), DispositionValue.RETAINED_PENDING)
    )
    assert outcome.accepted, outcome
    assert site.obligations()[0]["suspended_at_ms"] is not None


async def test_a_checkpoint_is_still_carried_past_a_damaged_registration_copy(
    site,
):
    row = await _sealed(site)
    _damage(site, row["artifact_digest"], "device")
    checkpoint = await _checkpoint(site)
    clock = Clock(int(row["sealed_at_ms"]) + 1)
    _, client, shutdown, task = await _serve(site.attestor, clock)
    await _stop(shutdown, task)
    types = [json.loads(p)["artifact_type"] for p in client.published]
    assert sorted(types) == ["anchor_registration", "checkpoint"]
    assert site.handoff(checkpoint["artifact_digest"])["attempts"] == 1
