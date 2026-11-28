# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The registry's Tier C admission checks, each reached directly.

The corpus closes every proposal at recovery, so a reply never meets a changed
epoch there, and its admit steps decide the binding before the proposal. Both
checks stand on their own here: the Tier C store calls `admission` itself.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ori.security.approvers.registry import Cutoff, RegistryRefusedError
from ori.state.store import StateStore
from tests.test_approver_registry_engine import Site, _rebind_device


@pytest.fixture
async def store(tmp_path: Path) -> Any:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def _admission(site: Site, cutoff: Cutoff, credential: str) -> Any:
    def check() -> Any:
        conn = site.store._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            return site.registry.admission(
                conn,
                cutoff,
                channel="lan_ed25519",
                presented=credential,
                authenticated=True,
            )
        finally:
            conn.rollback()

    return await site.store._run_write(check)


async def _cutoff(site: Site) -> Cutoff:
    return await site.store._run_write(
        lambda: site.registry.proposal_cutoff(site.store._conn)
    )


async def test_a_seeded_approver_is_admitted_and_its_record_named(
    store: StateStore,
) -> None:
    site = Site(store)
    owner = await site.seeded()
    admitted = await _admission(site, await _cutoff(site), owner)
    assert admitted.credential_id == owner


async def test_a_reply_under_another_epoch_is_refused(store: StateStore) -> None:
    site = Site(store)
    owner = await site.seeded()
    cutoff = await _cutoff(site)
    stale = Cutoff(cutoff.credential_sequence, "A" * 22 + "==")
    with pytest.raises(RegistryRefusedError) as refused:
        await _admission(site, stale, owner)
    assert refused.value.code == "epoch_changed"


async def test_admission_decides_the_device_binding_itself(store: StateStore) -> None:
    site = Site(store)
    owner = await site.seeded()
    cutoff = await _cutoff(site)
    await _rebind_device(store, "edge-2")
    with pytest.raises(RegistryRefusedError) as refused:
        await _admission(site, cutoff, owner)
    assert refused.value.code == "device_binding_mismatch"
