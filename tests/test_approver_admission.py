# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The registry's Tier C admission checks, each reached directly.

The corpus closes every proposal at recovery, so a reply never meets a changed
epoch there, and its admit steps decide the binding before the proposal. Both
checks stand on their own here: the Tier C store calls `admission` itself.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from ori.reasoning.tier_c_approvers import next_approver_reply
from ori.security.approvers.forms import PhoneIngress
from ori.security.approvers.registry import (
    ApproverRegistry,
    Cutoff,
    RegistryRefusedError,
    RunContext,
)
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.approvers_seed import APPROVER_PHONE, seed_sms_approver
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
        assert conn is not None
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
    def read() -> Cutoff:
        conn = site.store._conn
        assert conn is not None
        return site.registry.proposal_cutoff(conn)

    return await site.store._run_write(read)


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


async def _phone_admission(
    registry: Any, store: StateStore, channel: str, presented: str
) -> Any:
    def check() -> Any:
        conn = store._conn
        assert conn is not None
        conn.execute("BEGIN IMMEDIATE")
        try:
            cutoff = registry.proposal_cutoff(conn)
            return registry.admission(
                conn, cutoff, channel=channel, presented=presented, authenticated=True
            )
        finally:
            conn.rollback()

    return await store._run_write(check)


def _counting(registry: Any, channels: frozenset[str]) -> Any:
    """The same registry, counting only *channels* as authenticated: a stand-in
    for a WhatsApp ingress this release does not have."""

    class _Counted(RunContext):
        @property
        def authenticated_phone_channels(self) -> frozenset[str]:
            return channels

    fields = {
        f.name: getattr(registry.context, f.name)
        for f in dataclasses.fields(RunContext)
    }
    return ApproverRegistry(_Counted(**fields), clock=lambda: 1_000_000)


async def test_an_sms_approver_is_admitted_on_an_authenticated_sms_channel(
    store: StateStore,
) -> None:
    seeded = await seed_sms_approver(store)
    admitted = await _phone_admission(seeded.registry, store, "sms", APPROVER_PHONE)
    assert admitted.credential_id == seeded.sms_credential


async def test_an_sms_reply_the_registry_does_not_count_authenticated_is_refused(
    store: StateStore,
) -> None:
    seeded = await seed_sms_approver(store)
    unauthenticated = _counting(seeded.registry, frozenset())
    with pytest.raises(RegistryRefusedError) as refused:
        await _phone_admission(unauthenticated, store, "sms", APPROVER_PHONE)
    assert refused.value.code == "ingress_unauthenticated"


async def test_no_authenticated_ingress_admits_no_sms_reply(
    store: StateStore,
) -> None:
    """With neither the modem nor a signing webhook, no Tier C reply is
    admitted on `sms` (tier-c-approvers/v2)."""
    seeded = await seed_sms_approver(store)
    webhook_only = ApproverRegistry(
        dataclasses.replace(
            seeded.registry.context, authenticated_ingresses=frozenset()
        ),
        clock=lambda: 1_000_000,
    )
    with pytest.raises(RegistryRefusedError) as refused:
        await _phone_admission(webhook_only, store, "sms", APPROVER_PHONE)
    assert refused.value.code == "ingress_unauthenticated"


async def test_an_sms_credential_never_answers_on_another_phone_channel(
    store: StateStore,
) -> None:
    seeded = await seed_sms_approver(store)
    both = _counting(seeded.registry, frozenset({"sms", "whatsapp"}))
    with pytest.raises(RegistryRefusedError) as refused:
        await _phone_admission(both, store, "whatsapp", APPROVER_PHONE)
    assert refused.value.code == "credential_unavailable"


async def test_a_reply_stored_before_the_proposal_opened_is_not_heard(
    store: StateStore,
) -> None:
    await store.store_incoming_message(
        "sms", APPROVER_PHONE, "YES-AB12CD34", ingress=PhoneIngress.MODEM
    )
    opened = now_ms() + 1
    modem = frozenset({PhoneIngress.MODEM})
    heard = await next_approver_reply(
        store,
        (APPROVER_PHONE,),
        opened,
        0.3,
        "P1",
        reply_code="AB12CD34",
        ingresses=modem,
    )
    assert heard is None
    assert (
        await next_approver_reply(
            store,
            (APPROVER_PHONE,),
            0,
            0.3,
            "P1",
            reply_code="AB12CD34",
            ingresses=modem,
        )
    ) is not None
