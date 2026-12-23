# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A relayed LAN reply recorded, heard and admitted through the real store,
registry and tier-c-approval/v1 admission (lan-app-api/v2)."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest

from ori.reasoning.tier_c_approvers import (
    LAN_CHANNEL,
    lan_reply_source,
    next_approver_reply,
)
from ori.security.approvers.forms import SPKI_PREFIX, b64
from ori.security.approvers.lan_reply import reply_message
from ori.security.approvers.registry import RegistryRefusedError
from ori.security.approvers.service import RegistryService
from ori.security.signature_suite import signing_input
from ori.state._lan_replies import LAN_REPLIES_PER_PROPOSAL, open_proposal
from ori.state.store import StateStore
from tests.test_approver_registry_engine import Site, _private, _raw

PROPOSAL = "AB12CD34"
OTHER = "EF56GH78"
AUTHORITY = '{"v":1,"zone_id":"zone-1"}'
DIGEST = "sha256:" + hashlib.sha256(AUTHORITY.encode()).hexdigest()


@pytest.fixture
async def store(tmp_path: Path) -> AsyncGenerator[StateStore, None]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def _open(
    site: Site, proposal_id: str = PROPOSAL, *, registry: Any = ...
) -> None:
    now = 1_700_000_000_000
    created = await site.store.create_tier_c_proposal(
        registry=site.registry if registry is ... else registry,
        proposal_id=proposal_id,
        device_id="edge-1",
        action="open_protected_circuit",
        zone_id="zone-1",
        outcome="open",
        safe_default_action="notify_operator",
        binding_digest="sha256:" + "0" * 64,
        authority_json=AUTHORITY,
        created_at_ms=now,
        expires_at_ms=now + 600_000,
    )
    assert created == "committed"


async def _epoch(site: Site) -> str:
    def read() -> str:
        conn = site.store._conn
        assert conn is not None
        return site.registry.current_epoch(conn)

    return await site.store._run_write(read)


async def _reply(site: Site, key: str = "owner", **over: Any) -> dict[str, Any]:
    reply = {
        "v": 2,
        "site_id": "site-1",
        "device_id": "edge-1",
        "identity_epoch": await _epoch(site),
        "proposal_id": PROPOSAL,
        "authority_snapshot_digest": DIGEST,
        "reply": "yes",
        "client_nonce": b64(bytes(range(16))),
    } | over
    signature = _private(key).sign(
        signing_input((("ed25519", b""),), reply_message(reply))
    )
    return reply | {"app_signatures": ["ed25519:" + b64(signature)]}


def _spki(key: str = "owner") -> str:
    return b64(SPKI_PREFIX + _raw(_private(key)))


async def _admit(site: Site, key: str) -> str:
    return await site.store.admit_tier_c_approval(
        PROPOSAL,
        binding_digest="sha256:" + "0" * 64,
        authority_json=AUTHORITY,
        reservation_ceiling=8,
        ingress_channel=LAN_CHANNEL,
        ingress_from=_spki(),
        ingress_message_id=key,
        operator_response=f"YES-{PROPOSAL}",
        registry=site.registry,
        presented=_spki(),
        authenticated=True,
    )


async def _seeded(store: StateStore) -> tuple[Site, str]:
    site = Site(store)
    owner = await site.seeded()
    await _open(site)
    return site, owner


async def test_a_republished_reply_is_recorded_once(store: StateStore) -> None:
    site, _ = await _seeded(store)
    reply = await _reply(site)
    assert await store.record_lan_reply(reply, _spki(), site.registry) == "recorded"
    assert (
        await store.record_lan_reply(dict(reply), _spki(), site.registry) == "duplicate"
    )
    other = await _reply(site, reply="no")
    assert (
        await store.record_lan_reply(other, _spki(), site.registry) == "nonce_conflict"
    )


async def test_a_reply_for_no_open_proposal_is_not_recorded(store: StateStore) -> None:
    site, _ = await _seeded(store)
    reply = await _reply(site, proposal_id="ZZ99ZZ99")
    assert await store.record_lan_reply(reply, _spki(), site.registry) == "not_open"


async def test_a_proposal_holds_a_bounded_number_of_replies(store: StateStore) -> None:
    site, _ = await _seeded(store)
    for n in range(LAN_REPLIES_PER_PROPOSAL):
        reply = await _reply(site, client_nonce=b64(bytes([n]) * 16))
        assert await store.record_lan_reply(reply, _spki(), site.registry) == "recorded"
    extra = await _reply(site, client_nonce=b64(b"\xff" * 16))
    assert await store.record_lan_reply(extra, _spki(), site.registry) == "full"


async def test_a_reply_without_key_members_is_malformed(store: StateStore) -> None:
    site, _ = await _seeded(store)
    reply = await _reply(site)
    del reply["client_nonce"]
    assert await store.record_lan_reply(reply, _spki(), site.registry) == "malformed"


async def test_a_passing_yes_surfaces_once_and_is_admitted(store: StateStore) -> None:
    site, owner = await _seeded(store)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
    assert surfaced is not None and surfaced.answer == "yes"
    assert await store.consume_lan_reply(PROPOSAL, site.registry) is None
    assert await _admit(site, surfaced.key) == "committed"
    proposal = await store.get_tier_c_proposal(PROPOSAL)
    assert proposal is not None
    assert proposal["admitted_credential_id"] == owner
    assert proposal["ingress_channel"] == LAN_CHANNEL
    # Committed: a later admission of the same reply is only a duplicate.
    assert await _admit(site, surfaced.key) == "duplicate"


async def test_a_reply_refused_now_is_never_recorded(store: StateStore) -> None:
    site, _ = await _seeded(store)
    for n in range(LAN_REPLIES_PER_PROPOSAL + 1):
        forged = await _reply(site, key="stranger", client_nonce=b64(bytes([n]) * 16))
        assert await store.record_lan_reply(
            forged, _spki("stranger"), site.registry
        ) == ("refused")
    # Unsigned junk holds no slot: the owner's reply is still recorded.
    assert await store.record_lan_reply(await _reply(site), _spki(), site.registry) == (
        "recorded"
    )


async def test_a_refused_reply_is_consumed_and_never_surfaced(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)

    def tamper() -> None:
        conn = store._conn
        assert conn is not None
        conn.execute(
            "UPDATE lan_tier_c_replies SET reply_json ="
            " replace(reply_json, '\"yes\"', '\"no\"')"
        )
        conn.commit()

    await store._run_write(tamper)
    assert await store.consume_lan_reply(PROPOSAL, site.registry) is None
    late = await _reply(site, client_nonce=b64(b"\x01" * 16))
    await store.record_lan_reply(late, _spki(), site.registry)
    surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
    assert surfaced is not None and surfaced.answer == "yes"


async def test_a_signed_no_surfaces_as_a_no(store: StateStore) -> None:
    site, _ = await _seeded(store)
    await store.record_lan_reply(await _reply(site, reply="no"), _spki(), site.registry)
    surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
    assert surfaced is not None and surfaced.answer == "no"
    # A no never approves, even when presented to admission.
    assert await _admit(site, surfaced.key) == "refused:proposal_mismatch"


@pytest.mark.parametrize(
    "key", ["lan:999", "lan:", "lan:x", "sms:1", "", "lan:\u00b2", "lan:\u0661"]
)
async def test_admission_of_an_unrecorded_key_is_refused(
    store: StateStore, key: str
) -> None:
    site, _ = await _seeded(store)
    # Row 1 holds a passing yes: only its own key may name it.
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    assert await _admit(site, key) == "refused:credential_unavailable"
    proposal = await store.get_tier_c_proposal(PROPOSAL)
    assert proposal is not None and proposal["decision_state"] == "proposed"


async def test_admission_decides_the_recorded_bytes_again(store: StateStore) -> None:
    site, _ = await _seeded(store)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
    assert surfaced is not None

    def tamper() -> None:
        conn = store._conn
        assert conn is not None
        conn.execute(
            "UPDATE lan_tier_c_replies SET reply_json ="
            " replace(reply_json, '\"yes\"', '\"no\"')"
        )
        conn.commit()

    await store._run_write(tamper)
    assert await _admit(site, surfaced.key) == "refused:bad_signature"


async def test_a_closed_proposal_drops_its_recorded_replies(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
    assert surfaced is not None
    assert await _admit(site, surfaced.key) == "committed"
    # The proposal is no longer open: a republish after commit records nothing.
    assert (
        await store.record_lan_reply(await _reply(site), _spki(), site.registry)
        == "not_open"
    )

    def count() -> int:
        conn = store._conn
        assert conn is not None
        return int(
            conn.execute("SELECT count(*) FROM lan_tier_c_replies").fetchone()[0]
        )

    assert await store._run_write(count) == 0


async def test_the_listener_hears_a_lan_reply_only_while_the_relay_runs(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    unread = {"reply_code": "AB12CD34", "ingresses": frozenset()}
    assert await next_approver_reply(store, (), 0, 0.0, PROPOSAL, **unread) is None
    heard = await next_approver_reply(
        store, (), 0, 1.0, PROPOSAL, lan_registry=lambda: site.registry, **unread
    )
    assert heard is not None
    assert heard.body == f"YES-{PROPOSAL}"
    assert heard.channel == LAN_CHANNEL
    assert heard.from_number == _spki()
    assert heard.provider_message_id.startswith("lan:")


async def test_the_registry_is_lent_to_the_listener_only_while_the_relay_runs(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    service = RegistryService(store, site.registry)
    assert lan_reply_source(None)() is None
    assert lan_reply_source(lambda: None)() is None
    assert lan_reply_source(lambda: service)() is None
    service.lan_replies = True
    assert lan_reply_source(lambda: service)() is site.registry


async def test_a_proposal_opened_without_a_cutoff_hears_no_lan_reply(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    await _open(site, registry=None)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    assert await store.consume_lan_reply(PROPOSAL, site.registry) is None


async def test_a_reply_for_another_proposal_never_admits_this_one(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    await _open(site, OTHER)
    await store.record_lan_reply(
        await _reply(site, proposal_id=OTHER), _spki(), site.registry
    )
    surfaced = await store.consume_lan_reply(OTHER, site.registry)
    assert surfaced is not None and surfaced.answer == "yes"
    assert await _admit(site, surfaced.key) == "refused:proposal_mismatch"


@pytest.mark.parametrize("reply", [[1], "yes", None, 7])
async def test_a_reply_that_is_no_object_is_malformed(
    store: StateStore, reply: Any
) -> None:
    site, _ = await _seeded(store)
    assert await store.record_lan_reply(reply, _spki(), site.registry) == "malformed"


async def test_a_proposal_opened_in_another_epoch_is_not_open(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)

    def read(epoch_of: Any) -> Any:
        conn = store._conn
        assert conn is not None
        return open_proposal(conn, PROPOSAL, epoch_of(conn))

    assert await store._run_write(read, site.registry.current_epoch) is not None
    assert await store._run_write(read, lambda conn: "sha256:" + "f" * 64) is None


async def test_an_unavailable_registry_refuses_a_reply_and_raises_nothing(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, _ = await _seeded(store)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    late = await _reply(site, client_nonce=b64(b"\x02" * 16))

    def unavailable(*_: Any) -> Any:
        raise RegistryRefusedError("registry_unavailable")

    monkeypatch.setattr(site.registry, "current_epoch", unavailable)
    monkeypatch.setattr(site.registry, "active_lan_credentials", unavailable)
    assert await store.record_lan_reply(late, _spki(), site.registry) == "refused"
    assert await store.consume_lan_reply(PROPOSAL, site.registry) is None
