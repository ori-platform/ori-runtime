# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A `no` is admitted as an approval is, and recorded as the proposal's end.

tier-c-approvers/v2 amends v1's Proposal cutoff and admission: a registry
credential's `no` passes the same mapping and cutoff, in the transaction that
closes the proposal `rejected`, and the row records whose reply ended it. A
`no` that fails either is no reply of record: nothing changes, and the
proposal runs to its expiry. Each case runs the real dispatcher, or the real
store, against a real SQLite store and registry.
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.reasoning import tier_c_admission as adm
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.tier_c_approvers import LAN_CHANNEL
from ori.security.approvers.forms import b64, signed_preimage
from ori.security.approvers.registry import (
    REVOKE_DOMAIN,
    ApproverRegistry,
    read_header,
)
from ori.state.store import StateStore
from tests.approvers_seed import (
    SeededRegistry,
    _enrol_sms,
    admitting,
    seed_sms_approver,
)
from tests.test_approver_registry_engine import ANCHOR_SEED, Site, _raw
from tests.test_lan_reply_admission import (
    AUTHORITY,
    PROPOSAL,
    _epoch,
    _open,
    _reply,
    _spki,
)
from tests.test_tier_c_governed_approval import (
    _dispatcher,
    _Operator,
    _propose,
    _settle,
)

pytestmark = pytest.mark.asyncio

_RECORDED = (
    "decision_state",
    "ingress_channel",
    "ingress_from",
    "admitted_credential_id",
    "admitted_identity_epoch",
    "admitted_registry_revision",
)


class _OneNo(_Operator):
    """Answers `NO` once, then nothing."""

    def __init__(self) -> None:
        super().__init__(reply="NO")
        self.answered = False

    async def listen_for_response(
        self, *, from_number: str, timeout_seconds: int
    ) -> str | None:
        if self.answered:
            await asyncio.sleep(timeout_seconds)
            return None
        reply = await super().listen_for_response(
            from_number=from_number, timeout_seconds=timeout_seconds
        )
        self.answered = True
        return reply


async def _header(store: StateStore) -> tuple[str, int]:
    def read(conn: sqlite3.Connection) -> tuple[str, int]:
        header = read_header(conn)
        assert header is not None
        return header.identity_epoch, header.revision

    return await store._run_read(read)


async def _revoke(store: StateStore, seeded: SeededRegistry) -> None:
    signer = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED)
    epoch, _ = await _header(store)
    document: dict[str, Any] = {
        "v": 1,
        "device_id": "edge-1",
        "site_id": "site-1",
        "identity_epoch": epoch,
        "revision": 1,
        "targets": [f"credential:{seeded.sms_credential}"],
        "signing_key": "ed25519:" + b64(_raw(signer)),
    }
    document["signature"] = b64(
        signer.sign(signed_preimage(REVOKE_DOMAIN, {**document, "signature": ""}))
    )
    outcome = await store.run_approver_operation(
        seeded.registry, "revoke", {"document": document}
    )
    assert outcome.result["status"] == "revoked", outcome.result


def _seeded(dispatcher: ActionDispatcher) -> SeededRegistry:
    assert dispatcher._approvers is not None
    seeded = dispatcher._approvers()
    assert isinstance(seeded, SeededRegistry)
    return seeded


async def _row(store: StateStore, proposal_id: str) -> dict[str, Any]:
    row = await store.get_tier_c_proposal(proposal_id)
    assert row is not None
    return row


async def test_an_eligible_no_is_recorded_and_survives_a_restart(
    tmp_path: Path,
) -> None:
    path = str(tmp_path / "s.db")
    journal: list[str] = []
    store = StateStore(path)
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _OneNo(), journal)
        seeded = _seeded(dispatcher)
        started = time.monotonic()
        outcome = await _propose(dispatcher, store)
        # The admitted `no` ends the wait, well inside the 30 s window.
        assert time.monotonic() - started < 10
        await _settle(dispatcher)
        epoch, revision = await _header(store)
        intents = await store.get_tier_c_safe_default_intents()
        decisions = await store.get_tier_c_decision_log()
    finally:
        await store.close()
    assert outcome.approved is False and "act:trip_relay" not in journal
    assert outcome.action_taken == "log_to_dashboard"
    assert [d["operator_decision"] for d in decisions] == ["rejected"]
    assert dispatcher._decision_records_lost == 0
    assert journal == ["act:log_to_dashboard"]
    assert [i["proposal_id"] for i in intents] == [outcome.proposal_id]
    expected = {
        "decision_state": adm.REJECTED,
        "ingress_channel": "sms",
        "ingress_from": seeded.sms_value,
        "admitted_credential_id": seeded.sms_credential,
        "admitted_identity_epoch": epoch,
        "admitted_registry_revision": revision,
    }

    store = StateStore(path)
    await store.open()
    try:
        restarted = await _dispatcher(store, _Operator(reply=None), [])
        counts = await restarted.recover_tier_c_at_start(store)
        await _settle(restarted)
        row = await _row(store, str(outcome.proposal_id))
        records = await store.get_tier_c_proposal_records(str(outcome.proposal_id))
    finally:
        await store.close()
    assert counts["aborted_proposals"] == 0
    assert {k: row[k] for k in _RECORDED} == expected
    assert records == [adm.PROPOSED, adm.REJECTED]


async def test_a_no_from_a_revoked_credential_ends_nothing(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    operator = _OneNo()
    try:
        dispatcher = await _dispatcher(store, operator, [])
        seeded = _seeded(dispatcher)
        # Revoked after the proposal opened, before its approver answers.
        operator.delay_s = 0.2
        task = asyncio.create_task(_propose(dispatcher, store, timeout=1))
        while not operator.proposals:
            await asyncio.sleep(0.005)
        await _revoke(store, seeded)
        await asyncio.sleep(0.4)
        open_row = await _row(store, operator.proposals[0])
        outcome = await task
        await _settle(dispatcher)
        row = await _row(store, str(outcome.proposal_id))
    finally:
        await store.close()
    assert operator.answered
    assert open_row["decision_state"] == adm.PROPOSED
    assert outcome.approved is False
    assert row["decision_state"] == adm.PROPOSAL_EXPIRED
    assert row["admitted_credential_id"] is None
    assert row["ingress_channel"] in ("", None)


async def test_a_revocation_committed_first_refuses_the_no(tmp_path: Path) -> None:
    holder: dict[str, SeededRegistry] = {}
    answers: list[str] = []

    class _RevokingFirst(StateStore):
        async def refuse_tier_c_proposal(
            self,
            proposal_id: str,
            *,
            ingress_channel: str = "",
            ingress_from: str = "",
            ingress_message_id: str = "",
            operator_response: str = "",
            registry: ApproverRegistry | None = None,
            presented: str = "",
            authenticated: bool = False,
        ) -> str:
            await _revoke(self, holder["seeded"])
            answer = await super().refuse_tier_c_proposal(
                proposal_id,
                ingress_channel=ingress_channel,
                ingress_from=ingress_from,
                ingress_message_id=ingress_message_id,
                operator_response=operator_response,
                registry=registry,
                presented=presented,
                authenticated=authenticated,
            )
            answers.append(answer)
            return answer

    store = _RevokingFirst(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _OneNo(), [])
        holder["seeded"] = _seeded(dispatcher)
        outcome = await _propose(dispatcher, store, timeout=1)
        await _settle(dispatcher)
        row = await _row(store, str(outcome.proposal_id))
    finally:
        await store.close()
    assert answers == ["refused:credential_unavailable"]
    assert row["decision_state"] == adm.PROPOSAL_EXPIRED
    assert row["admitted_credential_id"] is None


async def test_a_no_heard_after_the_deadline_ends_nothing(tmp_path: Path) -> None:
    """The deadline is checked before admission, for a `no` as for a `yes`."""
    late = {"s": 0.0}
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _OneNo(), [])
        clock, phone_code = dispatcher._clock, dispatcher._phone_code

        def heard(inbound: object, console: bool, proposal_id: str) -> str | None:
            # Called once a reply is heard, before its admission.
            late["s"] = 3600.0
            return phone_code(inbound, console, proposal_id)

        dispatcher._phone_code = heard  # type: ignore[method-assign]
        dispatcher._clock = lambda: clock() + late["s"]
        outcome = await _propose(dispatcher, store)
        await _settle(dispatcher)
        row = await _row(store, str(outcome.proposal_id))
    finally:
        await store.close()
    assert late["s"] > 0
    assert row["decision_state"] == adm.PROPOSAL_EXPIRED
    assert row["admitted_credential_id"] is None


@pytest.mark.parametrize("registry", [True, False], ids=["registry", "no-registry"])
async def test_a_console_no_is_no_reply_of_record(
    tmp_path: Path, registry: bool
) -> None:
    """The console presents no registry credential, and with no registry
    there is none to present: its `no` ends nothing."""
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    heard: list[str] = []
    try:
        dispatcher = await _dispatcher(store, _Operator(reply=None), [])
        if not registry:
            dispatcher._approvers = lambda: None
        dispatcher._local_console_enabled = True
        dispatcher._tier_c_comms_available = lambda: False  # type: ignore[method-assign]

        async def listen(
            *, store: object, from_number: str, timeout_seconds: int, proposal_id: str
        ) -> str | None:
            if heard:
                await asyncio.sleep(timeout_seconds)
                return None
            heard.append(proposal_id)
            return f"NO-{proposal_id}"

        dispatcher._listen_for_local_console_response = listen  # type: ignore[method-assign]
        outcome = await _propose(dispatcher, store, timeout=1)
        await _settle(dispatcher)
        row = await _row(store, str(outcome.proposal_id))
    finally:
        await store.close()
    assert heard == [outcome.proposal_id]
    assert outcome.approved is False
    assert row["decision_state"] == adm.PROPOSAL_EXPIRED
    assert row["admitted_credential_id"] is None


async def test_a_no_after_the_proposal_closed_changes_nothing(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        dispatcher = await _dispatcher(store, _Operator(reply=None), [])
        seeded = _seeded(dispatcher)
        outcome = await _propose(dispatcher, store, timeout=1)
        await _settle(dispatcher)
        pid = str(outcome.proposal_id)
        before = await _row(store, pid)
        records = await store.get_tier_c_proposal_records(pid)
        answer = await store.refuse_tier_c_proposal(pid, **admitting(seeded))
        after = await _row(store, pid)
        records_after = await store.get_tier_c_proposal_records(pid)
        unknown = await store.refuse_tier_c_proposal("ZZ99ZZ99", **admitting(seeded))
    finally:
        await store.close()
    assert before["decision_state"] == adm.PROPOSAL_EXPIRED
    assert answer == "closed:proposal_expired"
    assert after == before and records_after == records
    assert unknown == "closed:none"


async def test_a_second_no_after_a_rejection_changes_nothing(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        seeded = await seed_sms_approver(store)
        site = Site(store)
        await _open(site)
        first = await store.refuse_tier_c_proposal(PROPOSAL, **admitting(seeded))
        before = await _row(store, PROPOSAL)
        again = await store.refuse_tier_c_proposal(PROPOSAL, **admitting(seeded))
        after = await _row(store, PROPOSAL)
        intents = await store.get_tier_c_safe_default_intents()
    finally:
        await store.close()
    assert first == "rejected" and again == "closed:rejected"
    assert after == before
    assert before["admitted_credential_id"] == seeded.sms_credential
    assert len(intents) == 1


async def test_an_unauthenticated_or_unknown_no_changes_nothing(
    tmp_path: Path,
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        seeded = await seed_sms_approver(store)
        await _open(Site(store))
        before = await _row(store, PROPOSAL)
        unauthenticated = await store.refuse_tier_c_proposal(
            PROPOSAL, **{**admitting(seeded), "authenticated": False}
        )
        stranger = await store.refuse_tier_c_proposal(
            PROPOSAL, **{**admitting(seeded), "presented": "+2348099999999"}
        )
        no_registry = await store.refuse_tier_c_proposal(
            PROPOSAL, **{**admitting(seeded), "registry": None}
        )
        after = await _row(store, PROPOSAL)
        intents = await store.get_tier_c_safe_default_intents()
    finally:
        await store.close()
    assert unauthenticated == "refused:ingress_unauthenticated"
    assert stranger == "refused:credential_unavailable"
    assert no_registry == "refused:registry_unavailable"
    assert after == before and intents == []


async def test_a_no_from_a_credential_enrolled_after_the_proposal_ends_nothing(
    tmp_path: Path,
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        site = Site(store)
        owner = await site.seeded()
        await _open(site)
        late = await _enrol_sms(site, owner, "+2348011111111")
        before = await _row(store, PROPOSAL)
        answer = await store.refuse_tier_c_proposal(PROPOSAL, **admitting(late))
        after = await _row(store, PROPOSAL)
    finally:
        await store.close()
    assert answer == "refused:enrolled_after_proposal"
    assert after == before


def _lan_refusal(key: str) -> dict[str, Any]:
    return {
        "ingress_channel": LAN_CHANNEL,
        "ingress_from": _spki(),
        "ingress_message_id": key,
        "operator_response": f"NO-{PROPOSAL}",
        "presented": _spki(),
        "authenticated": True,
    }


async def test_a_signed_lan_no_is_recorded_with_its_credential(
    tmp_path: Path,
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        site = Site(store)
        owner = await site.seeded()
        await _open(site)
        await store.record_lan_reply(
            await _reply(site, reply="no"), _spki(), site.registry
        )
        surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
        assert surfaced is not None and surfaced.answer == "no"
        answer = await store.refuse_tier_c_proposal(
            PROPOSAL, registry=site.registry, **_lan_refusal(surfaced.key)
        )
        row = await _row(store, PROPOSAL)
        epoch = await _epoch(site)
    finally:
        await store.close()
    assert answer == "rejected"
    assert row["decision_state"] == adm.REJECTED
    assert row["ingress_channel"] == LAN_CHANNEL
    assert row["admitted_credential_id"] == owner
    assert row["admitted_identity_epoch"] == epoch


async def test_a_lan_yes_is_never_recorded_as_a_refusal(tmp_path: Path) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        site = Site(store)
        await site.seeded()
        await _open(site)
        await store.record_lan_reply(await _reply(site), _spki(), site.registry)
        surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
        assert surfaced is not None and surfaced.answer == "yes"
        before = await _row(store, PROPOSAL)
        answer = await store.refuse_tier_c_proposal(
            PROPOSAL, registry=site.registry, **_lan_refusal(surfaced.key)
        )
        after = await _row(store, PROPOSAL)
        approved = await store.admit_tier_c_approval(
            PROPOSAL,
            binding_digest="sha256:" + "0" * 64,
            authority_json=AUTHORITY,
            reservation_ceiling=8,
            registry=site.registry,
            **{**_lan_refusal(surfaced.key), "operator_response": f"YES-{PROPOSAL}"},
        )
    finally:
        await store.close()
    assert answer == "refused:proposal_mismatch"
    assert after == before
    assert approved == "committed"
