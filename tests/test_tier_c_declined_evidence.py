# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A declined Tier C proposal is attested as a TIER_C_DECLINED row.

evidence/v3, *Declined Tier C proposals*: one row per proposal that closes in
one of five decision states, appended after its safe default settles, at
emission by the process that decided it and late by a later one, never twice,
and never at the cost of the decision or the safe default.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.reasoning import tier_c_admission as adm
from ori.reasoning import tier_c_declined
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.tier_c_declined import (
    attest_declined_snapshot,
    read_declined_left_unattested,
)
from ori.runtime import OriRuntime
from ori.security.evidence.canonical import canonical_json
from ori.security.evidence.chain import SCHEMA_VERSION, declined_event_id
from ori.security.evidence.declined import (
    DECLINED_EVENT_TYPE,
    DeclinedUnavailableError,
    declined_payload,
)
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.approvers_seed import admitting, answering_approver, seed_sms_approver
from tests.evidence.test_v2_vectors import _declined_rule_violated
from tests.test_tier_c_governed_approval import (
    DEVICE,
    ZONE,
    _facts,
    _Operator,
    _propose,
    _settle,
)
from tests.waiting import DEADLINE_S, settle, wait_until

CORPUS = Path(__file__).parent / "vectors" / "evidence" / "chain-row-v3.json"
SNAPSHOT = json.dumps(
    {"action": "trip_relay", "outcome": "open_protected_circuit", "zone_id": ZONE}
)


async def _attestor(
    tmp_path: Path, device_id: str = DEVICE
) -> FirstPartyEvidenceAttestor:
    attestor = FirstPartyEvidenceAttestor(
        db_path=str(tmp_path / "evidence.db"),
        key_path=str(tmp_path / "evidence.key"),
        device_secret="install-secret-for-declined-tests",
        device_id=device_id,
    )
    assert await attestor.start()
    return attestor


def _declined_rows(tmp_path: Path) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(tmp_path / "evidence.db"))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM evidence_chain WHERE event_type = 'TIER_C_DECLINED'"
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def _conforming(row: dict[str, Any]) -> dict[str, Any]:
    payload = json.loads(row["payload_json"])
    assert _declined_rule_violated(row["event_type"], payload) is None, payload
    assert row["event_id"] == declined_event_id(DEVICE, payload["proposal_id"])
    return dict(payload)


async def _scan(attestor: FirstPartyEvidenceAttestor, store: StateStore) -> None:
    """What a start does: read what earlier processes left, then sign it."""
    await attest_declined_snapshot(
        attestor, await read_declined_left_unattested(store, attestor.device_id)
    )


async def _dispatcher(
    store: StateStore,
    operator: _Operator,
    journal: list[str],
    attestor: FirstPartyEvidenceAttestor,
    *,
    safe_default_ok: bool = True,
) -> ActionDispatcher:
    holder = {"facts": _facts()}
    seeded = await answering_approver(store, operator)
    dispatcher = ActionDispatcher(
        state_store=store,
        alert_sender=operator,
        config={"operator_contact": "+2348000000000", "relay_enabled": True},
        authority_facts=lambda zone_id=None: holder["facts"],
        approvers=lambda: seeded,
        evidence_attestor=attestor,
    )
    dispatcher.facts_holder = holder  # type: ignore[attr-defined]

    async def act(*_a: object, **_k: object) -> bool:
        journal.append("act:trip_relay")
        return True

    async def safe_default(*_a: object, **_k: object) -> bool:
        journal.append("act:log_to_dashboard")
        return safe_default_ok

    dispatcher.register_executor("trip_relay", act)
    dispatcher.register_executor("log_to_dashboard", safe_default)
    return dispatcher


async def _left_open(path: str, proposal_id: str = "P1AB2CD3") -> None:
    """An open proposal a previous process left behind."""
    store = StateStore(path)
    await store.open()
    try:
        seeded = await seed_sms_approver(store)
        assert (
            await store.create_tier_c_proposal(
                registry=seeded.registry,
                proposal_id=proposal_id,
                device_id=DEVICE,
                action="trip_relay",
                target="relay-gpio-26",
                zone_id=ZONE,
                outcome="open_protected_circuit",
                safe_default_action="log_to_dashboard",
                binding_digest="sha256:" + "b" * 64,
                authority_json=SNAPSHOT,
                created_at_ms=now_ms(),
                expires_at_ms=now_ms() + 300_000,
            )
            == "committed"
        )
    finally:
        await store.close()


class TestEachDecisionIsAttested:
    @pytest.mark.parametrize("safe_default_ok", [True, False])
    async def test_an_unanswered_proposal_is_attested_expired(
        self, tmp_path: Path, safe_default_ok: bool
    ) -> None:
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []
        try:
            dispatcher = await _dispatcher(
                store,
                _Operator(delay_s=1.3),
                journal,
                attestor,
                safe_default_ok=safe_default_ok,
            )
            outcome = await _propose(dispatcher, store, timeout=1)
            await _settle(dispatcher)
            (proposal,) = await store.get_tier_c_proposals()
            decided = await store.get_settled_declined_tier_c_proposals(
                outcome.proposal_id, device_id=DEVICE
            )
        finally:
            await store.close()
            attestor.close()
        assert proposal["decision_state"] == adm.PROPOSAL_EXPIRED
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload == {
            "kind": "tier_c_declined",
            "attestation": "at_emission",
            "proposal_id": outcome.proposal_id,
            "decision": adm.PROPOSAL_EXPIRED,
            "proposed": {
                "action": "trip_relay",
                "outcome": "open_protected_circuit",
                "zone_id": ZONE,
            },
            "safe_default": {"action": "log_to_dashboard", "executed": safe_default_ok},
        }
        # The decision's own time, never the write's.
        assert row["emitted_at_ms"] == decided[0]["decision_recorded_at_ms"]
        assert row["created_at_ms"] >= row["emitted_at_ms"]

    async def test_a_changed_binding_is_attested_with_the_reply_of_record(
        self, tmp_path: Path
    ) -> None:
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        attestor = await _attestor(tmp_path)
        operator = _Operator(delay_s=0.05)
        try:
            dispatcher = await _dispatcher(store, operator, [], attestor)
            task = asyncio.create_task(_propose(dispatcher, store))
            await wait_until(lambda: operator.proposals, what="operator.proposals")
            dispatcher.facts_holder["facts"] = _facts(binding="sha256:" + "c" * 64)  # type: ignore[attr-defined]
            await asyncio.wait_for(task, 10)
            await _settle(dispatcher)
            (proposal,) = await store.get_tier_c_proposals()
        finally:
            await store.close()
            attestor.close()
        assert proposal["decision_state"] == adm.APPROVAL_BINDING_CHANGED
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["decision"] == adm.APPROVAL_BINDING_CHANGED
        assert payload["replied_by"] == {
            "kind": "registry_credential",
            "credential_id": proposal["admitted_credential_id"],
            "identity_epoch": proposal["admitted_identity_epoch"],
            "registry_revision": proposal["admitted_registry_revision"],
            "channel": "sms",
        }

    async def test_an_unresolved_outcome_is_attested_blocked(
        self, tmp_path: Path
    ) -> None:
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        attestor = await _attestor(tmp_path)
        operator = _Operator(delay_s=0.3)
        try:
            dispatcher = await _dispatcher(store, operator, [], attestor)
            task = asyncio.create_task(_propose(dispatcher, store))
            await wait_until(lambda: operator.proposals, what="operator.proposals")
            # An approval of the same outcome on the same zone, now unresolved.
            seeded = await seed_sms_approver(store)
            assert (
                await store.create_tier_c_proposal(
                    registry=seeded.registry,
                    proposal_id="E4RL1ER0",
                    device_id=DEVICE,
                    action="trip_relay",
                    target="relay-gpio-26",
                    zone_id=ZONE,
                    outcome="open_protected_circuit",
                    safe_default_action="log_to_dashboard",
                    binding_digest="sha256:" + "b" * 64,
                    authority_json=SNAPSHOT,
                    created_at_ms=now_ms(),
                    expires_at_ms=now_ms() + 300_000,
                )
                == "committed"
            )
            assert (
                await store.admit_tier_c_approval(
                    "E4RL1ER0",
                    binding_digest="sha256:" + "b" * 64,
                    authority_json=SNAPSHOT,
                    reservation_ceiling=64,
                    **admitting(seeded),
                )
                == "committed"
            )
            await store.advance_tier_c_proposal(
                "E4RL1ER0",
                adm.DISPATCH_OUTCOME_UNKNOWN,
                from_states=(adm.APPROVED_PENDING_DISPATCH,),
            )
            outcome = await asyncio.wait_for(task, 10)
            await _settle(dispatcher)
            proposal = await store.get_tier_c_proposal(outcome.proposal_id)
        finally:
            await store.close()
            attestor.close()
        assert proposal is not None
        assert proposal["decision_state"] == adm.PROPOSAL_BLOCKED_UNCERTAIN_OUTCOME
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["decision"] == adm.PROPOSAL_BLOCKED_UNCERTAIN_OUTCOME
        assert payload["replied_by"]["kind"] == "registry_credential"
        assert (
            payload["replied_by"]["credential_id"] == proposal["admitted_credential_id"]
        )

    async def test_a_rejection_is_attested_with_its_refuser(
        self, tmp_path: Path
    ) -> None:
        """A no is admitted as a yes is, so `rejected` carries the credential
        that refused as its required `replied_by`."""
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []
        try:
            dispatcher = await _dispatcher(store, _Operator("NO"), journal, attestor)
            outcome = await asyncio.wait_for(_propose(dispatcher, store), 10)
            await _settle(dispatcher)
            (proposal,) = await store.get_tier_c_proposals()
        finally:
            await store.close()
            attestor.close()
        assert proposal["decision_state"] == adm.REJECTED
        assert journal == ["act:log_to_dashboard"]
        assert outcome.approved is False
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["decision"] == adm.REJECTED
        assert payload["replied_by"]["kind"] == "registry_credential"
        assert (
            payload["replied_by"]["credential_id"] == proposal["admitted_credential_id"]
        )

    async def test_a_restart_abort_is_attested_at_emission_once(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        path = str(tmp_path / "s.db")
        await _left_open(path)
        caplog.set_level(logging.WARNING)
        for _ in range(2):
            store = StateStore(path)
            await store.open()
            attestor = await _attestor(tmp_path)
            try:
                await _scan(attestor, store)
                dispatcher = await _dispatcher(store, _Operator(), [], attestor)
                await dispatcher.recover_tier_c_at_start(store)
                await _settle(dispatcher)
            finally:
                await store.close()
                attestor.close()
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["decision"] == adm.PROPOSAL_ABORTED_RESTART
        assert payload["attestation"] == "at_emission"
        # The later start finds the row and signs nothing, rather than failing.
        assert not [r for r in caplog.records if "declined" in r.getMessage()]

    async def test_a_settled_proposal_with_no_row_is_attested_late(
        self, tmp_path: Path
    ) -> None:
        path = str(tmp_path / "s.db")
        await _left_open(path)
        store = StateStore(path)
        await store.open()
        try:
            # The process that decided it stopped after its safe default settled.
            await store.advance_tier_c_proposal(
                "P1AB2CD3",
                adm.PROPOSAL_EXPIRED,
                from_states=(adm.PROPOSED,),
                safe_default_action="log_to_dashboard",
            )
            await store.mark_tier_c_safe_default_intent("P1AB2CD3", "failed")
            attestor = await _attestor(tmp_path)
            await _scan(attestor, store)
            await _scan(attestor, store)
            attestor.close()
        finally:
            await store.close()
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["attestation"] == "reconciled_late"
        assert payload["safe_default"] == {
            "action": "log_to_dashboard",
            "executed": False,
        }

    async def test_a_pending_intent_resumed_at_restart_is_attested_late(
        self, tmp_path: Path
    ) -> None:
        path = str(tmp_path / "s.db")
        await _left_open(path)
        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []
        try:
            # Decided by an earlier process, which stopped before the safe default.
            await store.advance_tier_c_proposal(
                "P1AB2CD3",
                adm.PROPOSAL_EXPIRED,
                from_states=(adm.PROPOSED,),
                safe_default_action="log_to_dashboard",
            )
            await _scan(attestor, store)
            assert _declined_rows(tmp_path) == []
            dispatcher = await _dispatcher(store, _Operator(), journal, attestor)
            await dispatcher.recover_tier_c_at_start(store)
            await _settle(dispatcher)
        finally:
            await store.close()
            attestor.close()
        assert journal == ["act:log_to_dashboard"]
        (row,) = _declined_rows(tmp_path)
        assert _conforming(row)["attestation"] == "reconciled_late"


class TestAReplacementIdentitySignsNoRetiredProposal:
    """The state store outlives `device.id`; a proposal names who opened it."""

    async def test_neither_a_settled_nor_an_aborted_one_is_attested(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        path = str(tmp_path / "s.db")
        await _left_open(path, "P1AB2CD3")
        await _left_open(path, "P2AB2CD3")
        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path, "replacement-device")
        journal: list[str] = []
        try:
            await store.advance_tier_c_proposal(
                "P1AB2CD3",
                adm.PROPOSAL_EXPIRED,
                from_states=(adm.PROPOSED,),
                safe_default_action="log_to_dashboard",
            )
            await store.mark_tier_c_safe_default_intent("P1AB2CD3", "executed")
            await _scan(attestor, store)
            dispatcher = await _dispatcher(store, _Operator(), journal, attestor)
            await dispatcher.recover_tier_c_at_start(store)
            await _settle(dispatcher)
            runtime = OriRuntime(config_path=str(tmp_path / "ori.yaml"))
            runtime._state_store, runtime._evidence_attestor = store, attestor
            with caplog.at_level(logging.WARNING):
                await runtime._reconcile_pending_attestations()
            aborted = await store.get_tier_c_proposal("P2AB2CD3")
            theirs = await store.get_settled_declined_tier_c_proposals(device_id=DEVICE)
            assert await store.count_foreign_declined_tier_c_proposals(DEVICE) == 0
            for other in ("replacement-device", ""):
                assert (
                    await store.get_settled_declined_tier_c_proposals(device_id=other)
                    == []
                )
            # The signer refuses alone what the query leaves out.
            await attest_declined_snapshot(attestor, theirs)
        finally:
            await store.close()
            attestor.close()
        # The safety outcome is unchanged: closed, and its safe default ran.
        assert aborted is not None
        assert aborted["decision_state"] == adm.PROPOSAL_ABORTED_RESTART
        assert journal == ["act:log_to_dashboard"]
        assert len(theirs) == 2
        assert "2 declined proposal(s) of another device identity" in caplog.text
        assert "2 declined proposal(s) cannot be attested" in caplog.text
        assert _declined_rows(tmp_path) == []

        # The identity that opened them attests both from the same store.
        (tmp_path / "evidence.db").unlink()
        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path)
        try:
            await _scan(attestor, store)
        finally:
            await store.close()
            attestor.close()
        assert {
            _conforming(row)["proposal_id"] for row in _declined_rows(tmp_path)
        } == {
            "P1AB2CD3",
            "P2AB2CD3",
        }


class TestAttestationNeverReachesTheDecision:
    async def test_a_signing_failure_changes_nothing_and_is_attested_later(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []

        async def broken(*_a: object, **_k: object) -> object:
            raise RuntimeError("signer unavailable")

        try:
            original = attestor._executor.run_async
            attestor._executor.run_async = broken  # type: ignore[method-assign]
            dispatcher = await _dispatcher(
                store, _Operator(delay_s=1.3), journal, attestor
            )
            outcome = await _propose(dispatcher, store, timeout=1)
            await _settle(dispatcher)
            (proposal,) = await store.get_tier_c_proposals()
            (intent,) = await store.get_tier_c_safe_default_intents()
            assert _declined_rows(tmp_path) == []
            attestor._executor.run_async = original  # type: ignore[method-assign]
            await _scan(attestor, store)
        finally:
            await store.close()
            attestor.close()
        assert proposal["decision_state"] == adm.PROPOSAL_EXPIRED
        assert intent["outcome"] == "executed"
        assert journal == ["act:log_to_dashboard"]
        assert outcome.safe_default_used is True
        (row,) = _declined_rows(tmp_path)
        assert _conforming(row)["attestation"] == "reconciled_late"

    async def test_a_store_that_cannot_be_read_changes_nothing(
        self, tmp_path: Path
    ) -> None:
        store = StateStore(str(tmp_path / "s.db"))
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []

        async def unreadable(*_a: object, **_k: object) -> list[dict]:
            raise sqlite3.OperationalError("disk I/O error")

        store.get_settled_declined_tier_c_proposals = unreadable  # type: ignore[method-assign]
        try:
            dispatcher = await _dispatcher(
                store, _Operator(delay_s=1.3), journal, attestor
            )
            outcome = await _propose(dispatcher, store, timeout=1)
            await _settle(dispatcher)
            (proposal,) = await store.get_tier_c_proposals()
            lost = dispatcher._records.lost
            await _scan(attestor, store)
        finally:
            await store.close()
            attestor.close()
        assert proposal["decision_state"] == adm.PROPOSAL_EXPIRED
        assert outcome.safe_default_used is True
        # The decision's records all landed: the failure stayed on its own path.
        assert lost == 0
        assert _declined_rows(tmp_path) == []

    async def test_a_live_decision_attests_only_its_own_proposal(
        self, tmp_path: Path
    ) -> None:
        """One an earlier process left is the next start's, attested late."""
        path = str(tmp_path / "s.db")
        await _left_open(path)
        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path)
        try:
            await store.advance_tier_c_proposal(
                "P1AB2CD3",
                adm.PROPOSAL_EXPIRED,
                from_states=(adm.PROPOSED,),
                safe_default_action="log_to_dashboard",
            )
            await store.mark_tier_c_safe_default_intent("P1AB2CD3", "executed")
            dispatcher = await _dispatcher(store, _Operator(delay_s=1.3), [], attestor)
            outcome = await _propose(dispatcher, store, timeout=1)
            await _settle(dispatcher)
        finally:
            await store.close()
            attestor.close()
        (row,) = _declined_rows(tmp_path)
        assert _conforming(row)["proposal_id"] == outcome.proposal_id


def _corpus_rows() -> list[dict[str, Any]]:
    corpus = json.loads(CORPUS.read_text())
    return [
        r for r in corpus["rows"] if r["envelope"]["event_type"] == "TIER_C_DECLINED"
    ]


def _store_row(payload: dict[str, Any]) -> dict[str, object]:
    """The store's declined-proposal row that records what *payload* attests."""
    replied = payload.get("replied_by", {})
    token = replied.get("kind") == "offline_token"
    return {
        "proposal_id": payload["proposal_id"],
        "device_id": DEVICE,
        "decision_state": payload["decision"],
        "authority_json": json.dumps({**payload["proposed"], "kind": "ignored"}),
        "safe_default_intent_action": payload["safe_default"]["action"],
        "safe_default_outcome": "executed"
        if payload["safe_default"]["executed"]
        else "failed",
        "offline_token_id": "tok-1" if token else "",
        "admitted_credential_id": replied.get("credential_id"),
        "admitted_identity_epoch": replied.get("identity_epoch"),
        "admitted_registry_revision": replied.get("registry_revision"),
        "ingress_channel": replied.get("channel", ""),
    }


class TestThePayloadIsTheContracts:
    @pytest.mark.parametrize(
        "row", _corpus_rows(), ids=lambda r: r["envelope"]["payload"]["proposal_id"]
    )
    def test_each_corpus_row_is_reproduced_to_the_byte(
        self, row: dict[str, Any]
    ) -> None:
        corpus = json.loads(CORPUS.read_text())
        published = row["envelope"]
        payload = declined_payload(
            _store_row(published["payload"]),
            late=published["payload"]["attestation"] == "reconciled_late",
        )
        envelope = {
            "device_id": published["device_id"],
            "emitted_at_ms": published["emitted_at_ms"],
            "event_id": declined_event_id(
                published["device_id"], str(payload["proposal_id"])
            ),
            "event_type": DECLINED_EVENT_TYPE,
            "payload": payload,
            "prev_event_hash": published["prev_event_hash"],
            "schema_version": SCHEMA_VERSION,
            "sequence_num": published["sequence_num"],
        }
        signed = canonical_json(envelope)
        assert signed.hex() == row["canonical_hex"]
        assert hashlib.sha256(signed).hexdigest() == row["event_hash"]
        key = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(corpus["device_seed_hex"])
        )
        signature = "ed25519:" + base64.b64encode(key.sign(signed)).decode("ascii")
        assert signature == row["signature"]

    async def test_the_signed_row_carries_the_corpus_payload_bytes(
        self, tmp_path: Path
    ) -> None:
        (first, *_) = _corpus_rows()
        expected = first["envelope"]["payload"]
        attestor = await _attestor(tmp_path)
        try:
            seq = await attestor.attest_tier_c_declined(
                {**_store_row(expected), "decision_recorded_at_ms": 1751500800000},
                late=False,
            )
        finally:
            attestor.close()
        assert seq is not None
        (row,) = _declined_rows(tmp_path)
        canonical = first["canonical_json"]
        signed_payload = json.dumps(
            json.loads(canonical)["payload"], sort_keys=True, separators=(",", ":")
        )
        assert row["payload_json"] == signed_payload
        assert row["emitted_at_ms"] == 1751500800000

    @pytest.mark.parametrize(
        ("change", "fault"),
        [
            ({"decision_state": "approval_expired_undispatched"}, "not a declined"),
            ({"safe_default_outcome": "pending"}, "has not settled"),
            ({"proposal_id": "p1ab2cd3"}, "proposal_id"),
            ({"authority_json": "{}"}, "zone_id"),
            ({"authority_json": "not json"}, "not readable"),
            (
                {"authority_json": '{"zone_id": "z1", "zone_id": "z2"}'},
                "not readable",
            ),
            ({"safe_default_intent_action": " "}, "safe_default.action"),
            ({"admitted_registry_revision": True}, "reply of record"),
            ({"admitted_registry_revision": 0}, "reply of record"),
            (
                {"admitted_identity_epoch": "AAAAAAAAAAAAAAAAAAAAAB=="},
                "reply of record",
            ),
            ({"admitted_credential_id": "bad id"}, "reply of record"),
            ({"ingress_channel": "local_console"}, "reply of record"),
            ({"offline_token_id": "tok-1"}, "offline token"),
        ],
    )
    def test_a_record_that_cannot_conform_is_refused(
        self, change: dict[str, object], fault: str
    ) -> None:
        (first, *_) = _corpus_rows()
        assert first["envelope"]["payload"]["decision"] == "rejected"
        with pytest.raises(DeclinedUnavailableError, match=fault):
            declined_payload(
                {**_store_row(first["envelope"]["payload"]), **change}, late=False
            )

    def test_a_forbidden_reply_is_never_carried(self) -> None:
        expired = next(
            r["envelope"]["payload"]
            for r in _corpus_rows()
            if r["envelope"]["payload"]["decision"] == "proposal_expired"
        )
        row = {
            **_store_row(expired),
            "admitted_credential_id": "cred-7f3a",
            "admitted_identity_epoch": "q83vEjRWeJCrze8SNFZ4kA==",
            "admitted_registry_revision": 7,
            "ingress_channel": "sms",
        }
        assert "replied_by" not in declined_payload(row, late=False)


class TestTheEvidenceStage:
    """The start reads what earlier processes left and signs it off its path."""

    async def _stage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Any, StateStore, FirstPartyEvidenceAttestor]:
        from types import SimpleNamespace

        from ori.runtime import _evidence_wiring, _startup_foundation
        from ori.startup_stages import StartupContext

        path = str(tmp_path / "s.db")
        await _left_open(path)
        store = StateStore(path)
        await store.open()
        await store.advance_tier_c_proposal(
            "P1AB2CD3",
            adm.PROPOSAL_ABORTED_RESTART,
            from_states=(adm.PROPOSED,),
            safe_default_action="log_to_dashboard",
        )
        await store.mark_tier_c_safe_default_intent("P1AB2CD3", "executed")
        attestor = FirstPartyEvidenceAttestor(
            db_path=str(tmp_path / "evidence.db"),
            key_path=str(tmp_path / "evidence.key"),
            device_secret="install-secret-for-declined-tests",
            device_id=DEVICE,
        )
        for module in (_startup_foundation, _evidence_wiring):
            monkeypatch.setattr(module, "build_evidence_attestor", lambda _c: attestor)
            monkeypatch.setattr(module, "evidence_posture_problems", lambda *_a: [])
        runtime = OriRuntime(config_path=str(tmp_path / "ori.yaml"))
        runtime._state_store = store
        context = StartupContext()
        context.config = SimpleNamespace(  # type: ignore[assignment]
            gateway=SimpleNamespace(firmware_commands={})
        )
        await asyncio.wait_for(runtime._stage_evidence(context), DEADLINE_S)
        return runtime, store, attestor

    async def test_the_rows_it_read_are_signed_after_the_stage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runtime, store, attestor = await self._stage(tmp_path, monkeypatch)
        try:
            await settle(runtime._background_tasks, what="the declined attestation")
        finally:
            await store.close()
            attestor.close()
        (row,) = _declined_rows(tmp_path)
        assert _conforming(row)["attestation"] == "reconciled_late"

    async def test_a_hung_signer_holds_neither_the_stage_nor_the_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        started = asyncio.Event()
        release = asyncio.Event()

        async def hung(*_a: object, **_k: object) -> int | None:
            started.set()
            await release.wait()
            return None

        monkeypatch.setattr(FirstPartyEvidenceAttestor, "attest_tier_c_declined", hung)
        # The stage returns, bounded by DEADLINE_S, with the signing still held.
        runtime, store, attestor = await self._stage(tmp_path, monkeypatch)
        try:
            await wait_until(started.is_set, what="the signing task started")
            (task,) = [t for t in runtime._background_tasks if not t.done()]
            assert task.get_name() == "declined-attestation"
            await asyncio.wait_for(runtime._cancel_background_tasks(), DEADLINE_S)
            assert task.cancelled()
        finally:
            await store.close()
            attestor.close()
        assert _declined_rows(tmp_path) == []

    async def test_nothing_to_sign_starts_no_task(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def nothing(*_a: object, **_k: object) -> list[dict]:
            return []

        monkeypatch.setattr(
            StateStore, "get_settled_declined_tier_c_proposals", nothing
        )
        runtime, store, attestor = await self._stage(tmp_path, monkeypatch)
        await store.close()
        attestor.close()
        assert runtime._background_tasks == []


@pytest.mark.parametrize("recorded", [None, 0, "1751500800000"])
async def test_a_decision_with_no_recorded_time_is_refused(
    tmp_path: Path, recorded: object
) -> None:
    (first, *_) = _corpus_rows()
    attestor = await _attestor(tmp_path)
    try:
        with pytest.raises(DeclinedUnavailableError, match="commit time"):
            await attestor.attest_tier_c_declined(
                {
                    **_store_row(first["envelope"]["payload"]),
                    "decision_recorded_at_ms": recorded,
                },
                late=False,
            )
    finally:
        attestor.close()
    assert _declined_rows(tmp_path) == []


class TestTheProcessThatDecidedIt:
    async def test_an_abort_resumed_by_the_same_start_is_at_emission(
        self, tmp_path: Path
    ) -> None:
        path = str(tmp_path / "s.db")
        await _left_open(path)
        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []
        mark = store.mark_tier_c_safe_default_intent
        failures = [sqlite3.OperationalError("disk I/O error")]

        async def mark_once_failing(proposal_id: str, outcome: str) -> None:
            if failures:
                raise failures.pop()
            await mark(proposal_id, outcome)

        store.mark_tier_c_safe_default_intent = mark_once_failing  # type: ignore[method-assign]
        try:
            dispatcher = await _dispatcher(store, _Operator(), journal, attestor)
            await dispatcher.recover_tier_c_at_start(store)
            await _settle(dispatcher)
        finally:
            await store.close()
            attestor.close()
        # The abort's attempt, then the same start's resume of its pending intent.
        assert journal == ["act:log_to_dashboard", "act:log_to_dashboard"]
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["decision"] == adm.PROPOSAL_ABORTED_RESTART
        assert payload["attestation"] == "at_emission"

    async def test_a_safe_default_settled_before_its_decision_yields_the_row(
        self, tmp_path: Path
    ) -> None:
        """A live close that does not land leaves the safe default marked
        against a still-open row; the start that closes it owes the row."""
        path = str(tmp_path / "s.db")
        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path)
        journal: list[str] = []

        async def refuse_close(*args: object, **kwargs: object) -> bool:
            raise sqlite3.OperationalError("disk I/O error")

        store.advance_tier_c_proposal = refuse_close  # type: ignore[method-assign]
        try:
            dispatcher = await _dispatcher(
                store, _Operator(delay_s=1.3), journal, attestor
            )
            outcome = await _propose(dispatcher, store, timeout=1)
            await _settle(dispatcher)
            (proposal,) = await store.get_tier_c_proposals()
            (intent,) = await store.get_tier_c_safe_default_intents()
        finally:
            await store.close()
            attestor.close()
        assert proposal["decision_state"] == adm.PROPOSED
        assert intent["outcome"] == "executed"
        assert _declined_rows(tmp_path) == []

        store = StateStore(path)
        await store.open()
        attestor = await _attestor(tmp_path)
        try:
            await _scan(attestor, store)
            assert _declined_rows(tmp_path) == []
            dispatcher = await _dispatcher(store, _Operator(), journal, attestor)
            await dispatcher.recover_tier_c_at_start(store)
            await _settle(dispatcher)
        finally:
            await store.close()
            attestor.close()
        # The safe default is not rerun; the decision this start made is attested.
        assert journal == ["act:log_to_dashboard"]
        (row,) = _declined_rows(tmp_path)
        payload = _conforming(row)
        assert payload["proposal_id"] == outcome.proposal_id
        assert payload["decision"] == adm.PROPOSAL_ABORTED_RESTART
        assert payload["attestation"] == "at_emission"
        assert payload["safe_default"]["executed"] is True


async def test_a_snapshot_read_that_never_answers_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    hung = asyncio.Event()

    async def never(*_a: object, **_k: object) -> list[dict]:
        await hung.wait()
        return []

    store.get_settled_declined_tier_c_proposals = never  # type: ignore[method-assign]
    monkeypatch.setattr(tier_c_declined, "SNAPSHOT_BOUND_S", 0.05)
    try:
        with caplog.at_level(logging.WARNING):
            rows = await asyncio.wait_for(
                read_declined_left_unattested(store, DEVICE), 5
            )
    finally:
        await store.close()
    assert rows == []
    assert any("did not finish" in r.getMessage() for r in caplog.records)


async def test_a_lost_seal_is_repaired_and_a_sealed_row_is_left(
    tmp_path: Path,
) -> None:
    (first, *_) = _corpus_rows()
    row = {
        **_store_row(first["envelope"]["payload"]),
        "decision_recorded_at_ms": 1751500800000,
    }
    attestor = await _attestor(tmp_path)
    ledger = attestor._ledger
    assert ledger is not None
    seal = ledger.seal
    seals: list[str] = []

    def lost(*_a: object, **_k: object) -> object:
        raise sqlite3.OperationalError("disk I/O error")

    def counted(chain_row: sqlite3.Row, *, sealed_at_ms: int) -> sqlite3.Row:
        seals.append(str(chain_row["event_id"]))
        return seal(chain_row, sealed_at_ms=sealed_at_ms)

    event_id = declined_event_id(DEVICE, str(row["proposal_id"]))
    try:
        ledger.seal = lost  # type: ignore[method-assign]
        assert await attestor.attest_tier_c_declined(row, late=False) is None
        ledger.seal = counted  # type: ignore[method-assign]
        assert await attestor.attest_tier_c_declined(row, late=True) is not None
        sealed = await attestor._executor.run_async(ledger.find, event_id)
        assert await attestor.attest_tier_c_declined(row, late=True) is not None
    finally:
        attestor.close()
    assert sealed is not None
    # Resealed once, for the lost seal; the sealed row is not verified again.
    assert seals == [event_id]
    (chain_row,) = _declined_rows(tmp_path)
    assert json.loads(chain_row["payload_json"])["attestation"] == "at_emission"


async def test_identity_recovery_aborts_an_open_proposal_and_it_is_attested(
    tmp_path: Path,
) -> None:
    """tier-c-approvers/v1: no old cutoff crosses recovery, so the waiting
    proposal is aborted unapproved, and with no reply its row forbids one."""
    from tests.test_approver_registry_engine import Site

    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    attestor = await _attestor(tmp_path)
    journal: list[str] = []
    try:
        operator = _Operator(reply=None)
        dispatcher = await _dispatcher(store, operator, journal, attestor)
        clock = {"now": 0.0}
        dispatcher._clock = lambda: clock["now"]  # type: ignore[method-assign]
        dispatch = asyncio.ensure_future(_propose(dispatcher, store, timeout=30))
        await wait_until(lambda: operator.proposals, what="the approval ask")

        def lose() -> None:
            assert store._conn is not None
            store._conn.execute("DELETE FROM approver_registry")
            store._conn.commit()

        await store._run_write(lose)
        site = Site(store)
        challenge = await site.issue("recover", None)
        await site.op("recover", {"challenge_id": challenge["challenge_id"]})
        clock["now"] = float("inf")
        outcome = await asyncio.wait_for(dispatch, DEADLINE_S)
        await _settle(dispatcher)
        (proposal,) = await store.get_tier_c_proposals()
        lost = dispatcher.decision_records_lost()
    finally:
        await store.close()
        attestor.close()
    assert proposal["decision_state"] == adm.PROPOSAL_ABORTED_RESTART
    assert proposal["state_reason"] == "identity_recovery"
    assert lost == 0
    assert journal == ["act:log_to_dashboard"]
    (row,) = _declined_rows(tmp_path)
    payload = _conforming(row)
    assert payload["proposal_id"] == outcome.proposal_id
    assert payload["decision"] == adm.PROPOSAL_ABORTED_RESTART
    assert payload["attestation"] == "at_emission"
    assert "replied_by" not in payload
