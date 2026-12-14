# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""lan-app-api/v2's reply corpus through the runtime's pre-admission, and the
v1 registry read as tier-c-approvers/v2 carries it over."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import sqlite3
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest

from ori.security.approvers.forms import SPKI_PREFIX, b64
from ori.security.approvers.lan_reply import (
    DOMAIN,
    LAN_REPLY_POLICY,
    PURPOSE,
    LanCredential,
    OpenProposal,
    RegistryReplyState,
    ReplyVerdict,
    pre_admit,
    reply_message,
)
from ori.security.approvers.registry import RegistryRefusedError
from ori.security.release_signature import OPERATING_POLICIES
from ori.security.signature_suite import Policy, signing_input
from ori.state.store import StateStore
from tests.test_approver_registry_engine import Site, _private, _raw

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "lan_app_api" / "reply-vectors-v2.json"
    ).read_text()
)


def _policy(step: str) -> Policy:
    value = CORPUS["steps"][step]
    return Policy(
        value["generation"], frozenset(value["accepted"]), frozenset(value["required"])
    )


class _CorpusState:
    """The corpus's stated registry and proposals, a case's state over them."""

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def runtime_identity(self) -> tuple[str, str]:
        return self._state["device_id"], self._state["site_id"]

    def identity_epoch(self) -> str:
        return str(self._state["identity_epoch"])

    def credential(self, ed25519_key: bytes) -> LanCredential | None:
        if not self._state["registry_available"]:
            raise RegistryRefusedError("registry_unavailable")
        for c in self._state["credentials"]:
            keys = {n: base64.b64decode(v) for n, v in c["signing_keys"].items()}
            if c["status"] == "active" and keys["ed25519"] == ed25519_key:
                return LanCredential(c["credential_id"], c["sequence"], keys)
        return None

    def proposal(self, proposal_id: str) -> OpenProposal | None:
        for p in self._state["open_proposals"]:
            if p["proposal_id"] == proposal_id:
                return OpenProposal(
                    p["authority_snapshot_digest"], p["cutoff_sequence"]
                )
        return None


def _decide(case: dict[str, Any]) -> ReplyVerdict:
    state = CORPUS["state"] | case.get("state", {})
    relay = case["relay"]
    return pre_admit(
        relay["reply"],
        relay["app_spki_b64"],
        _policy(case["step"]),
        _CorpusState(state),
    )


def test_the_corpus_is_the_published_artifact_at_the_pinned_revision() -> None:
    directory = Path(__file__).parent / "vectors" / "lan_app_api"
    manifest = json.loads((directory / "MANIFEST.json").read_text())
    assert manifest["source_repository"] == "ori-platform/ori-specs"
    assert manifest["contract_version"] == "v2"
    assert set(manifest["files"]) == {
        p.name for p in directory.glob("*.json") if p.name != "MANIFEST.json"
    }
    for name, recorded in manifest["files"].items():
        assert hashlib.sha256((directory / name).read_bytes()).hexdigest() == recorded


def test_the_corpus_is_the_contract_this_verifier_names() -> None:
    assert CORPUS["contract"] == "lan-app-api/v2"
    assert CORPUS["purpose"] == PURPOSE
    assert CORPUS["domain"].encode("ascii") == DOMAIN
    assert len(CORPUS["cases"]) == 57


@pytest.mark.parametrize("case", CORPUS["cases"], ids=lambda c: c["name"])
def test_every_corpus_case_is_decided_at_its_step(case: dict[str, Any]) -> None:
    verdict = _decide(case)
    assert (verdict.check, verdict.result) == (case["check"], case["expect"])
    assert verdict.passed == (case["check"] == "admitted")


def test_the_largest_reply_is_the_measured_size() -> None:
    (case,) = [c for c in CORPUS["cases"] if c["name"] == "largest_reply"]
    body = json.dumps(case["relay"]["reply"], separators=(",", ":")).encode()
    assert len(body) == CORPUS["sizes"]["largest_reply"]["bytes"]
    assert len(body) <= CORPUS["sizes"]["http_bound"]


def test_the_release_operates_and_keeps_the_reply_at_s1() -> None:
    assert _policy("S1") == LAN_REPLY_POLICY
    assert OPERATING_POLICIES[PURPOSE] == {
        "generation": 1,
        "accepted": ["ed25519", "ml-dsa-65"],
        "required": ["ed25519"],
    }


# ─── the v1 registry, carried over ──────────────────────────────────────────

DIGEST = "sha256:" + "ab" * 32


@pytest.fixture
async def store(tmp_path: Path) -> AsyncGenerator[StateStore, None]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def _reply(epoch: str, **over: Any) -> dict[str, Any]:
    return {
        "v": 2,
        "site_id": "site-1",
        "device_id": "edge-1",
        "identity_epoch": epoch,
        "proposal_id": "AB12CD34",
        "authority_snapshot_digest": DIGEST,
        "reply": "yes",
        "client_nonce": b64(bytes(range(16))),
    } | over


def _signed(reply: dict[str, Any], key: str, *extra: str) -> dict[str, Any]:
    signature = _private(key).sign(
        signing_input((("ed25519", b""),), reply_message(reply))
    )
    return reply | {"app_signatures": ["ed25519:" + b64(signature), *extra]}


def _spki(key: str) -> str:
    return b64(SPKI_PREFIX + _raw(_private(key)))


async def _decide_on_registry(
    site: Site, reply: dict[str, Any], spki: str, policy: Policy, cutoff: int
) -> ReplyVerdict:
    def decide() -> ReplyVerdict:
        conn = site.store._conn
        assert conn is not None
        conn.execute("BEGIN IMMEDIATE")
        try:
            state = RegistryReplyState(
                site.registry,
                conn,
                lambda pid: OpenProposal(DIGEST, cutoff) if pid == "AB12CD34" else None,
            )
            return pre_admit(reply, spki, policy, state)
        finally:
            conn.rollback()

    return await site.store._run_write(decide)


async def _registry_cutoff(site: Site) -> int:
    def read() -> int:
        conn = site.store._conn
        assert conn is not None
        return site.registry.proposal_cutoff(conn).credential_sequence

    return await site.store._run_write(read)


async def _epoch(site: Site) -> str:
    def read() -> str:
        conn = site.store._conn
        assert conn is not None
        return site.registry.current_epoch(conn)

    return await site.store._run_write(read)


async def test_a_carried_over_credential_answers_at_s1_with_ed25519_alone(
    store: StateStore,
) -> None:
    site = Site(store)
    owner = await site.seeded()
    reply = _signed(_reply(await _epoch(site)), "owner")
    # The registry's own cutoff: the credential enrolled last still answers.
    cutoff = await _registry_cutoff(site)
    verdict = await _decide_on_registry(
        site, reply, _spki("owner"), LAN_REPLY_POLICY, cutoff=cutoff
    )
    assert (verdict.check, verdict.result) == ("admitted", "eligible")
    late = await _decide_on_registry(
        site, reply, _spki("owner"), LAN_REPLY_POLICY, cutoff=cutoff - 1
    )
    assert (late.check, late.result) == ("runtime_cutoff", "credential_unavailable")
    assert verdict.credential is not None
    assert verdict.credential.credential_id == owner
    assert dict(verdict.credential.signing_keys) == {"ed25519": _raw(_private("owner"))}


async def test_a_carried_over_key_set_has_no_ml_dsa_member(store: StateStore) -> None:
    site = Site(store)
    await site.seeded()
    reply = _signed(
        _reply(await _epoch(site)), "owner", "ml-dsa-65:" + b64(bytes(3309))
    )
    verdict = await _decide_on_registry(
        site, reply, _spki("owner"), LAN_REPLY_POLICY, cutoff=10
    )
    assert (verdict.check, verdict.result) == ("runtime_signer_key", "unknown_signer")


async def test_s3_refuses_a_carried_over_credential(store: StateStore) -> None:
    site = Site(store)
    await site.seeded()
    reply = _signed(_reply(await _epoch(site)), "owner")
    verdict = await _decide_on_registry(
        site, reply, _spki("owner"), _policy("S3"), cutoff=10
    )
    assert verdict.result == "missing_required_component"


async def test_an_unrecovered_registry_admits_no_reply(store: StateStore) -> None:
    site = Site(store)
    reply = _signed(_reply(b64(b"\x07" * 16)), "owner")
    verdict = await _decide_on_registry(
        site, reply, _spki("owner"), LAN_REPLY_POLICY, cutoff=10
    )
    assert (verdict.check, verdict.result) == (
        "runtime_active_key",
        "credential_unavailable",
    )


async def test_the_registry_epoch_and_cutoff_decide_their_steps(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    epoch = await _epoch(site)
    stale = _signed(_reply(b64(b"\x08" * 16)), "owner")
    verdict = await _decide_on_registry(
        site, stale, _spki("owner"), LAN_REPLY_POLICY, cutoff=10
    )
    assert verdict.check == "runtime_epoch"
    late = _signed(_reply(epoch), "owner")
    verdict = await _decide_on_registry(
        site, late, _spki("owner"), LAN_REPLY_POLICY, cutoff=0
    )
    assert verdict.check == "runtime_cutoff"


async def test_another_sites_registry_admits_no_reply(store: StateStore) -> None:
    site = Site(store)
    await site.seeded()
    reply = _signed(_reply(await _epoch(site)), "owner")
    site.registry.context = dataclasses.replace(
        site.registry.context, verified_site_id="site-2"
    )
    verdict = await _decide_on_registry(
        site, reply, _spki("owner"), LAN_REPLY_POLICY, cutoff=10
    )
    assert verdict.check == "runtime_active_key"


async def test_a_key_the_registry_does_not_hold_admits_no_reply(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    reply = _signed(_reply(await _epoch(site)), "stranger")
    verdict = await _decide_on_registry(
        site, reply, _spki("stranger"), LAN_REPLY_POLICY, cutoff=10
    )
    assert (verdict.check, verdict.result) == (
        "runtime_active_key",
        "credential_unavailable",
    )


def test_a_44_byte_spki_of_another_algorithm_is_malformed() -> None:
    (case,) = [c for c in CORPUS["cases"] if c["name"] == "s1_alice_both"]
    x25519_prefix = bytes.fromhex("302a300506032b656e032100")
    raw = base64.b64decode(case["relay"]["app_spki_b64"])[len(SPKI_PREFIX) :]
    verdict = _decide(
        case | {"relay": case["relay"] | {"app_spki_b64": b64(x25519_prefix + raw)}}
    )
    assert (verdict.check, verdict.result) == ("runtime_shape", "malformed")


_ACCEPTED = next(c for c in CORPUS["cases"] if c["name"] == "s1_alice_ed25519_only")


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("v", 2.0),
        ("v", True),
        ("v", "2"),
        ("site_id", "site a"),
        ("site_id", "s" * 65),
        ("site_id", ""),
        ("device_id", "d" * 129),
        ("device_id", "edge/01"),
        ("identity_epoch", b64(bytes(15))),
        ("identity_epoch", b64(bytes(16)).rstrip("=")),
        ("proposal_id", "AB12CD34\n"),
        ("proposal_id", "ab12cd34"),
        ("proposal_id", "AB12CD345"),
        ("authority_snapshot_digest", DIGEST + "\n"),
        ("authority_snapshot_digest", DIGEST + "ab"),
        ("authority_snapshot_digest", DIGEST.upper()),
        ("authority_snapshot_digest", "sha256:" + "a" * 63),
        ("reply", "YES"),
        ("client_nonce", b64(bytes(17))),
        ("client_nonce", b64(bytes(16)).rstrip("=")),
        ("client_nonce", 1),
    ],
)
def test_every_member_out_of_form_is_malformed(member: str, value: Any) -> None:
    reply = _ACCEPTED["relay"]["reply"] | {member: value}
    verdict = _decide(_ACCEPTED | {"relay": _ACCEPTED["relay"] | {"reply": reply}})
    assert (verdict.check, verdict.result) == ("runtime_shape", "malformed")


def test_the_case_the_form_table_alters_is_accepted() -> None:
    assert _decide(_ACCEPTED).passed


async def test_the_negation_of_an_enrolled_key_admits_no_reply(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    enrolled = _raw(_private("owner"))
    negated = enrolled[:31] + bytes([enrolled[31] ^ 0x80])
    verdict = await _decide_on_registry(
        site,
        _signed(_reply(await _epoch(site)), "owner"),
        b64(SPKI_PREFIX + negated),
        LAN_REPLY_POLICY,
        cutoff=10,
    )
    assert (verdict.check, verdict.result) == (
        "runtime_active_key",
        "credential_unavailable",
    )


def test_a_failing_state_read_raises_so_nothing_is_admitted() -> None:
    class _Failing(_CorpusState):
        def credential(self, ed25519_key: bytes) -> LanCredential | None:
            raise sqlite3.OperationalError("disk I/O error")

    relay = _ACCEPTED["relay"]
    with pytest.raises(sqlite3.OperationalError):
        pre_admit(
            relay["reply"],
            relay["app_spki_b64"],
            LAN_REPLY_POLICY,
            _Failing(CORPUS["state"]),
        )
