# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""tier-c-approvers/v2 `vectors/sms-webhook-v2.json`, through both SMS ingresses.

The corpus uses `transitions.json`'s step grammar, so the transitions harness
runs it, with every message that carries a `receive_path` delivered through the
runtime's own ingress for that path rather than handed to the engine:

- `webhook` is a real `SMSWebhookServer` that signs every request with a
  mandatory nonce, whose checks all pass (`authenticated: true`); the
  message's `claims` travel as the form members and header it would assert.
- `modem` is a PDU read by a real `ModemInbox` and routed by the runtime.

A Tier C reply is then read by the runtime's own Tier C reader. A reply it
leaves unread is `ingress_unauthenticated` only when the registry, presented
the same reply as its ingress stored it, refuses it so too. A `no` the reader
hears closes the proposal `rejected`; a `yes` is admitted by the registry from
what the reader heard. A registry text's verdict is the registry's outcome, or
`ingress_unauthenticated` when the ingress handed it no authenticated text.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.actions.sms import SMSAction
from ori.actions.sms_modem_inbox import ModemInbox
from ori.actions.sms_pdu import ListedPdu
from ori.network.sms_webhook import SMSWebhookServer
from ori.reasoning.approval_replies import classify_approval_response
from ori.reasoning.tier_c_approvers import (
    admitted_as,
    next_approver_reply,
    sms_approvers,
)
from ori.runtime import OriRuntime
from ori.security.approvers.forms import SmsIngress, sha256_hex
from ori.security.approvers.registry import Outcome, RegistryRefusedError
from ori.security.approvers.service import RegistryService
from ori.state.store import StateStore
from tests.test_approver_phone_ingress import _deliver, _request, _verifier
from tests.test_approver_registry_transitions import Site, _wire_text
from tests.test_sms_modem_receive import pdu

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "tier_c_approvers" / "sms-webhook-v2.json"
    ).read_text(encoding="utf-8")
)
SCENARIOS = {s["name"]: s for s in CORPUS["scenarios"]}
#: An E.164 sender that holds no credential, for a text attributed to none.
UNATTRIBUTED = "+2348099999999"
#: What each claim asserts on the webhook request: (form members, headers).
CLAIMS = {
    "bridge_authenticated": ({"bridge_authenticated": "true"}, {}),
    "provider_verified_body": ({"provider_verified": "true"}, {}),
    "provider_verified_header": ({}, {"x-provider-verified": "true"}),
}


class _Recorded:
    """The run's registry service, recording each phone text's outcome."""

    def __init__(self, service: RegistryService) -> None:
        self._service = service
        self.outcomes: list[str] = []

    async def phone_text(
        self, channel: str, sender: str, text: str, *, authenticated: bool
    ) -> Outcome:
        outcome = await self._service.phone_text(
            channel, sender, text, authenticated=authenticated
        )
        self.outcomes.append(str(outcome.result["outcome"]))
        return outcome


class IngressSite(Site):
    """The transitions harness, with each `receive_path` message delivered
    through that ingress of a runtime routed to this site's registry."""

    def __init__(self, store: StateStore, scenario: dict[str, Any]) -> None:
        super().__init__(store, scenario)
        self.nonces = 0
        self.enrol_texts: list[dict[str, Any]] | None = None

    def _provider(self) -> SimpleNamespace:
        return SimpleNamespace(registry=self.registry)

    async def _deliver(
        self, path: str, sender: str, text: str, claims: Iterable[str] = ()
    ) -> list[str]:
        """*text* from *sender* through the *path* ingress; the outcomes of the
        registry texts it handed the registry."""
        runtime = OriRuntime(config_path="ori.yaml")
        recorded = _Recorded(RegistryService(self.store, self.registry))
        runtime._approver_registry = recorded
        runtime._sms_action = SMSAction(
            state_store=self.store,
            allowed_senders=frozenset(),
            approvers=self._provider,
        )
        if path == "modem":
            assert not claims, "a modem message carries no claim"
            listed = [pdu(text, digits=sender[1:])]

            async def read() -> list[ListedPdu]:
                return listed

            assert await ModemInbox(read, runtime._modem_message).poll() == 1
            return recorded.outcomes
        assert path == "webhook", path
        members: dict[str, str] = {}
        headers: dict[str, str] = {}
        for claim in claims:
            members |= CLAIMS[claim][0]
            headers |= CLAIMS[claim][1]
        server = SMSWebhookServer(
            sms_action=runtime._sms_action,
            token="t",
            signature_verifier=_verifier("hmac_required"),
            registry_text=runtime._registry_phone_text,
        )
        self.nonces += 1
        request = _request(
            text,
            sender=sender,
            nonce=f"nonce-{self.nonces}",
            members=members,
            headers=headers,
        )
        assert "200 OK" in await _deliver(server, request)
        return recorded.outcomes

    # ─── steps that carry a receive_path ─────────────────────────────────────

    async def phone_commit(self, step: dict[str, Any]) -> str:
        reply = step.get("phone_reply")
        if reply is None or "receive_path" not in reply:
            return await super().phone_commit(step)
        assert reply["channel"] == "sms" and reply["authenticated"] is True, step
        self.now = self.issued_at[step["challenge_id"]] + step["phone_elapsed_ms"]
        outcomes = await self._deliver(
            reply["receive_path"],
            reply["sender"],
            _wire_text(reply["text"]),
            reply.get("claims", ()),
        )
        return outcomes[0] if outcomes else "ingress_unauthenticated"

    async def enrol(self, step: dict[str, Any]) -> str:
        if "enrol_texts" not in step:
            return await super().enrol(step)
        self.enrol_texts = step["enrol_texts"]
        try:
            return await super().enrol({**step, "authorizer": None})
        finally:
            self.enrol_texts = None

    async def _authorization(
        self, challenge: dict[str, Any], authorizer: str
    ) -> dict[str, Any] | None:
        if self.enrol_texts is None:
            return await super()._authorization(challenge, authorizer)
        active = await self.active()
        digest = sha256_hex(
            json.dumps(challenge, sort_keys=True, separators=(",", ":")).encode()
        )
        text = f"ORI-ENROL-V1 {challenge['challenge_id']} {digest}"
        for sent in self.enrol_texts:
            attributed = sent["authorizer_credential_id"]
            sender = UNATTRIBUTED if attributed is None else active[attributed]["value"]
            await self._deliver(
                sent["receive_path"], sender, text, sent.get("claims", ())
            )
        return None

    async def admit(self, step: dict[str, Any]) -> str:
        path = step.get("receive_path")
        if path is None:
            return await super().admit(step)
        assert step["channel"] == "sms" and step["authenticated"] is True, step
        proposal_id = f"PROP{step['proposal'].upper()}"
        value = (await self.active())[step["credential"]]["value"]
        text = f"{step.get('decision', 'yes').upper()}-{proposal_id}"
        await self._deliver(path, value, text, step.get("claims", ()))
        approvers = await sms_approvers(self.store, self._provider)
        heard = await next_approver_reply(self.store, approvers, 0, 0.0, proposal_id)
        if heard is None:
            # Left unread: only a webhook reply may be, and it must still be
            # there as the webhook stored it.
            assert path == "webhook", step
            stored = await self._unread(value, text, SmsIngress(path))
            assert stored is not None, step
            return await self._admitted(
                step,
                InboundApprovalResponse(
                    body=text,
                    channel="sms",
                    from_number=value,
                    received_at_ms=0,
                    ingress=stored,
                ),
            )
        assert heard.ingress is SmsIngress(path), (heard, step)
        kind = classify_approval_response(
            heard.body, proposal_id=proposal_id, require_scoped=True
        )
        if kind == "reject":
            self.proposals.pop(step["proposal"], None)
            return "rejected"
        assert kind == "approve", (kind, heard)
        return await self._admitted(step, heard)

    async def _admitted(
        self, step: dict[str, Any], heard: InboundApprovalResponse
    ) -> str:
        """The registry's admission of *heard*, presented as the dispatcher
        presents a reply it read."""
        try:
            await self._in_transaction(self.registry.proposal_cutoff)
        except RegistryRefusedError as refused:
            return refused.code
        proposal = self.proposals.get(step["proposal"])
        if proposal is None:
            return "proposal_unavailable"
        if proposal["approved"]:
            return "already_decided"
        checked = admitted_as(self._provider, heard)
        try:
            await self._in_transaction(
                lambda conn: checked["registry"].admission(
                    conn,
                    proposal["cutoff"],
                    channel=heard.channel,
                    presented=checked["presented"],
                    authenticated=checked["authenticated"],
                )
            )
        except RegistryRefusedError as refused:
            return refused.code
        proposal["approved"] = True
        return "approved"

    async def _unread(
        self, sender: str, text: str, ingress: SmsIngress
    ) -> SmsIngress | None:
        """*ingress* when it holds an unread stored *text* from *sender*, or None."""
        row = await self.store._run_read(
            lambda conn: conn.execute(
                "SELECT ingress FROM inbound_messages WHERE from_number = ?"
                " AND message = ? AND ingress = ? AND consumed_at IS NULL",
                (sender, text, ingress.value),
            ).fetchone()
        )
        return None if row is None else SmsIngress(row[0])


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def test_the_corpus_is_v2s_webhook_corpus() -> None:
    assert CORPUS["contract"] == "tier-c-approvers/v2"
    assert len(SCENARIOS) == 5


@pytest.mark.parametrize("name", sorted(SCENARIOS))
async def test_every_scenario(store: StateStore, name: str) -> None:
    """Every step, each message through the ingress its receive_path names."""
    scenario = SCENARIOS[name]
    assert scenario["initial_mode"] == "locked"
    site = IngressSite(store, scenario)
    operations = {
        "issue": site.issue,
        "recover": site.recover,
        "local_seed": site.local_seed,
        "enrol": site.enrol,
        "phone_authorize": site.enrol,
        "phone_commit": site.phone_commit,
        "open": site.open,
        "admit": site.admit,
    }
    for index, step in enumerate(scenario["steps"]):
        verdict = await operations[step["op"]](step)
        assert verdict == step["expect"], (index, step["op"], verdict, step)
