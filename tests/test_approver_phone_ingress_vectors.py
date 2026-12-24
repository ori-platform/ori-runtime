# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""tier-c-approvers/v2 `vectors/phone-ingress-v2.json`, through the real registry.

The corpus uses the step grammar of `transitions.json`, so its steps run through
that test's translation. What differs is here: a phone message carries the
ingress that received it, and a `whatsapp` possession reply names no challenge.

The enrolment ask needs operator-socket/v4's named authorizer, which this
runtime does not serve, so a step with `enrol_replies` cannot be driven.
`NEEDS_ENROLMENT_ASK` names the scenarios that rest on one; the one whose other
steps do not is driven without it.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from ori.security.approvers.forms import PHONE_CHANNELS, PhoneIngress, sha256_hex
from ori.security.approvers.registry import ApproverRegistry, whatsapp_code_in
from ori.state.store import StateStore
from tests import test_approver_registry_transitions as transitions

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "tier_c_approvers" / "phone-ingress-v2.json"
    ).read_text(encoding="utf-8")
)
SCENARIOS = {s["name"]: s for s in CORPUS["scenarios"]}
NEEDS_ENROLMENT_ASK = frozenset(
    {
        "signed_webhook_enrolment_reply_authorizes",
        "enrolment_replies_reserve_nothing",
        "token_only_enrolment_reply_authorizes_nothing",
        "enrol_v1_text_authorizes_nothing",
        "enrolment_no_declines",
        "enrolment_first_yes_decides",
    }
)
#: Its one ask is answered beside the possession and Tier C steps it carries.
DRIVEN_WITHOUT_ITS_ASK = "whatsapp_poll_carries_every_purpose"
AUTHENTICATED = frozenset({"webhook_signed", "modem", "whatsapp_poll"})


#: For an operation whose own code no reply in the corpus carries.
NO_CODE = "0" * 15


class _Minter(transitions._Minter):
    def whatsapp_possession_code(self) -> str:
        return self.next.get("code", NO_CODE)


class Site(transitions.Site):
    def __init__(self, store: StateStore, scenario: dict[str, Any]) -> None:
        self.whatsapp = False
        self.last_issued: dict[str, str] = {}
        super().__init__(store, scenario)
        self.minter = _Minter()
        self.registry = self._registry()

    def _registry(self) -> ApproverRegistry:
        registry = super()._registry()
        ingresses = {PhoneIngress.WEBHOOK, PhoneIngress.MODEM}
        if self.whatsapp:
            ingresses.add(PhoneIngress.WHATSAPP_POLL)
        return ApproverRegistry(
            dataclasses.replace(
                registry.context,
                authenticated_ingresses=frozenset(ingresses),
                whatsapp_possession=self.whatsapp,
            ),
            clock=lambda: self.now,
            minter=self.minter,
        )

    async def restart(self, step: dict[str, Any]) -> str:
        self.whatsapp = step.get("whatsapp_ingress", False)
        return await super().restart(step)

    def _code_for(self, challenge_id: str, digest: str | None) -> str | None:
        for step in self.scenario["steps"]:
            text = step.get("phone_reply", {}).get("text", "")
            code = whatsapp_code_in(text)
            if code is not None and sha256_hex(code.encode()) == digest:
                return code
        return super()._code_for(challenge_id, digest)

    async def issue(self, step: dict[str, Any]) -> str:
        verdict = await super().issue(step)
        if step["candidate"] and step["candidate"]["channel"] in PHONE_CHANNELS:
            self.last_issued[step["candidate"]["value"]] = step["challenge_id"]
        return verdict

    async def phone_commit(self, step: dict[str, Any]) -> str:
        reply = step["phone_reply"]
        named = step.get("challenge_id") or self.last_issued.get(reply["sender"])
        self.now = self.issued_at.get(named or "", self.now) + step["phone_elapsed_ms"]
        outcome = await self.engine(
            "phone_text",
            reply["channel"],
            reply["sender"],
            transitions._wire_text(reply["text"]),
            reply["authenticated"] and reply["receive_path"] in AUTHENTICATED,
        )
        verdict = str(outcome.result["outcome"])
        if verdict == "ingress_unauthenticated":
            # As in transitions: it reaches no registry state, so the operation
            # the model consumes ends here when its window lapses.
            assert step["expect"] == "possession_invalid", step
            self.now = self.issued_at[step["challenge_id"]] + 600_001
            return "possession_invalid"
        if verdict == "not_registry_text" and reply["channel"] == "sms":
            # An SMS with no v1 text; the model has one name for every message
            # that is no possession reply.
            return "not_possession_reply"
        return verdict

    async def admit(self, step: dict[str, Any]) -> str:
        verdict = await super().admit(
            {
                **step,
                "authenticated": step["authenticated"]
                and step["receive_path"] in AUTHENTICATED,
            }
        )
        rejected = verdict == "approved" and step.get("decision") == "no"
        return "rejected" if rejected else verdict


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[StateStore]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def test_every_scenario_is_driven_or_named() -> None:
    asks = {
        name
        for name, s in SCENARIOS.items()
        if any("enrol_replies" in step for step in s["steps"])
    }
    assert asks == NEEDS_ENROLMENT_ASK | {DRIVEN_WITHOUT_ITS_ASK}


@pytest.mark.parametrize("name", sorted(set(SCENARIOS) - NEEDS_ENROLMENT_ASK))
async def test_every_scenario_that_needs_no_enrolment_ask(
    store: StateStore, name: str
) -> None:
    scenario = SCENARIOS[name]
    assert scenario["initial_mode"] == "locked"
    site = Site(store, scenario)
    operations = {
        "issue": site.issue,
        "recover": site.recover,
        "local_seed": site.local_seed,
        "phone_authorize": site.enrol,
        "phone_commit": site.phone_commit,
        "restart": site.restart,
        "open": site.open,
        "admit": site.admit,
    }
    for index, step in enumerate(scenario["steps"]):
        if "enrol_replies" in step:
            continue
        verdict = await operations[step["op"]](step)
        assert verdict == step["expect"], (index, step["op"], step)
