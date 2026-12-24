# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Host-state Tier C asks and approvals, and SMS ingress, against a real registry.

Under tier-c-approvers/v1 only an enrolled `sms` approver, on a channel the
registry counts as authenticated, approves a Tier C proposal; the console and
`operator_contact` never do, and Tier B is unchanged.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.actions.sms import SMSAction
from ori.network.events import ActionTier
from ori.reasoning.tier_c_approvers import (
    admitted_as,
    approval_contacts,
    may_approve,
)
from ori.security.approvers.forms import PhoneIngress
from ori.security.approvers.registry import ApproverRegistry
from ori.state.store import StateStore
from tests.approvers_seed import APPROVER_PHONE, seed_sms_approver
from tests.test_approver_registry_engine import _rebind_device

CONTACT = "+2348000000000"
STRANGER = "+2348111111111"
C = ActionTier.HARD_PHYSICAL
B = ActionTier.SOFT_PHYSICAL


def _reply(
    sender: str, channel: str = "sms", ingress: PhoneIngress | None = PhoneIngress.MODEM
) -> InboundApprovalResponse:
    return InboundApprovalResponse(
        body="YES",
        channel=channel,
        from_number=sender,
        received_at_ms=0,
        ingress=ingress,
    )


async def _store(tmp_path: Path) -> StateStore:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    return store


async def _seeded(tmp_path: Path) -> tuple[StateStore, Any]:
    store = await _store(tmp_path)
    seeded = await seed_sms_approver(store)
    return store, (lambda: SimpleNamespace(registry=seeded.registry))


@pytest.mark.asyncio
async def test_the_enrolled_approver_approves_tier_c(tmp_path: Path) -> None:
    store, provider = await _seeded(tmp_path)
    try:
        assert await may_approve(C, False, _reply(APPROVER_PHONE), provider, store)
        assert await approval_contacts(
            C, {"operator_contact": CONTACT}, store, provider
        ) == (APPROVER_PHONE,)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_no_authenticated_ingress_approves_no_host_tier_c(
    tmp_path: Path,
) -> None:
    """With no authenticated ingress this run, even a modem-marked reply
    approves nothing (tier-c-approvers/v2)."""
    store, provider = await _seeded(tmp_path)
    registry = provider().registry
    webhook_only = ApproverRegistry(
        dataclasses.replace(registry.context, authenticated_ingresses=frozenset()),
        clock=lambda: 1_000_000,
    )
    try:
        assert not await may_approve(
            C,
            False,
            _reply(APPROVER_PHONE),
            lambda: SimpleNamespace(registry=webhook_only),
            store,
        )
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("ingress", [PhoneIngress.WEBHOOK, None])
async def test_a_reply_no_authenticated_ingress_stored_is_never_authenticated(
    tmp_path: Path, ingress: PhoneIngress | None
) -> None:
    """The admission boundary on its own, whatever read the reply: with only
    the modem authenticated, an enrolled approver's text approves only as the
    modem stored it."""
    store, seeded = await _seeded(tmp_path)
    registry = seeded().registry
    modem_only = ApproverRegistry(
        dataclasses.replace(
            registry.context, authenticated_ingresses=frozenset({PhoneIngress.MODEM})
        ),
        clock=lambda: 1_000_000,
    )
    provider = lambda: SimpleNamespace(registry=modem_only)  # noqa: E731
    reply = _reply(APPROVER_PHONE, ingress=ingress)
    try:
        assert not await may_approve(C, False, reply, provider, store)
        assert admitted_as(provider, reply)["authenticated"] is False
        assert admitted_as(provider, _reply(APPROVER_PHONE))["authenticated"] is True
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("console", "sender", "channel"),
    [
        (True, APPROVER_PHONE, "sms"),  # the console presents no enrolled key
        (False, CONTACT, "sms"),  # operator_contact is not an approver
        (False, STRANGER, "sms"),
        (False, APPROVER_PHONE, "whatsapp"),  # no authenticated WhatsApp ingress
    ],
)
async def test_nobody_else_approves_tier_c(
    tmp_path: Path, console: bool, sender: str, channel: str
) -> None:
    store, provider = await _seeded(tmp_path)
    try:
        assert not await may_approve(
            C, console, _reply(sender, channel), provider, store
        )
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_no_reply_approves_tier_c(tmp_path: Path) -> None:
    store, provider = await _seeded(tmp_path)
    try:
        assert not await may_approve(C, False, None, provider, store)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_an_unauthenticated_channel_approves_nobody(tmp_path: Path) -> None:
    store, provider = await _seeded(tmp_path)
    registry = provider().registry
    # The same, readable registry: only its authenticated channels differ.
    unauthenticated_registry = ApproverRegistry(
        dataclasses.replace(
            registry.context,
            authenticated_ingresses=frozenset(),
        ),
        clock=lambda: 1_000_000,
    )
    unauthenticated = lambda: SimpleNamespace(  # noqa: E731
        registry=unauthenticated_registry
    )
    try:
        assert await may_approve(C, False, _reply(APPROVER_PHONE), provider, store)
        assert await approval_contacts(
            C, {"operator_contact": CONTACT}, store, unauthenticated
        ) == (APPROVER_PHONE,)
        assert not await may_approve(
            C, False, _reply(APPROVER_PHONE), unauthenticated, store
        )
        assert not await may_approve(C, False, _reply(APPROVER_PHONE), None, store)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_with_no_approver_nobody_is_asked_or_approves(tmp_path: Path) -> None:
    store = await _store(tmp_path)
    try:
        assert (
            await approval_contacts(
                C, {"operator_contact": CONTACT}, store, lambda: None
            )
            == ()
        )
        assert not await may_approve(C, False, _reply(CONTACT), lambda: None, store)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_tier_b_stays_on_operator_contact(tmp_path: Path) -> None:
    store = await _store(tmp_path)
    try:
        assert (
            await approval_contacts(B, {"operator_contact": CONTACT}, store, None)
            == CONTACT
        )
        assert await may_approve(B, True, None, None, store)
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sender", "stored"), [(APPROVER_PHONE, True), (STRANGER, False)]
)
async def test_sms_ingress_stores_an_enrolled_approvers_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sender: str, stored: bool
) -> None:
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store, provider = await _seeded(tmp_path)
    try:
        # The approver is not a configured contact: only enrolment admits it.
        action = SMSAction(
            state_store=store, allowed_senders={CONTACT}, approvers=provider
        )
        ok = await action.ingest_incoming_webhook(
            {"from": sender, "text": "YES-AB12CD34"}, authenticated=True
        )
        # Stored as the webhook's: a listener reading the modem's replies only
        # never sees it.
        assert (
            await store.consume_incoming_reply(
                (("sms", sender),), 0, ingresses=frozenset({PhoneIngress.MODEM})
            )
            is None
        )
        found = await store.consume_incoming_reply(
            (("sms", sender),), 0, ingresses=frozenset({PhoneIngress.WEBHOOK})
        )
    finally:
        await store.close()
    assert ok is stored
    assert (found is not None) is stored
    if found is not None:
        assert found[:2] == (sender, "YES-AB12CD34")


@pytest.mark.asyncio
async def test_a_registry_bound_elsewhere_has_no_approver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A device or site mismatch locks Tier C: nobody is asked, no reply
    approves, and ingress stores no approver's text (tier-c-approvers/v1)."""
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store, provider = await _seeded(tmp_path)
    try:
        await _rebind_device(store, "edge-OTHER")
        contacts = await approval_contacts(
            C, {"operator_contact": CONTACT}, store, provider
        )
        approved = await may_approve(C, False, _reply(APPROVER_PHONE), provider, store)
        action = SMSAction(
            state_store=store, allowed_senders={CONTACT}, approvers=provider
        )
        stored = await action.ingest_incoming_webhook(
            {"from": APPROVER_PHONE, "text": "YES-AB12CD34"}
        )
    finally:
        await store.close()
    assert contacts == ()
    assert not approved
    assert not stored


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sent_as",
    [
        "whatsapp:" + APPROVER_PHONE,
        "tel:" + APPROVER_PHONE,
        " +234 (801) 234-5678 ",
        "x" + APPROVER_PHONE + "ext",
    ],
)
@pytest.mark.parametrize("also_a_contact", [False, True])
async def test_an_approvers_number_counts_only_as_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sent_as: str, also_a_contact: bool
) -> None:
    """A sender coerced into an approver's E.164 number is not that approver,
    even when the number is also a configured contact (tier-c-approvers/v1)."""
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store, provider = await _seeded(tmp_path)
    allowed = {CONTACT, APPROVER_PHONE} if also_a_contact else {CONTACT}
    try:
        action = SMSAction(
            state_store=store, allowed_senders=allowed, approvers=provider
        )
        ok = await action.ingest_incoming_webhook(
            {"from": sent_as, "text": "YES-AB12CD34"}, authenticated=True
        )
        found = await store.consume_incoming_reply(
            (("sms", APPROVER_PHONE),), 0, ingresses=frozenset({PhoneIngress.WEBHOOK})
        )
    finally:
        await store.close()
    assert not ok
    assert found is None


@pytest.mark.asyncio
@pytest.mark.parametrize("registered", [True, False])
async def test_the_dispatcher_asks_the_enrolled_approver_through_its_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registered: bool
) -> None:
    """Host-state Tier C through the real dispatcher and registry, no stand-ins:
    the ask goes to the enrolled approver, and to nobody without a registry."""
    from ori.network.events import ReasoningResult
    from ori.reasoning.elevator import SkillContext
    from tests.targets import TargetedDispatcher as ActionDispatcher
    from tests.test_tier_c_governed_approval import _event, _HostSkill

    monkeypatch.delenv("AT_API_KEY", raising=False)
    store, provider = await _seeded(tmp_path)
    asked: list[str] = []

    class _Sender:
        async def send(self, *, alert: Any, to_number: str) -> bool:
            if alert.intent.value == "tier_c_approval":
                asked.append(to_number)
            return True

    try:
        dispatcher = ActionDispatcher(
            state_store=store,
            alert_sender=_Sender(),
            config={"operator_contact": CONTACT},
            approvers=provider if registered else None,
        )
        ran: list[str] = []

        async def terminate(*_args: Any, **_kwargs: Any) -> bool:
            ran.append("terminate_process")
            return True

        dispatcher.register_executor("terminate_process", terminate)
        outcome = await dispatcher.dispatch(
            action="terminate_process",
            tier="C",
            context=SkillContext(
                skill=_HostSkill(), event=_event(), state_store=store, trigger_name="t"
            ),
            result=ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            approval_timeout=1,
        )
    finally:
        await store.close()
    assert asked == ([APPROVER_PHONE] if registered else [])
    assert ran == [] and not outcome.approved
