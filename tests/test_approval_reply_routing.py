# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A reply naming one proposal is heard only by that proposal's listener.

With two proposals open for the same approver, a listener that took the other
proposal's `YES-<id>` would drop it as not its own, and the approved proposal
would expire to its safe default. Every approval listener passes such a reply
over and leaves it for its own: the governed and host-state Tier C readers,
the local console, and the SMS and WhatsApp listeners.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.actions.alert_delivery import (
    AlertSendReceipt,
    InboundApprovalResponse,
    InboundWhatsAppMessage,
)
from ori.actions.alert_failover import AlertFailoverSender
from ori.actions.sms import SMSAction
from ori.actions.whatsapp import WhatsAppAction
from ori.network.events import ReasoningResult
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.approval_replies import names_another_proposal
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_approvers import listen_for_reply, next_approver_reply
from ori.security.approvers.forms import PhoneIngress
from ori.security.offline_tokens import OfflineTierCTokenVerifier
from ori.skills.signing import canonical_signed_payload
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.approvers_seed import (
    APPROVER_PHONE,
    answering_approver,
    seed_sms_approver,
)
from tests.test_action_target_binding import CONTACT, _Host
from tests.test_tier_c_governed_approval import (
    _event,
    _facts,
    _Skill,
)
from tests.waiting import drained, wait_until

#: Reply codes, and where a test needs both, the proposal IDs they are for.
MINE = "AAAA1111"
THEIRS = "BBBB2222"
MINE_ID = "CCCC3333"
THEIRS_ID = "DDDD4444"
#: The ingresses a run authenticates, as the modem-only run does.
MODEM = frozenset({PhoneIngress.MODEM})
#: A v2 token naming the other proposal, in the base64url compact form.
COMPACT_THEIRS = (
    base64.urlsafe_b64encode(
        f'{{"token_version":2,"token_id":"t3","proposal_id":"{THEIRS}"}}'.encode()
    )
    .decode()
    .rstrip("=")
)


@pytest.mark.parametrize(
    ("reply", "other"),
    [
        (f"YES-{THEIRS}", True),
        (f" no-{THEIRS.lower()}. ", True),
        ("YES-", True),  # names an empty id, never this one
        (f"YES-{MINE}", False),
        (f"yes-{MINE.lower()}.", False),
        ("YES", False),  # bare: no proposal named
        ("hello", False),
        (f"MAYBE-{THEIRS}", False),  # not a decision
        (f"TOKEN:{THEIRS}", False),  # no payload to read: its listener refuses it
        (f'TOKEN:{{"token_version":2,"token_id":"t1","proposal_id":"{THEIRS}"}}', True),
        (f' token: {{"token_version":2,"proposal_id":"{THEIRS}"}} ', True),
        (f'TOKEN:{{"token_version":2,"token_id":"t1","proposal_id":"{MINE}"}}', False),
        # A v1 token has no proposal binding, whatever members it carries.
        (f'TOKEN:{{"token_id":"t1","proposal_id":"{THEIRS}"}}', False),
        (f'TOKEN:{{"token_version":3,"proposal_id":"{THEIRS}"}}', False),
        # A malformed version is no v2 token, as the verifier reads it.
        (f'TOKEN:{{"token_version":2.0,"proposal_id":"{THEIRS}"}}', False),
        (f'TOKEN:{{"token_version":"2","proposal_id":"{THEIRS}"}}', False),
        (f'TOKEN:{{"token_version":true,"proposal_id":"{THEIRS}"}}', False),
        (f'TOKEN:{{"token_version":2e0,"proposal_id":"{THEIRS}"}}', False),
        (f"TOKEN:{COMPACT_THEIRS}", True),
        (f'TOKEN:{{"proposal_id":"{THEIRS}","proposal_id":"{MINE}"}}', False),
        ('TOKEN:{"token_version":2,"proposal_id":7}', False),
        (f"YES-{THEIRS}é", False),  # not ASCII, so no decision
    ],
)
def test_only_a_decision_scoped_to_another_proposal_is_anothers(
    reply: str, other: bool
) -> None:
    assert names_another_proposal(reply, MINE) is other


def test_the_proposal_is_matched_whatever_its_case() -> None:
    assert names_another_proposal(f"YES-{MINE}", MINE.lower()) is False


@pytest.mark.parametrize("proposal_id", [None, ""])
def test_with_no_proposal_nothing_is_known_to_be_anothers(
    proposal_id: str | None,
) -> None:
    assert names_another_proposal(f"YES-{THEIRS}", proposal_id) is False


async def _store(tmp_path: Path) -> StateStore:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    return store


async def _unread(store: StateStore) -> list[str]:
    def read(conn: Any) -> list[str]:
        rows = conn.execute(
            "SELECT message FROM inbound_messages WHERE consumed_at IS NULL ORDER BY id"
        ).fetchall()
        return [str(row["message"]) for row in rows]

    return list(await store._run_read(read))


@pytest.mark.asyncio
async def test_a_tier_c_listener_leaves_another_proposals_reply_for_it(
    tmp_path: Path,
) -> None:
    store = await _store(tmp_path)
    try:
        since = now_ms() - 1
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        mine = await next_approver_reply(
            store, (APPROVER_PHONE,), since, 0.3, MINE, reply_code=MINE, ingresses=MODEM
        )
        assert mine is None
        assert await _unread(store) == [f"YES-{THEIRS}"]

        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"NO-{MINE}", ingress=PhoneIngress.MODEM
        )
        mine = await next_approver_reply(
            store, (APPROVER_PHONE,), since, 0.3, MINE, reply_code=MINE, ingresses=MODEM
        )
        theirs = await next_approver_reply(
            store,
            (APPROVER_PHONE,),
            since,
            0.3,
            THEIRS,
            reply_code=THEIRS,
            ingresses=MODEM,
        )
        assert mine is not None and mine.body == f"NO-{MINE}"
        assert theirs is not None and theirs.body == f"YES-{THEIRS}"
        assert await _unread(store) == []
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_noise_and_bare_replies_are_still_heard_by_the_listener(
    tmp_path: Path,
) -> None:
    # Only a reply scoped to another proposal is left: anything else is this
    # listener's to classify, as before.
    store = await _store(tmp_path)
    try:
        since = now_ms() - 1
        for body in ("hello", "YES"):
            await store.store_incoming_message(
                "sms", APPROVER_PHONE, body, ingress=PhoneIngress.MODEM
            )
            heard = await next_approver_reply(
                store,
                (APPROVER_PHONE,),
                since,
                0.3,
                MINE,
                reply_code=MINE,
                ingresses=MODEM,
            )
            assert heard is not None and heard.body == body
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_the_sms_listener_leaves_another_proposals_reply(
    tmp_path: Path,
) -> None:
    store = await _store(tmp_path)
    try:
        sms = SMSAction(state_store=store, poll_interval_seconds=1)
        listening = asyncio.create_task(
            sms.listen_for_response(APPROVER_PHONE, 5, proposal_id=MINE)
        )
        await asyncio.sleep(0.05)
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{MINE}", ingress=PhoneIngress.MODEM
        )
        assert await asyncio.wait_for(listening, 5) == f"YES-{MINE}"
        assert await _unread(store) == [f"YES-{THEIRS}"]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_the_local_console_leaves_another_proposals_reply(
    tmp_path: Path,
) -> None:
    store = await _store(tmp_path)
    try:
        dispatcher = ActionDispatcher(
            state_store=store, config={"local_console_enabled": True}
        )
        dispatcher._local_console_poll_interval_ms = 10
        channel = dispatcher._local_console_channel_id
        listening = asyncio.create_task(
            dispatcher._listen_for_local_console_response(
                store=store,
                from_number="local-operator",
                timeout_seconds=5,
                proposal_id=MINE,
            )
        )
        await asyncio.sleep(0.05)
        await store.store_incoming_message(
            channel, "local-operator", f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        await store.store_incoming_message(
            channel, "local-operator", f"NO-{MINE}", ingress=PhoneIngress.MODEM
        )
        assert await asyncio.wait_for(listening, 5) == f"NO-{MINE}"
        assert await _unread(store) == [f"YES-{THEIRS}"]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_the_local_console_leaves_another_proposals_token(
    tmp_path: Path,
) -> None:
    theirs = f'TOKEN:{{"token_version":2,"token_id":"t1","proposal_id":"{THEIRS}"}}'
    mine = f'TOKEN:{{"token_version":2,"token_id":"t2","proposal_id":"{MINE}"}}'
    store = await _store(tmp_path)
    try:
        dispatcher = ActionDispatcher(
            state_store=store, config={"local_console_enabled": True}
        )
        dispatcher._local_console_poll_interval_ms = 10
        channel = dispatcher._local_console_channel_id
        listening = asyncio.create_task(
            dispatcher._listen_for_local_console_response(
                store=store,
                from_number="local-operator",
                timeout_seconds=5,
                proposal_id=MINE,
            )
        )
        await asyncio.sleep(0.05)
        await store.store_incoming_message(
            channel, "local-operator", theirs, ingress=PhoneIngress.MODEM
        )
        await store.store_incoming_message(
            channel, "local-operator", mine, ingress=PhoneIngress.MODEM
        )
        assert await asyncio.wait_for(listening, 5) == mine
        assert await _unread(store) == [theirs]
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("console_store", "token_decides"),
    [("local_console", True), ("sms", False), ("whatsapp", False)],
)
async def test_a_token_read_from_a_phone_store_decides_no_tier_b_ask(
    tmp_path: Path, console_store: str, token_decides: bool
) -> None:
    """The token is valid, so only the store it was read from refuses it; the
    ask stays open, and the operator's own `YES-<code>` then decides it."""
    key = Ed25519PrivateKey.generate()
    now_s = int(time.time())
    token: dict[str, Any] = {
        "token_id": "t1",
        "device_id": "dev-01",
        "action_scope": "reset_kernel_subsystem",
        "issued_at": now_s - 5,
        "expires_at": now_s + 120,
        "nonce": "n1",
    }
    signature = key.sign(canonical_signed_payload(token))
    token["signature"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
    public = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")
    store = await _store(tmp_path)
    try:
        host = _Host(store=store, console=True)
        dispatcher = host.dispatcher
        dispatcher._local_console_channel_id = console_store
        dispatcher._offline_token_verifier = OfflineTierCTokenVerifier(
            public_key_b64=public
        )
        asking = asyncio.create_task(
            host.dispatch(
                "reset_kernel_subsystem",
                context={"reset_kernel_subsystem": "i2c-bcm2835"},
            )
        )
        await wait_until(
            lambda: bool(dispatcher._reply_codes._codes), what="the ask's code"
        )
        (code,) = dispatcher._reply_codes._codes.values()
        await asyncio.sleep(0.05)
        await store.store_incoming_message(
            console_store,
            CONTACT,
            f"TOKEN:{json.dumps(token)}",
            ingress=PhoneIngress.MODEM,
        )
        if not token_decides:
            # Had the token ended the ask either way, this YES would run nothing.
            for _ in range(500):
                if not await _unread(store):
                    break
                await asyncio.sleep(0.01)
            assert await _unread(store) == []
            assert host.resets == []
            await store.store_incoming_message(
                console_store, CONTACT, f"YES-{code}", ingress=PhoneIngress.MODEM
            )
        result = await asyncio.wait_for(asking, 10)
        assert host.resets == ["i2c-bcm2835"]
        assert result.approved is True
        assert ("TOKEN" in str(result.operator_response)) is token_decides
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_the_whatsapp_listener_passes_over_another_proposals_reply() -> None:
    def inbound(body: str, n: int) -> InboundWhatsAppMessage:
        return InboundWhatsAppMessage(
            provider_message_id=f"SM{n}",
            from_number="whatsapp:+234111",
            body=body,
            received_at_ms=now_ms(),
        )

    class Provider:
        async def send_template(self, to: str, template_id: str, variables: Any):
            return AlertSendReceipt.accepted_without_provider_receipt(
                channel="whatsapp"
            )

        async def send_session_reply(self, to: str, message: str):
            return AlertSendReceipt.accepted_without_provider_receipt(
                channel="whatsapp"
            )

        async def get_incoming(self, from_number: str, since_ms: int):
            return [inbound(f"YES-{THEIRS}", 1), inbound(f"YES-{MINE}", 2)]

        async def get_delivery_receipt(self, provider_message_id: str):
            return None

    action = WhatsAppAction(provider=Provider())
    action._POLL_INTERVAL_SECONDS = 0
    reply = await action.listen_for_response(
        from_number="whatsapp:+234111", timeout_seconds=5, proposal_id=MINE
    )
    assert reply == f"YES-{MINE}"


class _Asker:
    """Records each approval ask; the replies are stored by the test."""

    def __init__(self) -> None:
        self.proposals: list[str] = []

    async def send(self, *, alert: Any, to_number: str) -> bool:
        if alert.intent.value == "tier_c_approval":
            self.proposals.append(str(alert.template_variables[3]))
        return True


@pytest.mark.asyncio
async def test_two_open_governed_proposals_each_hear_their_own_reply(
    tmp_path: Path,
) -> None:
    """Through dispatch: the first proposal's listener polls first once
    `YES-<second's code>` is stored, and the second proposal is still approved.
    MINE and THEIRS are the asks' reply codes; MINE_ID and THEIRS_ID their
    proposal IDs."""
    store = await _store(tmp_path)
    journal: list[str] = []
    stored = asyncio.Event()
    polled_after: set[str] = set()
    real_consume = store.consume_incoming_reply

    async def first_listener_first(*args: Any, **kwargs: Any) -> Any:
        task = asyncio.current_task()
        name = task.get_name() if task is not None else ""
        # The second listener hears nothing until the first has completed a
        # poll that began with the reply already stored.
        if (
            name == f"approval:{THEIRS_ID}"
            and f"approval:{MINE_ID}" not in polled_after
        ):
            return None
        began_after = stored.is_set()
        found = await real_consume(*args, **kwargs)
        if began_after:
            polled_after.add(name)
        return found

    store.consume_incoming_reply = first_listener_first  # type: ignore[method-assign]
    asker = _Asker()
    try:
        seeded = await seed_sms_approver(store)
        dispatcher = ActionDispatcher(
            state_store=store,
            alert_sender=asker,
            config={"operator_contact": "+2348000000000", "relay_enabled": True},
            authority_facts=lambda zone_id=None: _facts(),
            approvers=lambda: SimpleNamespace(registry=seeded.registry),
        )

        async def act(*_args: Any, **_kwargs: Any) -> bool:
            journal.append("act:trip_relay")
            return True

        async def safe_default(*_args: Any, **_kwargs: Any) -> bool:
            journal.append("act:log_to_dashboard")
            return True

        dispatcher.register_executor("trip_relay", act)
        dispatcher.register_executor("log_to_dashboard", safe_default)

        def propose() -> asyncio.Task[Any]:
            return asyncio.create_task(
                dispatcher.dispatch(
                    action="trip_relay",
                    tier="C",
                    context=SkillContext(
                        skill=_Skill(),
                        event=_event(),
                        state_store=store,
                        trigger_name="t",
                    ),
                    result=ReasoningResult(
                        text="",
                        tier="rule",
                        reasoning_source="rule",
                        model="m",
                        tokens_used=0,
                        latency_ms=0,
                    ),
                    approval_timeout=30,
                )
            )

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                side_effect=[MINE_ID, THEIRS_ID],
            ),
            patch(
                "ori.reasoning.phone_replies.draw_reply_code",
                side_effect=[MINE, THEIRS],
            ),
        ):
            first = propose()
            await wait_until(lambda: MINE in asker.proposals, what="the first ask")
            second = propose()
            await wait_until(lambda: THEIRS in asker.proposals, what="the second ask")
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        stored.set()
        approved = await asyncio.wait_for(second, 10)
        assert f"approval:{MINE_ID}" in polled_after

        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"NO-{MINE}", ingress=PhoneIngress.MODEM
        )
        rejected = await asyncio.wait_for(first, 10)
        await drained(dispatcher)
    finally:
        await store.close()
    assert approved.proposal_id == THEIRS_ID
    assert approved.approved is True and approved.executed is True
    assert rejected.proposal_id == MINE_ID and rejected.approved is False
    assert journal.count("act:trip_relay") == 1


@pytest.mark.asyncio
async def test_the_failover_sender_hands_each_listener_the_proposal(
    tmp_path: Path,
) -> None:
    store = await _store(tmp_path)
    try:
        sms = SMSAction(state_store=store, poll_interval_seconds=1)
        sender = AlertFailoverSender(
            primary_channel="sms", sms_sender=sms, whatsapp_sender=None
        )
        listening = asyncio.create_task(
            sender.listen_for_response(APPROVER_PHONE, 5, proposal_id=MINE)
        )
        await asyncio.sleep(0.05)
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{MINE}", ingress=PhoneIngress.MODEM
        )
        assert await asyncio.wait_for(listening, 5) == f"YES-{MINE}"
        assert await _unread(store) == [f"YES-{THEIRS}"]
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("enrolled", [True, False])
async def test_a_legacy_ask_hears_only_its_own_proposals_reply(
    tmp_path: Path, enrolled: bool
) -> None:
    """The legacy workflow's listener, for a Tier C ask (the enrolled approvers)
    and a Tier B one (`operator_contact` through the alert sender)."""
    store = await _store(tmp_path)
    try:
        sms = SMSAction(state_store=store, poll_interval_seconds=1)
        asked: str | tuple[str, ...] = (APPROVER_PHONE,) if enrolled else APPROVER_PHONE
        listening = asyncio.create_task(
            listen_for_reply(
                (asked, MINE_ID, MINE), 5, store, sms, time.monotonic, MODEM
            )
        )
        await asyncio.sleep(0.05)
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"NO-{MINE}", ingress=PhoneIngress.MODEM
        )
        heard = await asyncio.wait_for(listening, 5)
        body = heard.body if isinstance(heard, InboundApprovalResponse) else heard
        assert body == f"NO-{MINE}"
        assert await _unread(store) == [f"YES-{THEIRS}"]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_the_test_relay_is_not_held_by_a_reply_left_for_another_proposal(
    tmp_path: Path,
) -> None:
    """`answering_approver` waits only on the reply it stored, so a row a
    listener leaves for another proposal never holds the next scripted reply."""

    class Twice:
        def __init__(self) -> None:
            self.replies = [f"NO-{MINE}", f"YES-{MINE}"]

        async def listen_for_response(
            self, *, from_number: str, timeout_seconds: int
        ) -> str | None:
            return self.replies.pop(0) if self.replies else None

    store = await _store(tmp_path)
    try:
        await store.store_incoming_message(
            "sms", APPROVER_PHONE, f"YES-{THEIRS}", ingress=PhoneIngress.MODEM
        )
        await answering_approver(store, Twice())
        since = now_ms() - 60_000
        for expected in (f"NO-{MINE}", f"YES-{MINE}"):
            heard = await next_approver_reply(
                store,
                (APPROVER_PHONE,),
                since,
                5,
                MINE,
                reply_code=MINE,
                ingresses=MODEM,
            )
            assert heard is not None and heard.body == expected
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("enrolled", [True, False])
async def test_a_coded_reply_just_after_a_refused_one_is_heard(
    tmp_path: Path, enrolled: bool
) -> None:
    """A bare `YES` and then `YES-<code>` land within one poll: the bare one
    is refused, and the ask is decided on the coded one. Every wait of the ask
    reads from when its listening began, not from when the refusal ended it."""
    store = await _store(tmp_path)
    try:
        registry = SimpleNamespace(
            context=SimpleNamespace(authenticated_ingresses=MODEM)
        )
        sms = SMSAction(state_store=store, poll_interval_seconds=1)
        dispatcher = ActionDispatcher(
            state_store=store,
            alert_sender=sms,
            approvers=lambda: SimpleNamespace(registry=registry),
        )
        code = dispatcher._reply_codes.issue(MINE_ID)
        ask = SimpleNamespace(
            receipt=AlertSendReceipt.accepted_without_provider_receipt(channel="sms")
        )
        asked: str | tuple[str, ...] = (APPROVER_PHONE,) if enrolled else APPROVER_PHONE
        listening = asyncio.create_task(
            dispatcher._heard_phone_reply(asked, 4, store, MINE_ID, ask)  # type: ignore[arg-type]
        )
        await asyncio.sleep(0.05)
        for body in ("YES", f"YES-{code}"):
            await store.store_incoming_message(
                "sms", APPROVER_PHONE, body, ingress=PhoneIngress.MODEM
            )
        reply, _inbound, end = await asyncio.wait_for(listening, 6)
        assert (reply, end) == (f"YES-{code}", "")
        assert await _unread(store) == []
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_the_whatsapp_listener_passes_over_a_reply_naming_no_code() -> None:
    """The provider keeps what it returns, so a reply naming no code is passed
    over rather than handed back on every listen of the same ask."""
    seen = now_ms()

    class Provider:
        async def get_incoming(self, from_number: str, since_ms: int):
            return [
                InboundWhatsAppMessage(
                    provider_message_id=f"SM{n}",
                    from_number="whatsapp:+234111",
                    body=body,
                    received_at_ms=seen + n,
                )
                for n, body in enumerate(("YES", f"YES-{MINE_ID}", f"yes-{MINE}."))
            ]

    action = WhatsAppAction(provider=Provider())  # type: ignore[arg-type]
    action._POLL_INTERVAL_SECONDS = 0
    reply = await action.listen_for_response(
        from_number="whatsapp:+234111",
        timeout_seconds=5,
        since_ms=seen,
        proposal_id=MINE,
    )
    assert reply == f"yes-{MINE}."


@pytest.mark.asyncio
async def test_the_console_names_the_proposal_id_after_input_it_cannot_read(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = await _store(tmp_path)
    try:
        dispatcher = ActionDispatcher(
            state_store=store, config={"local_console_enabled": True}
        )
        dispatcher._local_console_poll_interval_ms = 10
        dispatcher._reply_codes.issue(MINE)
        channel = dispatcher._local_console_channel_id
        listening = asyncio.create_task(
            dispatcher._listen_for_local_console_response(
                store=store,
                from_number="local-operator",
                timeout_seconds=5,
                proposal_id=MINE,
            )
        )
        await asyncio.sleep(0.05)
        with caplog.at_level("WARNING", logger="ori.reasoning.action_dispatcher"):
            for body in ("maybe", f"NO-{MINE}"):
                await store.store_incoming_message(
                    channel, "local-operator", body, ingress=PhoneIngress.MODEM
                )
            assert await asyncio.wait_for(listening, 5) == f"NO-{MINE}"
        assert f"Reply YES-{MINE} or NO-{MINE}." in caplog.text
        assert "maybe" not in caplog.text
    finally:
        await store.close()
