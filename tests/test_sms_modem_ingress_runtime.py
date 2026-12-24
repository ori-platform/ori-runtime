# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The modem ingress through the runtime, from the loader to an approval.

A configuration the real loader accepts starts the inbox; the runtime routes
what it reads into the real registry and store; a Tier C reply read from the
modem approves through the real dispatcher only as a reply from an enrolled
approver naming the ask's reply code (tier-c-approvers/v2, tier-c-approval/v2).
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.actions import sms as sms_module
from ori.actions.alert_delivery import OutboundAlert
from ori.actions.sms import ALLOWLISTED_BURST, SENDER_BURST, SMSAction
from ori.actions.sms_modem_inbox import ModemInbox
from ori.actions.sms_pdu import ListedPdu
from ori.config import Config
from ori.network.events import ReasoningResult
from ori.network.sms_webhook import SMSWebhookServer
from ori.runtime import OriRuntime
from ori.security.approvers.forms import PhoneIngress, b64
from ori.security.approvers.registry import ApproverRegistry
from ori.security.approvers.service import RegistryService
from ori.security.webhook_signatures import (
    WebhookSignatureConfig,
    WebhookSignatureVerifier,
)
from ori.state.store import StateStore
from tests.approvers_seed import APPROVER_PHONE, seed_sms_approver
from tests.test_approver_registry_engine import Site, _count_credentials
from tests.test_config import TestGsmReceiveInALegacyFile, _write_yaml
from tests.test_sms_modem_receive import DIGITS, _concat, pdu

CONTACT = "+2348000000000"
#: The approver's answer to the proposal whose ID it is given, as PDUs.
Answer = Callable[[str], list[ListedPdu]]
CODE = b64(b"\x01" * 16)  # the test minter's possession code


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[StateStore]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def _runtime() -> OriRuntime:
    return OriRuntime(config_path="ori.yaml")


def _loaded(tmp_path: Path, receive: str) -> dict[str, Any]:
    block = f"      enabled: true\n      port: /dev/ttyUSB0\n      receive: {receive}\n"
    yaml = TestGsmReceiveInALegacyFile()._yaml(block)
    return Config.load(_write_yaml(tmp_path, yaml)).actions.sms


# ── Start ────────────────────────────────────────────────────────────────────


async def test_a_loaded_receive_switch_starts_the_inbox(tmp_path: Path) -> None:
    runtime = _runtime()
    runtime._sms_action = SMSAction(config=_loaded(tmp_path, "true"))
    assert runtime._sms_action.modem_receive and runtime._sms_action.modem_ready
    task = runtime._start_sms_modem_receive_if_enabled()
    try:
        assert task is not None and isinstance(runtime._sms_modem_inbox, ModemInbox)
    finally:
        runtime._shutdown_event.set()
        if task is not None:
            task.cancel()


async def test_receive_off_starts_nothing(tmp_path: Path) -> None:
    runtime = _runtime()
    runtime._sms_action = SMSAction(config=_loaded(tmp_path, "false"))
    assert runtime._start_sms_modem_receive_if_enabled() is None
    assert runtime._sms_modem_inbox is None


async def test_a_modem_that_cannot_be_used_is_no_ingress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(sms_module, "_PYSERIAL_AVAILABLE", False)
    runtime = _runtime()
    runtime._sms_action = SMSAction(config=_loaded(tmp_path, "true"))
    with caplog.at_level(logging.CRITICAL):
        assert runtime._start_sms_modem_receive_if_enabled() is None
    assert runtime._sms_modem_inbox is None
    assert "no SMS is read from it" in caplog.text


# ── Whether `sms` is authenticated ───────────────────────────────────────────


def _verifier(mode: str) -> WebhookSignatureVerifier:
    return WebhookSignatureVerifier(
        WebhookSignatureConfig(
            mode=mode, shared_secret="" if mode == "token_only" else "s"
        )
    )


MODEM = frozenset({PhoneIngress.MODEM})
WEBHOOK = frozenset({PhoneIngress.WEBHOOK})
NONE: frozenset[PhoneIngress] = frozenset()


@pytest.mark.parametrize(
    ("webhook", "modem", "authenticated"),
    [
        (None, False, NONE),
        (None, True, MODEM),
        ("token_only", False, NONE),
        ("token_only", True, MODEM),
        ("hmac_required", False, WEBHOOK),
        ("hmac_required", True, MODEM | WEBHOOK),
    ],
)
async def test_each_ingress_is_authenticated_on_its_own(
    webhook: str | None,
    modem: bool,
    authenticated: frozenset[PhoneIngress],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The modem and a webhook that signs every request with a mandatory nonce
    are authenticated sms ingresses (tier-c-approvers/v2); a token-only webhook
    is not, and beside the modem it withdraws nothing from it."""
    from ori.runtime import _services

    captured: dict[str, Any] = {}

    async def prepare(store: object, config: object, **kwargs: object) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(_services, "prepare_registry_service", prepare)
    runtime = _runtime()
    if webhook is not None:
        runtime._sms_webhook_server = SMSWebhookServer(
            sms_action=AsyncMock(), token="t", signature_verifier=_verifier(webhook)
        )
    if modem:
        runtime._sms_modem_inbox = ModemInbox(AsyncMock(), AsyncMock())
    await runtime._prepare_approver_registry()
    assert captured["authenticated_ingresses"] == authenticated


# ── Enrolment through the modem ──────────────────────────────────────────────


async def _pending_possession(
    store: StateStore, value: str = APPROVER_PHONE
) -> tuple[Site, str]:
    site = Site(store)
    owner = await site.seeded()
    challenge = await site.issue(
        "enrol", {"approver_id": None, "channel": "sms", "value": value}
    )
    (candidate,) = challenge["candidates"]
    await site.op(
        "enrol",
        {
            "challenge_id": challenge["challenge_id"],
            "candidate": candidate,
            "authorization": site.authorization(challenge, owner, "owner"),
            "possession": None,
        },
    )
    return site, f"ORI-POSSESS-V1 {challenge['challenge_id']} {CODE}"


def _routed(
    store: StateStore,
    registry: ApproverRegistry,
    provider: Callable[[], object] | None = None,
    contacts: frozenset[str] = frozenset({CONTACT}),
) -> OriRuntime:
    runtime = _runtime()
    runtime._approver_registry = RegistryService(store, registry)
    runtime._sms_action = SMSAction(
        state_store=store, allowed_senders=contacts, approvers=provider
    )
    return runtime


async def _poll(runtime: OriRuntime, *listed: ListedPdu) -> int:
    async def read() -> list[ListedPdu]:
        return list(listed)

    return await ModemInbox(read, runtime._modem_message).poll()


async def _unread(store: StateStore) -> int:
    def count() -> int:
        assert store._conn is not None
        return int(
            store._conn.execute("SELECT COUNT(*) FROM inbound_messages").fetchone()[0]
        )

    return await store._run_write(count)


async def test_a_possession_text_read_from_the_modem_enrols_once(
    store: StateStore,
) -> None:
    site, text = await _pending_possession(store)
    runtime = _routed(store, site.registry)
    before = await _count_credentials(store)
    await _poll(runtime, pdu(text))
    assert await _count_credentials(store) == before + 1
    # The repeat finds no pending operation: no second credential.
    await _poll(runtime, pdu(text))
    assert await _count_credentials(store) == before + 1
    assert await _unread(store) == 0  # a registry text never reaches approval


async def test_a_possession_text_in_two_ucs2_parts_enrols(store: StateStore) -> None:
    site, text = await _pending_possession(store)
    runtime = _routed(store, site.registry)
    listed: list[ListedPdu] = []

    async def read() -> list[ListedPdu]:
        taken = list(listed)
        listed.clear()
        return taken

    inbox = ModemInbox(read, runtime._modem_message)
    before = await _count_credentials(store)
    listed.append(pdu(text[30:], ucs2=True, header=_concat(77, 2, 2)))
    await inbox.poll()
    assert await _count_credentials(store) == before
    listed.append(pdu(text[:30], ucs2=True, header=_concat(77, 2, 1)))
    await inbox.poll()
    assert await _count_credentials(store) == before + 1


@pytest.mark.parametrize(
    "hostile",
    [
        {"digits": "2348111111111"},  # another phone
        {"digits": "08012345678", "toa": 0x81},  # the candidate, nationally
        {"dcs": 0x04},  # 8-bit data
    ],
    ids=["other-sender", "national-form", "undecodable"],
)
async def test_a_possession_text_from_anyone_else_or_undecodable_enrols_nothing(
    store: StateStore, hostile: dict[str, Any]
) -> None:
    site, text = await _pending_possession(store)
    runtime = _routed(store, site.registry)
    before = await _count_credentials(store)
    await _poll(runtime, pdu(text, **hostile))
    assert await _count_credentials(store) == before


async def test_a_possession_text_read_after_a_restart_enrols_nothing(
    store: StateStore,
) -> None:
    site, text = await _pending_possession(store)
    restarted = ApproverRegistry(
        dataclasses.replace(site.registry.context, run_id="run-2"),
        clock=lambda: site.now,
    )
    before = await _count_credentials(store)
    await _poll(_routed(store, restarted), pdu(text))
    assert await _count_credentials(store) == before


async def test_without_sms_authenticated_the_modem_enrols_nothing(
    store: StateStore,
) -> None:
    site, text = await _pending_possession(store)
    unauthenticated = ApproverRegistry(
        dataclasses.replace(site.registry.context, authenticated_ingresses=frozenset()),
        clock=lambda: site.now,
    )
    before = await _count_credentials(store)
    await _poll(_routed(store, unauthenticated), pdu(text))
    assert await _count_credentials(store) == before


def _eight_parts(text: str) -> list[ListedPdu]:
    chunks = [text[i : i + 67] for i in range(0, len(text), 67)]
    assert len(chunks) == 8
    return [
        pdu(chunk, ucs2=True, header=_concat(6, 8, n))
        for n, chunk in enumerate(chunks, 1)
    ]


# ── A Tier C reply through the real dispatcher ───────────────────────────────


def _result() -> ReasoningResult:
    return ReasoningResult(
        text="",
        tier="rule",
        reasoning_source="rule",
        model="m",
        tokens_used=0,
        latency_ms=0,
    )


#: Delivers the approver's answer to the proposal whose ID it is given.
Deliver = Callable[[OriRuntime, str], Awaitable[object]]


def _from_modem(answer: Answer) -> Deliver:
    return lambda runtime, pid: _poll(runtime, *answer(pid))


def _from_webhook(text: str, mode: str) -> Deliver:
    """*text*, sent by the approver to a real webhook in signature *mode*; every
    check the mode has passes."""
    from tests.test_approver_phone_ingress import _deliver, _request, _verifier

    async def deliver(runtime: OriRuntime, pid: str) -> object:
        server = SMSWebhookServer(
            sms_action=runtime._sms_action,
            token="t",
            signature_verifier=_verifier(mode),
            registry_text=runtime._registry_phone_text,
        )
        request = _request(text.format(pid=pid), sign=mode != "token_only")
        assert "200 OK" in await _deliver(server, request)
        return None

    return deliver


async def _dispatch_answered(
    store: StateStore,
    deliver: Deliver,
    monkeypatch: pytest.MonkeyPatch,
    config: dict[str, Any] | None = None,
    contacts: frozenset[str] = frozenset({CONTACT}),
) -> tuple[bool, list[str], list[bool], str | None]:
    """Dispatch host-state Tier C; the approver's answer to the ask's reply
    code is delivered once the dispatcher first listens, so it is stored after
    the ask. The registry trusts the modem and a signing webhook."""
    from ori.reasoning.elevator import SkillContext
    from tests.targets import TargetedDispatcher as ActionDispatcher
    from tests.test_tier_c_governed_approval import _event, _HostSkill

    monkeypatch.delenv("AT_API_KEY", raising=False)
    seeded = await seed_sms_approver(store)
    provider = lambda: SimpleNamespace(registry=seeded.registry)  # noqa: E731
    runtime = _routed(store, seeded.registry, provider, contacts)
    asked: list[bool] = []
    proposal: list[str] = []

    class _Sender:
        async def send(self, *, alert: OutboundAlert, to_number: str) -> bool:
            asked.append(alert.tier_c_ask)
            proposal.append(alert.template_variables[3])
            return True

    consume = store.consume_incoming_reply
    polled = False

    async def read_after_listening(
        channel: str,
        senders: tuple[str, ...],
        since_ms: int,
        leave: Callable[[str], bool] | None = None,
        *,
        ingresses: frozenset[PhoneIngress],
    ) -> tuple[str, str, int, PhoneIngress] | None:
        nonlocal polled
        if not polled:
            polled = True
            await deliver(runtime, proposal[0])
        return await consume(channel, senders, since_ms, leave, ingresses=ingresses)

    monkeypatch.setattr(store, "consume_incoming_reply", read_after_listening)
    dispatcher = ActionDispatcher(
        state_store=store,
        alert_sender=_Sender(),
        config={"operator_contact": CONTACT, **(config or {})},
        approvers=provider,
    )
    ran: list[str] = []

    async def terminate(*_args: object, **_kwargs: object) -> bool:
        ran.append("terminate_process")
        return True

    dispatcher.register_executor("terminate_process", terminate)
    outcome = await dispatcher.dispatch(
        action="terminate_process",
        tier="C",
        context=SkillContext(
            skill=_HostSkill(), event=_event(), state_store=store, trigger_name="t"
        ),
        result=_result(),
        approval_timeout=1,
    )
    return bool(outcome.approved), ran, asked, outcome.operator_response


@pytest.mark.parametrize(
    "answer",
    [
        lambda pid: [pdu(f"YES-{pid}")],
        lambda pid: [pdu(f"YES-{pid}", ucs2=True)],
        lambda pid: [
            pdu(f"-{pid}", header=_concat(3, 2, 2)),
            pdu("YES", header=_concat(3, 2, 1)),
        ],
        lambda pid: [pdu(f"YES-{pid}"), pdu(f"YES-{pid}")],  # a repeat
    ],
    ids=["gsm7", "ucs2", "two-parts-out-of-order", "repeated"],
)
async def test_a_scoped_yes_from_the_approver_read_from_the_modem_approves(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, answer: Answer
) -> None:
    approved, ran, asked, _heard = await _dispatch_answered(
        store, _from_modem(answer), monkeypatch
    )
    assert asked == [True]  # the ask was a Tier C ask
    assert approved and ran == ["terminate_process"]


@pytest.mark.parametrize(
    "answer",
    [
        lambda pid: [pdu("YES")],  # unscoped
        lambda pid: [pdu("YES-ZZ99ZZ99")],  # another ask's code
        lambda pid: [pdu(f"NO-{pid}")],
        lambda pid: [pdu(f"YES-{pid}", digits="2348111111111")],  # not enrolled
        lambda pid: [pdu(f"YES-{pid}", digits=DIGITS[3:], toa=0x81)],  # national
        lambda pid: [pdu(f"YES-{pid}", dcs=0x04)],  # undecodable
        lambda pid: [pdu("YES", header=_concat(4, 2, 1))],  # a part missing
        lambda pid: [pdu(f"YES-{pid}" + " x" * 40, ucs2=True)],  # one part, too long
        lambda pid: _eight_parts(f"YES-{pid} " + "x" * 520),  # past 480 characters
        lambda pid: [],
    ],
    ids=[
        "unscoped",
        "wrong-code",
        "no",
        "unenrolled",
        "national",
        "undecodable",
        "part-missing",
        "oversize-part",
        "oversize-message",
        "nothing",
    ],
)
async def test_any_other_modem_text_approves_nothing(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, answer: Answer
) -> None:
    approved, ran, _asked, _heard = await _dispatch_answered(
        store, _from_modem(answer), monkeypatch
    )
    assert not approved and ran == []


LEGACY_BARE = {"approval_require_scoped_replies": False}


@pytest.mark.parametrize("via", ["modem", "hmac_required"])
async def test_a_coded_reply_from_either_authenticated_ingress_approves(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, via: str
) -> None:
    """tier-c-approvers/v2: the modem and a webhook that signs every request
    with a mandatory nonce are both authenticated sms ingresses."""
    deliver = (
        _from_modem(lambda code: [pdu(f"YES-{code}")])
        if via == "modem"
        else _from_webhook("YES-{pid}", via)
    )
    approved, ran, asked, heard = await _dispatch_answered(store, deliver, monkeypatch)
    assert asked == [True]
    assert approved and ran == ["terminate_process"]
    assert heard is None  # a phone reply is never recorded as operator_response


async def test_a_token_only_webhook_reply_is_never_stored_or_heard(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    approved, ran, _asked, heard = await _dispatch_answered(
        store, _from_webhook("YES-{pid}", "token_only"), monkeypatch
    )
    assert not approved and ran == []
    assert heard is None
    assert await _unread(store) == 0


@pytest.mark.parametrize("via", ["modem", "hmac_required"])
@pytest.mark.parametrize("config", [None, LEGACY_BARE], ids=["scoped", "legacy"])
async def test_a_bare_phone_reply_approves_nothing_under_either_setting(
    store: StateStore,
    monkeypatch: pytest.MonkeyPatch,
    via: str,
    config: dict[str, Any] | None,
) -> None:
    """tier-c-approval/v2: approval_require_scoped_replies governs the local
    console only; a phone reply must name the reply code."""
    deliver = (
        _from_modem(lambda _code: [pdu("YES")])
        if via == "modem"
        else _from_webhook("YES", via)
    )
    approved, ran, _asked, heard = await _dispatch_answered(
        store, deliver, monkeypatch, config
    )
    assert not approved and ran == []
    assert heard is None


#: tier-c-approval/v2 *Where the code may travel*: the runtime's private host
#: stores of the ask and the reply, which no disclosure surface reads.
PRIVATE_CARRIAGE: frozenset[str] = frozenset({"inbound_messages"})


def _capture_proposal_ids(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The proposal IDs asks are issued for, in order."""
    from ori.reasoning.phone_replies import ReplyCodes

    issued: list[str] = []
    issue = ReplyCodes.issue

    def recording(
        self: ReplyCodes, proposal_id: str, live_ids: Iterable[str] = ()
    ) -> str:
        issued.append(proposal_id)
        return issue(self, proposal_id, live_ids)

    monkeypatch.setattr(ReplyCodes, "issue", recording)
    return issued


@pytest.mark.parametrize("via", ["modem", "hmac_required"])
async def test_a_phone_reply_naming_the_proposal_id_approves_nothing(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, via: str
) -> None:
    """The proposal ID is public (LAN projection, export); only the code decides."""
    issued = _capture_proposal_ids(monkeypatch)

    async def deliver(runtime: OriRuntime, _code: str) -> object:
        text = f"YES-{issued[0]}"
        if via == "modem":
            return await _poll(runtime, pdu(text))
        return await _from_webhook(text, via)(runtime, _code)

    approved, ran, _asked, heard = await _dispatch_answered(store, deliver, monkeypatch)
    assert issued, "no ask was issued"
    assert not approved and ran == []
    assert heard is None


@pytest.mark.parametrize("via", ["modem", "hmac_required"])
async def test_an_approving_code_reaches_no_log_and_no_stored_row(
    store: StateStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    via: str,
) -> None:
    """tier-c-approval/v2: the code travels only in private carriage.

    No log line holds it, and no stored row outside the inbound store.
    """
    codes: list[str] = []

    def remembered(answer: Deliver) -> Deliver:
        async def deliver(runtime: OriRuntime, code: str) -> object:
            codes.append(code)
            return await answer(runtime, code)

        return deliver

    answer = (
        _from_modem(lambda code: [pdu(f"YES-{code}")])
        if via == "modem"
        else _from_webhook("YES-{pid}", via)
    )
    with caplog.at_level(logging.DEBUG):
        approved, ran, _asked, _heard = await _dispatch_answered(
            store, remembered(answer), monkeypatch
        )
    assert approved and ran == ["terminate_process"]
    (code,) = codes
    assert code not in caplog.text
    import sqlite3

    with sqlite3.connect(store._db_path) as db:
        tables = [
            row[0]
            for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
        ]
        holding = {
            table
            for table in tables
            if any(
                code in str(value)
                for row in db.execute(f'SELECT * FROM "{table}"')  # noqa: S608
                for value in row
            )
        }
    assert holding <= PRIVATE_CARRIAGE, sorted(holding - PRIVATE_CARRIAGE)


SECOND_CONTACT = "+2348000000001"


@pytest.mark.parametrize(
    "flood",
    [
        [APPROVER_PHONE] * SENDER_BURST,
        [CONTACT, SECOND_CONTACT] * (ALLOWLISTED_BURST // 2),
    ],
    ids=["from-the-approver", "from-two-contacts"],
)
async def test_webhook_traffic_leaves_the_modem_reply_its_own_allowance(
    store: StateStore, monkeypatch: pytest.MonkeyPatch, flood: list[str]
) -> None:
    """Webhook texts that spend the webhook's whole allowance, from the
    approver's number or from contacts, leave the approver's modem reply
    stored, heard and approving: each ingress has its own rate. The flood
    names another ask's code, so it is left unread and approves nothing."""
    from tests.test_approver_phone_ingress import _deliver, _request, _verifier

    async def deliver(runtime: OriRuntime, pid: str) -> None:
        assert runtime._sms_action is not None
        server = SMSWebhookServer(
            sms_action=runtime._sms_action,
            token="t",
            signature_verifier=_verifier("hmac_required"),
            registry_text=runtime._registry_phone_text,
        )
        for n, sender in enumerate(flood):
            request = _request("YES-ZZ99ZZ99", sender=sender, nonce=f"flood-{n}")
            assert "200 OK" in await _deliver(server, request)
        # Every flood text was stored, so the webhook's allowance is spent.
        assert not any(runtime._sms_action.approval_refusals.values())
        await _poll(runtime, pdu(f"YES-{pid}"))
        assert not any(runtime._sms_action.approval_refusals.values())

    approved, ran, _asked, heard = await _dispatch_answered(
        store, deliver, monkeypatch, contacts=frozenset({CONTACT, SECOND_CONTACT})
    )
    assert approved and ran == ["terminate_process"]
    assert heard is None


def test_only_a_tier_c_ask_is_marked_for_the_modem() -> None:
    from ori.reasoning.action_dispatcher import ActionDispatcher
    from ori.reasoning.action_targets import on_target
    from ori.reasoning.elevator import SkillContext
    from tests.targets import FixedTarget
    from tests.test_tier_c_governed_approval import _event, _HostSkill

    dispatcher = ActionDispatcher(config={"operator_contact": CONTACT})
    context = on_target(
        SkillContext(
            skill=_HostSkill(), event=_event(), state_store=None, trigger_name="t"
        ),
        FixedTarget(),
    )
    for tier_c in (True, False):
        alert = dispatcher._approval_alert(
            context, _result(), "terminate_process", ("d", "AB12CD34", tier_c), None, 60
        )
        assert alert.tier_c_ask is tier_c


class _TierBSkill:
    name = "host-guard"
    version = "1.0.0"
    first_party = True
    config: dict[str, Any] = {}
    triggers: list[Any] = [{"name": "t", "requires_approval": True}]
    actions: dict[str, Any] = {
        "available": [{"name": "terminate_process", "tier": "B"}],
        "defaults": {"t": ["terminate_process"]},
    }
    sensors_required = [{"type": "cpu_percent"}]


async def test_a_tier_b_ask_is_not_a_tier_c_ask(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.reasoning.elevator import SkillContext
    from tests.targets import TargetedDispatcher as ActionDispatcher
    from tests.test_tier_c_governed_approval import _event

    asked: list[tuple[str, bool]] = []

    class _Sender:
        async def send(self, *, alert: OutboundAlert, to_number: str) -> bool:
            asked.append((to_number, alert.tier_c_ask))
            return True

    dispatcher = ActionDispatcher(
        state_store=store, alert_sender=_Sender(), config={"operator_contact": CONTACT}
    )
    dispatcher.register_executor("terminate_process", AsyncMock(return_value=True))
    await dispatcher.dispatch(
        action="terminate_process",
        tier="B",
        context=SkillContext(
            skill=_TierBSkill(), event=_event(), state_store=store, trigger_name="t"
        ),
        result=_result(),
        approval_timeout=1,
    )
    assert asked == [(CONTACT, False)]


@pytest.mark.parametrize(
    ("sender", "text", "stored"),
    [
        (APPROVER_PHONE, "  YES-AB12CD34 \r\n", True),
        (CONTACT, "YES-AB12CD34", True),
        ("+2348111111111", "YES-AB12CD34", False),  # neither contact nor approver
        ("08012345678", "YES-AB12CD34", False),  # not E.164
        (" " + APPROVER_PHONE, "YES-AB12CD34", False),  # never normalised
        (APPROVER_PHONE, " \r\n ", False),
        (APPROVER_PHONE, "Y" * 481, False),
        ("08012345678", "YES-AB12CD34", False),  # a configured contact, not E.164
    ],
)
async def test_a_modem_reply_meets_the_webhooks_checks_before_it_is_stored(
    store: StateStore, sender: str, text: str, stored: bool
) -> None:
    seeded = await seed_sms_approver(store)
    action = SMSAction(
        state_store=store,
        allowed_senders={CONTACT, "08012345678"},
        approvers=lambda: SimpleNamespace(registry=seeded.registry),
    )
    assert await action.ingest_modem_message(sender, text) is stored
    assert await _unread(store) == int(stored)
    if stored:
        found = await store.consume_incoming_reply("sms", (sender,), 0, ingresses=MODEM)
        assert found is not None and found[1] == text.strip()
        assert found[3] is PhoneIngress.MODEM


async def _governed_answered(
    tmp_path: Path, deliver: Deliver, *, scoped: bool = True
) -> tuple[list[str], list[bool], int]:
    """Propose governed Tier C; the approver's answer is delivered once the
    dispatcher first listens. The journal of writes and acts, the ask marks,
    and the replies left unread."""
    from tests.test_tier_c_governed_approval import (
        _dispatcher,
        _Operator,
        _propose,
        _recording_store,
        _settle,
    )

    class _ModemOperator(_Operator):
        """Asked by the dispatcher; answers only as *deliver* does."""

        def __init__(self) -> None:
            super().__init__(reply=None)
            self.marks: list[bool] = []

        async def send(self, *, alert: OutboundAlert, to_number: str) -> bool:
            if alert.intent.value == "tier_c_approval":
                self.marks.append(alert.tier_c_ask)
            return await super().send(alert=alert, to_number=to_number)

        async def listen_for_response(self, **_: object) -> None:
            return None

    journal: list[str] = []
    store = _recording_store(str(tmp_path / "s.db"), journal)
    await store.open()
    operator = _ModemOperator()
    try:
        dispatcher = await _dispatcher(store, operator, journal)
        dispatcher._approval_require_scoped_replies = scoped
        seeded = await seed_sms_approver(store)
        runtime = _routed(
            store, seeded.registry, lambda: SimpleNamespace(registry=seeded.registry)
        )
        consume = store.consume_incoming_reply
        polled = False

        async def read_after_listening(
            channel: str,
            senders: tuple[str, ...],
            since_ms: int,
            leave: Callable[[str], bool] | None = None,
            *,
            ingresses: frozenset[PhoneIngress],
        ) -> tuple[str, str, int, PhoneIngress] | None:
            nonlocal polled
            if not polled and operator.proposals:
                polled = True
                await deliver(runtime, operator.codes[operator.proposals[-1]])
            return await consume(channel, senders, since_ms, leave, ingresses=ingresses)

        store.consume_incoming_reply = read_after_listening  # type: ignore[method-assign]
        await _propose(dispatcher, store, timeout=2)
        await _settle(dispatcher)
        assert polled
        unread = await _unread(store)
    finally:
        await store.close()
    return journal, operator.marks, unread


@pytest.mark.parametrize(
    ("reply", "acted"),
    [("YES-{pid}", True), ("YES", False), ("YES-ZZ99ZZ99", False), ("NO-{pid}", False)],
    ids=["coded-yes", "unscoped", "wrong-code", "no"],
)
async def test_a_governed_proposal_is_asked_for_the_modem_and_decided_from_it(
    tmp_path: Path, reply: str, acted: bool
) -> None:
    journal, marks, _unread_left = await _governed_answered(
        tmp_path, _from_modem(lambda pid: [pdu(reply.format(pid=pid))])
    )
    assert marks == [True]
    assert ("act:trip_relay" in journal) is acted


async def test_a_token_only_webhook_reply_neither_decides_nor_ends_a_governed_proposal(
    tmp_path: Path,
) -> None:
    """A token-only webhook authenticates nothing: the reply is not stored,
    nothing is admitted or acts, and the proposal ends only when its window
    does, to its safe default."""
    journal, marks, unread = await _governed_answered(
        tmp_path, _from_webhook("YES-{pid}", "token_only")
    )
    assert marks == [True]
    assert "write:admit_tier_c_approval" not in journal
    assert "act:trip_relay" not in journal
    assert "act:log_to_dashboard" in journal
    assert unread == 0


@pytest.mark.parametrize("via", ["modem", "hmac_required"])
@pytest.mark.parametrize(
    ("text", "scoped", "admitted"),
    [("YES-{pid}", True, True), ("YES", False, False)],
    ids=["coded", "bare-under-the-legacy-setting"],
)
async def test_a_governed_phone_reply_is_admitted_only_by_its_code(
    tmp_path: Path, via: str, text: str, scoped: bool, admitted: bool
) -> None:
    deliver = (
        _from_modem(lambda code: [pdu(text.format(pid=code))])
        if via == "modem"
        else _from_webhook(text, via)
    )
    journal, _marks, _unread_left = await _governed_answered(
        tmp_path, deliver, scoped=scoped
    )
    assert ("write:admit_tier_c_approval" in journal) is admitted
    assert ("act:trip_relay" in journal) is admitted


def _trusting(site: Site, *, modem: bool, signing_webhook: bool = True) -> None:
    """Authenticate the ingresses a run with these started does."""
    site.registry.context = dataclasses.replace(
        site.registry.context,
        authenticated_ingresses=(MODEM if modem else NONE)
        | (WEBHOOK if signing_webhook else NONE),
    )


@pytest.mark.parametrize(
    ("via", "modem", "enrolled"),
    [
        ("modem", True, False),
        ("hmac_required", True, False),
        ("token_only", True, False),
        ("hmac_required", False, False),
        ("token_only", False, False),
    ],
)
async def test_a_phone_enrolment_authorization_counts_from_no_ingress(
    store: StateStore, via: str, modem: bool, enrolled: bool
) -> None:
    """tier-c-approvers/v2: ORI-ENROL-V1 authorizes nothing, read from the
    modem or from a webhook in any signature mode, so the enrolment resting on
    it is refused authorizer_unavailable."""
    from ori.security.approvers.forms import canonical, sha256_hex
    from ori.security.approvers.registry import RegistryRefusedError
    from tests.approvers_seed import _enrol_sms
    from tests.test_approver_phone_ingress import _deliver, _request, _verifier
    from tests.test_approver_registry_engine import _lan

    site = Site(store)
    await _enrol_sms(site, await site.seeded(), APPROVER_PHONE)
    challenge = await site.issue(
        "enrol", {"approver_id": None, "channel": "lan_ed25519", "value": _lan("new")}
    )
    text = (
        f"ORI-ENROL-V1 {challenge['challenge_id']} {sha256_hex(canonical(challenge))}"
    )
    _trusting(site, modem=modem, signing_webhook=via == "hmac_required")
    runtime = _routed(store, site.registry)
    if via == "modem":
        await _poll(runtime, pdu(text))
    else:
        server = SMSWebhookServer(
            sms_action=runtime._sms_action,
            token="t",
            signature_verifier=_verifier(via),
            registry_text=runtime._registry_phone_text,
        )
        request = _request(text, sign=via != "token_only")
        assert "200 OK" in await _deliver(server, request)
    (candidate,) = challenge["candidates"]
    request = {
        "challenge_id": challenge["challenge_id"],
        "candidate": candidate,
        "authorization": None,
        "possession": site.possession(challenge, "new"),
    }
    before = await _count_credentials(store)
    if enrolled:
        await site.op("enrol", request)
        assert await _count_credentials(store) == before + 1
    else:
        with pytest.raises(RegistryRefusedError) as refused:
            await site.op("enrol", request)
        assert refused.value.code == "authorizer_unavailable"
        assert await _count_credentials(store) == before


@pytest.mark.parametrize("modem", [False, True])
async def test_a_possession_text_through_a_signing_webhook_still_enrols(
    store: StateStore, modem: bool
) -> None:
    """tier-c-approvers/v2 keeps v1's possession route over a webhook that
    signs every request, with the modem receiving or not."""
    from tests.test_approver_phone_ingress import _deliver, _request, _verifier

    site, text = await _pending_possession(store)
    _trusting(site, modem=modem)
    runtime = _routed(store, site.registry)
    server = SMSWebhookServer(
        sms_action=runtime._sms_action,
        token="t",
        signature_verifier=_verifier(),
        registry_text=runtime._registry_phone_text,
    )
    before = await _count_credentials(store)
    assert "200 OK" in await _deliver(server, _request(text))
    assert await _count_credentials(store) == before + 1


@pytest.mark.parametrize(
    ("modem", "signing_webhook", "issued"),
    [(False, True, True), (True, False, True), (False, False, False)],
)
async def test_a_phone_candidate_is_issued_a_challenge_only_with_a_possession_route(
    store: StateStore, modem: bool, signing_webhook: bool, issued: bool
) -> None:
    from ori.security.approvers.registry import RegistryRefusedError

    site = Site(store)
    await site.seeded()
    _trusting(site, modem=modem, signing_webhook=signing_webhook)
    candidate = {"approver_id": None, "channel": "sms", "value": APPROVER_PHONE}
    if issued:
        assert (await site.issue("enrol", candidate))["candidates"]
    else:
        with pytest.raises(RegistryRefusedError) as refused:
            await site.issue("enrol", candidate)
        assert refused.value.code == "channel_unauthenticated"


@pytest.mark.parametrize("modem", [False, True])
async def test_a_phone_enrolment_text_authorizes_nothing_and_records_nothing(
    store: StateStore, modem: bool
) -> None:
    """The registry's own check: an authenticated ORI-ENROL-V1 text from an
    enrolled approver authorizes nothing, whichever ingresses are trusted."""
    from ori.security.approvers.forms import canonical, sha256_hex
    from tests.approvers_seed import _enrol_sms
    from tests.test_approver_registry_engine import _lan

    site = Site(store)
    await _enrol_sms(site, await site.seeded(), APPROVER_PHONE)
    _trusting(site, modem=modem)
    challenge = await site.issue(
        "enrol", {"approver_id": None, "channel": "lan_ed25519", "value": _lan("new")}
    )

    text = (
        f"ORI-ENROL-V1 {challenge['challenge_id']} {sha256_hex(canonical(challenge))}"
    )
    before = await _every_row(store)
    outcome = await site.store.run_approver_operation(
        site.registry, "phone_text", "sms", APPROVER_PHONE, text, True
    )
    assert outcome.result["outcome"] == "authorizes_nothing"
    assert await _every_row(store) == before


async def _every_row(store: StateStore) -> dict[str, list[tuple[object, ...]]]:
    """Every table's rows, so a test can show a text recorded nothing."""

    def read() -> dict[str, list[tuple[object, ...]]]:
        conn = store._conn
        assert conn is not None
        names = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        ]
        return {
            name: sorted(
                (
                    tuple(row)
                    for row in conn.execute(f'SELECT * FROM "{name}"')  # noqa: S608 - schema names
                ),
                key=repr,
            )
            for name in names
        }

    return await store._run_write(read)
