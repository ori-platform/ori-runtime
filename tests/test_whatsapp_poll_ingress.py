# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The WhatsApp poll is the authenticated `whatsapp` ingress for Tier C replies
and code-only possession replies (tier-c-approvers/v2, *WhatsApp received
through the provider poll* and *WhatsApp possession by a code alone*).

Every record is driven through the real entry point: Twilio's SDK is stubbed
at `twilio.rest.Client`, so `TwilioProvider` judges each record on its own
fields, and the poll routes what it admits to a real registry and store.
"""

from __future__ import annotations

import asyncio
import dataclasses
import datetime
import json
import logging
import sqlite3
import time
from collections import Counter
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NotRequired, TypedDict, Unpack, cast

import pytest

from ori.actions import whatsapp_ingress
from ori.actions.alert_delivery import (
    AlertSendReceipt,
    InboundApprovalResponse,
    InboundWhatsAppMessage,
    OutboundAlert,
)
from ori.actions.alert_failover import AlertFailoverSender
from ori.actions.sms import INBOUND_RETENTION_MS
from ori.actions.whatsapp import (
    CLOCK_SKEW_MS,
    INBOUND_PAGE,
    InboundPage,
    TwilioProvider,
    WhatsAppAction,
    admitted_record,
)
from ori.actions.whatsapp_ingress import WhatsAppPollIngress
from ori.network.events import ReasoningResult
from ori.reasoning import approval_ask
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_approvers import (
    may_approve,
    next_approver_reply,
    phone_approvers,
)
from ori.security.approvers.forms import PhoneIngress, whatsapp_number
from ori.security.approvers.registry import (
    POSSESSION_WINDOW_MS,
    ApproverRegistry,
    CsprngMinter,
    Outcome,
    RegistryRefusedError,
    whatsapp_code_in,
)
from ori.security.approvers.service import RegistryService
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests import fake_twilio
from tests.test_approver_registry_engine import Site, _Minter
from tests.test_tier_c_governed_approval import _event, _facts, _Skill
from tests.waiting import drained, wait_until

BUSINESS = "whatsapp:+14155238886"
APPROVER = "+2348012345678"
OTHER_APPROVER = "+2348087654321"
CANDIDATE = "+2348011111111"
STRANGER = "+2348099999999"
OPERATOR = "+2348000000000"
POSSESSION_TEMPLATE = "HX" + "a" * 32
ASK_TEMPLATE = "HX" + "b" * 32
TEMPLATES = {
    "enrolment_possession": POSSESSION_TEMPLATE,
    "tier_c_approval": ASK_TEMPLATE,
}


class _Query(TypedDict):
    """What the provider asks `messages.list` for."""

    to: str
    date_sent_after: datetime.datetime
    limit: int
    page_size: int
    from_: NotRequired[str]


class _Twilio:
    """`twilio.rest.Client` over a message list the test controls. It answers a
    list as Twilio does: filtered, newest first and cut at `limit`."""

    def __init__(self) -> None:
        self.records: list[Any] = []
        self.requests: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self.failures: list[Exception] = []
        self.filters = True
        twilio = self

        class _Messages:
            @staticmethod
            def list(**kwargs: Unpack[_Query]) -> list[SimpleNamespace]:
                twilio.requests.append(dict(kwargs))
                if twilio.failures:
                    raise twilio.failures.pop(0)
                return twilio.answer(**kwargs)

            @staticmethod
            def create(**kwargs: object) -> SimpleNamespace:
                twilio.sent.append(kwargs)
                return SimpleNamespace(sid="SM" + "0" * 32, status="queued")

        class _Client:
            messages = _Messages()

            def __init__(self, *_args: object, **_kwargs: object) -> None:
                pass

        self.client = _Client

    def answer(self, **query: Unpack[_Query]) -> list[SimpleNamespace]:
        records = list(self.records)
        if self.filters:
            records = [
                r
                for r in records
                if (r.date_sent is None or r.date_sent >= query["date_sent_after"])
                and query.get("from_", r.from_) == r.from_
            ]
            records.sort(key=lambda r: str(r.date_sent), reverse=True)
        return records[: query["limit"]]


class _RateLimitedError(Exception):
    status = 429
    code = 20429


_SIDS = iter(range(1, 1_000_000))


def _record(
    body: object,
    sender: str = APPROVER,
    *,
    at_ms: int | None = None,
    **fields: object,
) -> SimpleNamespace:
    sent = datetime.datetime.fromtimestamp(
        (at_ms if at_ms is not None else now_ms()) / 1000, tz=datetime.timezone.utc
    )
    record = SimpleNamespace(
        sid=f"SM{next(_SIDS):032x}",
        from_="whatsapp:" + sender,
        to=BUSINESS,
        direction="inbound",
        body=body,
        date_sent=sent,
        date_created=sent,
    )
    vars(record).update(fields)
    return record


@pytest.fixture
def twilio(monkeypatch: pytest.MonkeyPatch) -> _Twilio:
    fake = _Twilio()
    fake_twilio.install(monkeypatch, fake.client)
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC" + "0" * 32)
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "token")
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", BUSINESS)
    return fake


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[StateStore]:
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def _site(store: StateStore, **context: object) -> Site:
    """A site whose run polls WhatsApp and can send a possession code."""
    site = Site(store)
    site.registry = ApproverRegistry(
        dataclasses.replace(
            site.registry.context, **({"whatsapp_possession": True} | context)
        ),
        clock=lambda: site.now,
        minter=_Minter(),
    )
    return site


def _provider() -> TwilioProvider:
    provider = TwilioProvider()
    provider._min_incoming_poll_interval_s = 0.0  # a rate bound, tested alone
    return provider


class _Ingress:
    """The poll, its provider and the registry service it hands codes to."""

    def __init__(self, store: StateStore, site: Site) -> None:
        self.provider = _provider()
        self.action = WhatsAppAction(provider=self.provider, templates=TEMPLATES)
        self.service = RegistryService(site.store, site.registry)
        self.poll = WhatsAppPollIngress(self.action, store, lambda: self.service)
        self.once = self.poll.poll_once


async def _pending(site: Site, owner: str, value: str) -> str:
    """A `whatsapp` candidate for *value* awaiting possession; its code."""
    outcome = await site.op(
        "issue",
        {
            "challenge_operation": "enrol",
            "candidate": {"approver_id": None, "channel": "whatsapp", "value": value},
        },
    )
    challenge = outcome.result["challenge"]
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
    channel, to, code = outcome.possession_message
    assert (channel, to) == ("whatsapp", value)
    return str(code)


async def _enrolled(store: StateStore, site: Site) -> frozenset[str]:
    return await store.active_approver_values("whatsapp", site.registry)


async def _still_pending(store: StateStore, site: Site) -> frozenset[str]:
    return (await store.phone_channel_numbers("whatsapp", site.registry))[1]


async def _stored(store: StateStore) -> list[tuple[str, str, str, str]]:
    def read(conn: sqlite3.Connection) -> list[tuple[str, str, str, str]]:
        rows = conn.execute(
            "SELECT channel, from_number, message, ingress"
            " FROM inbound_messages ORDER BY id"
        ).fetchall()
        return [(str(r[0]), str(r[1]), str(r[2]), str(r[3])) for r in rows]

    return list(await store._run_read(read))


def _kept(sender: str, message: str) -> tuple[str, str, str, str]:
    return ("whatsapp", sender, message, "whatsapp_poll")


async def _enrol(
    store: StateStore, site: Site, ingress: _Ingress, twilio: _Twilio, *values: str
) -> str:
    """Enrol each value through the poll; the LAN owner's credential."""
    owner = await site.seeded()
    for value in values:
        code = await _pending(site, owner, value)
        twilio.records = [_record(code, value)]
        await ingress.once()
        assert value in await _enrolled(store, site)
    twilio.records = []
    return owner


# ── The record checks, at the provider ───────────────────────────────────────


def test_a_whatsapp_number_is_e164_after_one_prefix() -> None:
    assert whatsapp_number("whatsapp:" + APPROVER) == APPROVER


@pytest.mark.parametrize(
    "sender",
    [
        None,
        "",
        APPROVER,  # no transport prefix
        "sms:" + APPROVER,  # another channel's
        "WhatsApp:" + APPROVER,  # not the prefix, compared exactly
        "whatsapp:whatsapp:" + APPROVER,  # a second prefix
        "whatsapp:" + APPROVER[1:],  # national form
        "whatsapp:+0123456789",
        "whatsapp: " + APPROVER,
        "whatsapp:" + APPROVER + " ",
        "whatsapp:" + APPROVER + "\n",
        "whatsapp:+2348012345678901234",  # past fifteen digits
        "whatsapp:+٢٣٤٨٠١٢٣٤٥٦٧٨",  # non-ASCII digits
        7,
    ],
)
def test_any_other_sender_is_refused(sender: object) -> None:
    assert whatsapp_number(sender) is None


HOSTILE: list[dict[str, Any]] = [
    {"direction": "outbound-api"},
    {"direction": "outbound-reply"},
    {"direction": "Inbound"},
    {"direction": None},
    {"to": "whatsapp:+14155238887"},
    {"to": BUSINESS.upper()},
    {"to": BUSINESS[len("whatsapp:") :]},
    {"to": None},
    {"from_": None},
    {"from_": ""},
    {"from_": CANDIDATE},
    {"from_": "whatsapp:whatsapp:" + CANDIDATE},
    {"from_": "sms:" + CANDIDATE},
    {"from_": "whatsapp:2348011111111"},
    {"body": ""},
    {"body": None},
    {"body": 123456789012345},
    {"sid": ""},
    {"sid": None},
    {"date_sent": None, "date_created": None},
]


@pytest.mark.parametrize("hostile", HOSTILE, ids=str)
async def test_a_record_failing_any_check_is_refused_with_no_side_effect(
    twilio: _Twilio, store: StateStore, hostile: dict[str, Any]
) -> None:
    """A pending possession is the state a refused record could consume: it
    stays pending, then the record's honest twin commits it."""
    twilio.filters = False  # what the request asked for decides nothing
    site = _site(store)
    ingress = _Ingress(store, site)
    code = await _pending(site, await site.seeded(), CANDIDATE)
    record = _record(code, CANDIDATE)
    vars(record).update(hostile)
    refused, reason = admitted_record(record, BUSINESS)
    assert refused is None and reason
    twilio.records = [record]
    await ingress.once()
    assert await _enrolled(store, site) == frozenset()
    assert await _still_pending(store, site) == {CANDIDATE}

    twilio.records = [_record(code, CANDIDATE)]
    await ingress.once()
    assert await _enrolled(store, site) == {CANDIDATE}


async def test_a_listener_never_takes_its_sender_from_the_request(
    twilio: _Twilio,
) -> None:
    """A record lacking its sender, or from another number, is not the
    listened-for number's reply."""
    twilio.filters = False
    action = WhatsAppAction(provider=_provider())
    action._POLL_INTERVAL_SECONDS = 1
    twilio.records = [
        _record("YES-AB12CD34", from_=None),
        _record("YES-AB12CD34", STRANGER),
        _record("YES-AB12CD34", direction="outbound-api"),
        _record("YES-AB12CD34", to="whatsapp:+14155238887"),
    ]
    heard = await action.listen_for_approval_response(
        "whatsapp:" + APPROVER, timeout_seconds=1, proposal_id="AB12CD34"
    )
    assert heard is None
    assert twilio.requests[0]["from_"] == "whatsapp:" + APPROVER
    twilio.records.append(_record("YES-AB12CD34"))
    heard = await action.listen_for_approval_response(
        "whatsapp:" + APPROVER, timeout_seconds=5, proposal_id="AB12CD34"
    )
    assert heard is not None and heard.ingress is PhoneIngress.WHATSAPP_POLL


async def test_a_listener_hears_a_reply_the_provider_dated_behind_this_clock(
    twilio: _Twilio, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its code ties it to the ask. A remote command so dated is an earlier
    listen's, and is not judged again."""
    action = WhatsAppAction(provider=_provider())
    judged: list[str] = []

    async def judge(command: dict[str, Any], *_args: object) -> None:
        judged.append(command["command_id"])

    monkeypatch.setattr(action, "_judge_remote_command", judge)

    def command(command_id: str) -> str:
        return json.dumps(
            {"command_id": command_id, "device_id": "d", "issued_at_ms": 1}
            | {"command": "x", "args": {}}
        )

    asked = now_ms()
    behind = asked - CLOCK_SKEW_MS + 30_000
    twilio.records = [
        _record(command("earlier"), at_ms=behind - 1_000),
        _record("YES-AB12CD34", at_ms=behind),
    ]
    heard = await action.listen_for_response(
        "whatsapp:" + APPROVER, 5, asked, "AB12CD34"
    )
    assert heard == "YES-AB12CD34" and judged == []
    twilio.records = [
        _record(command("new"), at_ms=asked + 1_000),
        _record("YES-AB12CD34", at_ms=asked + 2_000),
    ]
    await action.listen_for_response("whatsapp:" + APPROVER, 5, asked, "AB12CD34")
    assert judged == ["new"]


async def test_the_poll_asks_for_every_sender_in_one_bounded_request(
    twilio: _Twilio, store: StateStore
) -> None:
    started = now_ms()
    ingress = _Ingress(store, _site(store))
    await ingress.once()
    (request,) = twilio.requests
    assert "from_" not in request
    assert request["to"] == BUSINESS
    assert request["limit"] == request["page_size"] == INBOUND_PAGE
    # The provider's clock may stand behind this one by the skew allowance.
    floor_ms = request["date_sent_after"].timestamp() * 1000
    assert abs(floor_ms - (started - CLOCK_SKEW_MS)) < 5_000


# ── Possession, with no proposal open ────────────────────────────────────────


@pytest.mark.parametrize("form", ["{}", " \r\n{}\t"])
async def test_a_candidate_enrols_by_its_code_alone_with_no_proposal_open(
    twilio: _Twilio, store: StateStore, form: str
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    code = await _pending(site, await site.seeded(), CANDIDATE)
    twilio.records = [_record(form.format(code), CANDIDATE)]
    await ingress.once()
    assert await _enrolled(store, site) == {CANDIDATE}
    assert await _stored(store) == []


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("0a1b2c3d4e5f6g7", "0A1B2C3D4E5F6G7"),
        ("0A1B2C3D4E5F6GI", None),
        ("0A1B2C3D4E5F6GL", None),
        ("0A1B2C3D4E5F6GO", None),
        ("0A1B2C3D4E5F6GU", None),
        ("0A1B2C3D4E5F6G", None),
        ("0A1B2C3D4E5F6G77", None),
        ("\xa00A1B2C3D4E5F6G7", None),
        ("\x0b0A1B2C3D4E5F6G7", None),
        ("0A1B2C3D4E5F6Gſ", None),
        ("0A1B2C3 D4E5F6G7", None),
        ("YES-AB12CD34567", None),
    ],
)
def test_a_code_only_reply_is_fifteen_crockford_characters(
    text: str, code: str | None
) -> None:
    assert whatsapp_code_in(text) == code


def test_a_drawn_code_is_one_a_reply_can_carry() -> None:
    drawn = {CsprngMinter().whatsapp_possession_code() for _ in range(64)}
    assert len(drawn) == 64
    assert all(whatsapp_code_in(code) == code for code in drawn)


async def test_a_wrong_code_ends_the_operation_and_a_strangers_does_not(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    code = await _pending(site, await site.seeded(), CANDIDATE)
    twilio.records = [_record("Z" * 15, STRANGER)]
    await ingress.once()
    assert await _still_pending(store, site) == {CANDIDATE}
    twilio.records = [_record("Z" * 15, CANDIDATE)]
    await ingress.once()
    twilio.records.append(_record(code, CANDIDATE))
    await ingress.once()
    assert await _still_pending(store, site) == frozenset()
    assert await _enrolled(store, site) == frozenset()


@pytest.mark.parametrize("token", ["ORI-POSSESS-V1", "ORI-ENROL-V1"])
async def test_a_registry_text_through_the_poll_changes_nothing(
    twilio: _Twilio, store: StateStore, token: str
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    owner = await _enrol(store, site, ingress, twilio, APPROVER)
    code = await _pending(site, owner, CANDIDATE)
    twilio.records = [
        _record(f"{token} AAAAAAAAAAAAAAAAAAAAAA== {code}", sender)
        for sender in (CANDIDATE, APPROVER)
    ]
    await ingress.once()
    assert await _still_pending(store, site) == {CANDIDATE}
    assert await _enrolled(store, site) == {APPROVER}
    assert await _stored(store) == []


async def test_possession_is_judged_at_admission_never_by_the_provider_time(
    twilio: _Twilio, store: StateStore
) -> None:
    """A record the provider dates inside the window, admitted after it."""
    site = _site(store)
    ingress = _Ingress(store, site)
    code = await _pending(site, await site.seeded(), CANDIDATE)
    twilio.records = [_record(code, CANDIDATE)]
    answer = twilio.answer

    def late(**query: Unpack[_Query]) -> list[SimpleNamespace]:
        site.now += POSSESSION_WINDOW_MS + 1  # the window ends during the fetch
        return answer(**query)

    twilio.answer = late  # type: ignore[method-assign]
    await ingress.once()
    assert await _enrolled(store, site) == frozenset()


@pytest.mark.parametrize(
    "context",
    [
        {"whatsapp_possession": False},
        {"authenticated_ingresses": frozenset({PhoneIngress.MODEM})},
    ],
    ids=["no_template", "no_poll"],
)
async def test_a_candidate_no_code_can_reach_is_refused_at_issue(
    store: StateStore, context: dict[str, Any]
) -> None:
    site = _site(store, **context)
    await site.seeded()
    with pytest.raises(RegistryRefusedError) as refused:
        await _pending(site, "", CANDIDATE)
    assert refused.value.code == "channel_unauthenticated"


# ── What is kept as a Tier C reply ───────────────────────────────────────────


async def test_only_an_active_approvers_reply_is_kept(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    owner = await _enrol(store, site, ingress, twilio, APPROVER)
    await _pending(site, owner, CANDIDATE)
    command = json.dumps(
        {"command_id": "c", "device_id": "d", "issued_at_ms": 1, "command": "x"}
        | {"args": {}}
    )
    twilio.records = [
        _record("YES-AAAA1111", STRANGER),
        _record("YES-AAAA1111", CANDIDATE),
        _record("x" * 481),
        _record("YES-\ud800"),
        _record("  \n"),
        _record(command),
        _record(" yes-AAAA1111 "),
    ]
    await ingress.once()
    assert await _stored(store) == [_kept(APPROVER, "yes-AAAA1111")]


async def test_a_revoked_approvers_reply_is_neither_kept_nor_heard(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    await _enrol(store, site, ingress, twilio, APPROVER)
    asker = _Asker(ingress.action)
    dispatcher, task, acts = await _propose(store, site, asker, timeout=2)

    def revoke(conn: sqlite3.Connection) -> None:
        conn.execute("DELETE FROM approver_credentials WHERE channel = 'whatsapp'")
        conn.commit()

    await store._run_write(lambda: revoke(cast(sqlite3.Connection, store._conn)))
    twilio.records = [_record(f"YES-{asker.code(twilio)}")]
    await ingress.once()
    assert await _stored(store) == []
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is not True and "trip_relay" not in acts


# ── Catch-up, partial reads, repeats and restart ─────────────────────────────


async def test_two_approvers_and_a_candidate_are_all_read_after_a_backoff(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    owner = await _enrol(store, site, ingress, twilio, APPROVER, OTHER_APPROVER)
    code = await _pending(site, owner, CANDIDATE)
    twilio.records = [
        _record("YES-AAAA1111", APPROVER, at_ms=now_ms() - 2_000),
        _record("NO-BBBB2222", OTHER_APPROVER, at_ms=now_ms() - 1_000),
        _record(code, CANDIDATE),
    ]
    twilio.failures = [_RateLimitedError()]
    ingress.provider._rate_limit_cooldown_s = 0.3
    limited = time.monotonic()
    await ingress.once()
    assert await _stored(store) == []
    await ingress.once()
    assert time.monotonic() - limited >= 0.3
    assert await _stored(store) == [
        _kept(APPROVER, "YES-AAAA1111"),
        _kept(OTHER_APPROVER, "NO-BBBB2222"),
    ]
    assert CANDIDATE in await _enrolled(store, site)


async def test_a_flood_from_strangers_hides_no_approver_or_candidate(
    twilio: _Twilio, store: StateStore
) -> None:
    """Newer strangers' messages fill the shared read, which is then partial;
    each approver and candidate is asked for alone."""
    site = _site(store)
    ingress = _Ingress(store, site)
    owner = await _enrol(store, site, ingress, twilio, APPROVER, OTHER_APPROVER)
    code = await _pending(site, owner, CANDIDATE)
    now = now_ms()
    twilio.records = [
        _record("YES-AAAA1111", APPROVER, at_ms=now - 9_000),
        _record("NO-BBBB2222", OTHER_APPROVER, at_ms=now - 8_000),
        _record(code, CANDIDATE, at_ms=now - 7_000),
        *(_record("hi", STRANGER, at_ms=now - i) for i in range(INBOUND_PAGE)),
    ]
    twilio.requests.clear()
    await ingress.once()
    assert {m[1:3] for m in await _stored(store)} == {
        (APPROVER, "YES-AAAA1111"),
        (OTHER_APPROVER, "NO-BBBB2222"),
    }
    assert CANDIDATE in await _enrolled(store, site)
    assert [r.get("from_") for r in twilio.requests] == [
        None,
        *("whatsapp:" + n for n in sorted((APPROVER, OTHER_APPROVER, CANDIDATE))),
    ]


def _later(monkeypatch: pytest.MonkeyPatch, by_ms: int) -> None:
    """This clock *by_ms* on, so only the floor holds a read back."""
    monkeypatch.setattr(whatsapp_ingress, "now_ms", lambda: now_ms() + by_ms)


async def test_a_number_a_partial_read_could_not_ask_for_is_read_again(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    await _enrol(store, site, ingress, twilio, APPROVER, OTHER_APPROVER)
    now = now_ms()
    twilio.records = [
        _record("YES-AAAA1111", APPROVER, at_ms=now - CLOCK_SKEW_MS + 5_000),
        _record("NO-BBBB2222", OTHER_APPROVER, at_ms=now - CLOCK_SKEW_MS + 5_000),
        *(_record("hi", STRANGER, at_ms=now + 60_000) for _ in range(INBOUND_PAGE)),
    ]
    answer, asked = twilio.answer, []

    def fails_once(**query: Unpack[_Query]) -> list[SimpleNamespace]:
        asked.append(query.get("from_"))
        if len(asked) == 2:
            raise ConnectionError
        return answer(**query)

    twilio.answer = fails_once  # type: ignore[method-assign]
    await ingress.once()
    assert len(await _stored(store)) == 1
    _later(monkeypatch, 4 * CLOCK_SKEW_MS)
    await ingress.once()
    assert {m[1] for m in await _stored(store)} == {APPROVER, OTHER_APPROVER}
    assert len(await _stored(store)) == 2


async def test_the_floor_passes_what_was_handled(
    twilio: _Twilio, store: StateStore
) -> None:
    ingress = _Ingress(store, _site(store))
    ahead = now_ms() + CLOCK_SKEW_MS  # the provider's clock, at the allowance
    twilio.records = [_record("hi", STRANGER, at_ms=ahead)]
    await ingress.once()
    first = twilio.requests[-1]["date_sent_after"]
    ingress.poll._floor_ms -= 60_000  # as after an idle minute
    await ingress.once()
    await ingress.once()
    assert twilio.requests[-1]["date_sent_after"] >= first
    assert ingress.poll._floor_ms >= ahead - CLOCK_SKEW_MS - 1_000


async def test_a_clock_set_back_while_running_hides_no_new_record(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The provider's clock follows: its new records are dated behind the last."""
    site = _site(store)
    await _enrol(store, site, _Ingress(store, site), twilio, APPROVER)
    ingress = _Ingress(store, site)
    back = -4 * CLOCK_SKEW_MS
    twilio.records = [_record("YES-AAAA1111")]
    await ingress.once()
    _later(monkeypatch, back)
    twilio.records.append(_record("YES-BBBB2222", at_ms=now_ms() + back))
    await ingress.once()
    assert [m[2] for m in await _stored(store)] == ["YES-AAAA1111", "YES-BBBB2222"]


async def test_a_record_dated_behind_the_newest_is_read_after_an_outage(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Within the skew allowance, before the first read and after a later one."""
    site = _site(store)
    await _enrol(store, site, _Ingress(store, site), twilio, APPROVER)
    ingress = _Ingress(store, site)
    started = now_ms()
    _later(monkeypatch, 4 * CLOCK_SKEW_MS)
    first = _record("YES-AAAA1111", at_ms=started - CLOCK_SKEW_MS + 30_000)
    newest = _record("YES-BBBB2222", at_ms=started + 60_000)
    twilio.records = [first, newest]
    await ingress.once()
    twilio.records.append(_record("YES-CCCC3333", at_ms=started))
    await ingress.once()
    assert [m[2] for m in await _stored(store)] == [
        "YES-AAAA1111",
        "YES-BBBB2222",
        "YES-CCCC3333",
    ]


async def test_a_record_fetched_twice_or_on_a_delayed_page_is_applied_once(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    await _enrol(store, site, ingress, twilio, APPROVER)
    first = _record("YES-AAAA1111")
    twilio.records = [first]
    await ingress.once()
    late = _record("NO-BBBB2222", at_ms=now_ms() - CLOCK_SKEW_MS + 10_000)
    twilio.records = [first, late, first]
    await ingress.once()
    await ingress.once()
    assert await _stored(store) == [
        _kept(APPROVER, "YES-AAAA1111"),
        _kept(APPROVER, "NO-BBBB2222"),
    ]


class _FailingStore:
    """The store, failing the first inbound writes it is given."""

    def __init__(self, store: StateStore, failures: int) -> None:
        self._store = store
        self.failures = failures

    def __getattr__(self, name: str) -> object:
        return getattr(self._store, name)

    async def store_incoming_message(
        self,
        *,
        channel: str,
        from_number: str,
        message: str,
        ingress: PhoneIngress,
        keep_unconsumed: int | None,
        retain_ms: int | None,
    ) -> None:
        if self.failures:
            self.failures -= 1
            raise sqlite3.OperationalError("database is locked")
        await self._store.store_incoming_message(
            channel=channel,
            from_number=from_number,
            message=message,
            ingress=ingress,
            keep_unconsumed=keep_unconsumed,
            retain_ms=retain_ms,
        )


async def test_a_reply_the_store_refused_is_read_again_in_its_order(
    twilio: _Twilio, store: StateStore
) -> None:
    """Handled only once routed: the failed `NO` is kept on the next poll, and
    its sender's later `YES` never gets ahead of it. Another sender's is kept."""
    site = _site(store)
    await _enrol(store, site, _Ingress(store, site), twilio, APPROVER, OTHER_APPROVER)
    ingress = _Ingress(cast(StateStore, _FailingStore(store, 1)), site)
    now = now_ms()
    twilio.records = [
        _record("NO-AAAA1111", at_ms=now - 3_000),
        _record("YES-AAAA1111", at_ms=now - 2_000),
        _record("YES-BBBB2222", OTHER_APPROVER, at_ms=now - 1_000),
    ]
    await ingress.once()
    assert await _stored(store) == [_kept(OTHER_APPROVER, "YES-BBBB2222")]
    await ingress.once()
    assert await _stored(store) == [
        _kept(OTHER_APPROVER, "YES-BBBB2222"),
        _kept(APPROVER, "NO-AAAA1111"),
        _kept(APPROVER, "YES-AAAA1111"),
    ]


async def test_a_code_the_registry_could_not_judge_is_read_again(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    code = await _pending(site, await site.seeded(), CANDIDATE)
    twilio.records = [_record(code, CANDIDATE)]
    real, calls = ingress.service.phone_text, 0

    async def locked_once(
        channel: str, sender: str, text: str, *, authenticated: bool
    ) -> Outcome:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("database is locked")
        return await real(channel, sender, text, authenticated=authenticated)

    monkeypatch.setattr(ingress.service, "phone_text", locked_once)
    await ingress.once()
    assert await _enrolled(store, site) == frozenset()
    await ingress.once()
    assert await _enrolled(store, site) == {CANDIDATE}


async def test_a_restart_reads_nothing_sent_before_its_window(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    await _enrol(store, site, _Ingress(store, site), twilio, APPROVER)
    twilio.filters = False
    twilio.records = [_record("YES-AAAA1111", at_ms=now_ms() - CLOCK_SKEW_MS - 5_000)]
    await _Ingress(store, site).once()  # the next run's poll
    assert await _stored(store) == []


async def test_nothing_is_read_before_the_registry_is_prepared(
    twilio: _Twilio, store: StateStore
) -> None:
    poll = WhatsAppPollIngress(
        WhatsAppAction(provider=_provider()), store, lambda: None
    )
    await poll.poll_once()
    assert twilio.requests == []


# ── The approval rate: a backlog waits for it ────────────────────────────────


class _Clock:
    """The rate's own clock, stopped until moved."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _rated(store: StateStore, site: Site) -> tuple[_Ingress, _Clock]:
    ingress, clock = _Ingress(store, site), _Clock()
    ingress.poll = WhatsAppPollIngress(
        ingress.action, store, lambda: ingress.service, clock=clock
    )
    ingress.once = ingress.poll.poll_once
    return ingress, clock


async def _messages(store: StateStore, sender: str) -> list[str]:
    return [m[2] for m in await _stored(store) if m[1] == sender]


async def _enrolled_site(store: StateStore, twilio: _Twilio, *values: str) -> Site:
    """A site with these approvers, and no allowance spent on enrolling them."""
    site = _site(store)
    await _enrol(store, site, _Ingress(store, site), twilio, *values)
    return site


async def test_a_backlog_after_a_rate_limit_loses_no_reply(
    twilio: _Twilio, store: StateStore, caplog: pytest.LogCaptureFixture
) -> None:
    """Five messages and a coded YES, eight seconds apart, all within the rate
    as they were sent, reach the runtime in one read."""
    site = await _enrolled_site(store, twilio, APPROVER)
    ingress, clock = _rated(store, site)
    asker = _Asker(ingress.action)
    dispatcher, task, acts = await _propose(store, site, asker)
    now = now_ms()
    twilio.records = [
        *(_record(f"hello {i}", at_ms=now - 48_000 + 8_000 * i) for i in range(5)),
        _record(f"YES-{asker.code(twilio)}", at_ms=now - 8_000),
    ]
    twilio.failures = [_RateLimitedError()]
    ingress.provider._rate_limit_cooldown_s = 0.05
    await ingress.once()
    await ingress.once()
    await ingress.once()  # no token yet, and one line for both
    assert len(await _stored(store)) == 5 and acts == []
    assert caplog.text.count("waiting for their rate limit") == 1
    assert not [r for r in caplog.records if r.name.endswith("whatsapp_ingress")][1:]
    clock.now += 6.0
    await ingress.once()
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is True and acts == ["trip_relay"]


async def test_a_sender_past_their_rate_holds_nobody_elses_reply(
    twilio: _Twilio, store: StateStore
) -> None:
    site = await _enrolled_site(store, twilio, APPROVER, OTHER_APPROVER)
    ingress, clock = _rated(store, site)
    now = now_ms()
    twilio.records = [
        *(_record(f"a{i}", APPROVER, at_ms=now - 9_000 + i) for i in range(9)),
        _record("YES-BBBB2222", OTHER_APPROVER, at_ms=now - 1_000),
    ]
    await ingress.once()
    assert await _messages(store, APPROVER) == [f"a{i}" for i in range(5)]
    assert await _messages(store, OTHER_APPROVER) == ["YES-BBBB2222"]
    clock.now += 12.0  # two tokens
    await ingress.once()
    assert await _messages(store, APPROVER) == [f"a{i}" for i in range(7)]
    assert await _messages(store, OTHER_APPROVER) == ["YES-BBBB2222"]


async def test_the_floor_stays_behind_a_record_the_rate_holds(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = await _enrolled_site(store, twilio, APPROVER)
    ingress, clock = _rated(store, site)
    now = now_ms()
    twilio.records = [
        *(_record(f"a{i}", at_ms=now - 9_000 + i) for i in range(6)),
        _record("hi", STRANGER, at_ms=now + 2 * CLOCK_SKEW_MS),
    ]
    await ingress.once()
    assert len(await _stored(store)) == 5
    _later(monkeypatch, 4 * CLOCK_SKEW_MS)
    clock.now += 6.0
    await ingress.once()
    assert (await _messages(store, APPROVER))[-1] == "a5"


async def test_no_rate_is_shared_between_approvers(
    twilio: _Twilio, store: StateStore
) -> None:
    """Three full bursts are past the SMS ingresses' shared burst."""
    fuller = [f"+23470444444{i:02d}" for i in range(3)]
    site = await _enrolled_site(store, twilio, *fuller, APPROVER)
    ingress, _ = _rated(store, site)
    now = now_ms()
    twilio.records = [
        *(_record("a", f, at_ms=now - 9_000 + i) for f in fuller for i in range(8)),
        _record("YES-AAAA1111", at_ms=now - 1_000),
    ]
    await ingress.once()
    assert await _messages(store, APPROVER) == ["YES-AAAA1111"]


async def test_approvers_who_flood_for_ever_stop_no_other_and_grow_no_state(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Six approvers, each past their own rate, with older messages waiting
    than the seventh's reply when it comes."""
    flooders = [f"+23470444444{i:02d}" for i in range(6)]
    site = await _enrolled_site(store, twilio, *flooders, APPROVER)
    ingress, clock = _rated(store, site)
    start, reply_at, kept_after, handled = now_ms(), 400, None, []
    for step in range(0, 1800, 5):
        _later(monkeypatch, start + step * 1000 - now_ms())
        clock.now = float(step)
        at = start + step * 1000
        twilio.records += [_record("chat", f, at_ms=at) for f in flooders]
        if step == reply_at:
            twilio.records.append(_record("YES-AAAA1111", at_ms=at))
        await ingress.once()
        if step >= reply_at and kept_after is None and await _messages(store, APPROVER):
            kept_after = step - reply_at
        handled.append(len(ingress.poll._handled))
    assert kept_after == 0
    # What is remembered levels off: no more later than half-way through.
    half = len(handled) // 2
    assert max(handled[half:]) <= max(handled[:half]) * 1.1


async def test_a_number_that_can_never_be_read_does_not_grow_state_for_ever(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = await _enrolled_site(store, twilio, APPROVER, OTHER_APPROVER)
    ingress, _ = _rated(store, site)
    answer = twilio.answer

    def one_fails(**query: Unpack[_Query]) -> list[SimpleNamespace]:
        if query.get("from_") == "whatsapp:" + OTHER_APPROVER:
            raise ConnectionError
        return answer(**query)

    twilio.answer = one_fails  # type: ignore[method-assign]
    now = now_ms()
    old = _record("YES-AAAA1111", at_ms=now)
    ahead = INBOUND_RETENTION_MS + 2 * CLOCK_SKEW_MS
    twilio.records = [
        old,
        *(_record("hi", STRANGER, at_ms=now + ahead) for _ in range(INBOUND_PAGE)),
    ]
    await ingress.once()
    assert old.sid in ingress.poll._handled
    _later(monkeypatch, ahead)
    await ingress.once()
    assert old.sid not in ingress.poll._handled


async def test_a_reply_held_past_its_deadline_approves_nothing(
    twilio: _Twilio, store: StateStore
) -> None:
    site = await _enrolled_site(store, twilio, APPROVER)
    ingress, clock = _rated(store, site)
    asker = _Asker(ingress.action)
    dispatcher, task, acts = await _propose(store, site, asker)
    now, reply = now_ms(), f"YES-{asker.code(twilio)}"
    twilio.records = [
        *(_record("chat", at_ms=now - 9_000 + i) for i in range(5)),
        _record(reply, at_ms=now - 1_000),
    ]
    await ingress.once()
    assert reply not in await _messages(store, APPROVER)
    real = dispatcher._clock
    dispatcher._clock = lambda: real() + 3600.0
    clock.now += 6.0
    await ingress.once()
    assert reply in await _messages(store, APPROVER)
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is not True and "trip_relay" not in acts
    assert await _proposal(store, "decision_state") == "proposal_expired"


# ── The provider's rate bound ────────────────────────────────────────────────


async def test_every_reader_gets_its_turn_under_the_rate_bound(
    twilio: _Twilio,
) -> None:
    """Three readers that ask again as soon as they are answered: none is
    passed over, and none is told there is nothing when it was not read."""
    provider = _provider()
    provider._min_incoming_poll_interval_s = 0.01

    asked: list[str] = []
    granted: list[str] = []
    turn = provider._take_read_turn

    async def take_turn() -> None:
        task = asyncio.current_task()
        assert task is not None
        asked.append(task.get_name())
        await turn()
        granted.append(task.get_name())

    provider._take_read_turn = take_turn  # type: ignore[method-assign]

    async def reader(number: str | None) -> None:
        for _ in range(3):
            assert await provider.read_inbound(0, number) is not None

    numbers = ["whatsapp:" + APPROVER, "whatsapp:" + OTHER_APPROVER, None]
    started = time.monotonic()
    await asyncio.wait_for(asyncio.gather(*(reader(n) for n in numbers)), 30)
    assert time.monotonic() - started >= 8 * 0.01  # nine requests, spaced
    # In the order asked. When a reader asks again depends on its request's
    # length, so the rounds themselves are not compared.
    assert granted == asked and len(granted) == 9
    assert Counter(r.get("from_") for r in twilio.requests) == dict.fromkeys(numbers, 3)


async def test_a_provider_failure_is_logged_without_its_text(
    twilio: _Twilio, caplog: pytest.LogCaptureFixture
) -> None:
    class _ProviderError(Exception):
        status = 400
        code = "21211 " + APPROVER

    secret = f"unable to fetch /Accounts/AC0 To={APPROVER} 000000000000012" * 200
    provider = _provider()
    twilio.failures = [_ProviderError(secret), _ProviderError(secret)]
    with caplog.at_level("DEBUG"):
        assert await provider.read_inbound(0) is None
        assert await provider.read_inbound(0) is None
    (line,) = [r.getMessage() for r in caplog.records if "read" in r.getMessage()]
    assert line.endswith("(_ProviderError status=400)")
    assert APPROVER not in caplog.text and "Accounts" not in caplog.text


# ── A Tier C ask and its reply, end to end ───────────────────────────────────


class _Sms:
    """The SMS sender: records each ask it is given."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def submit(self, *, alert: OutboundAlert, to_number: str) -> AlertSendReceipt:
        self.asked.append(to_number)
        return AlertSendReceipt.accepted_without_provider_receipt(channel="sms")


class _Asker(AlertFailoverSender):
    """The runtime's failover sender over the real WhatsApp action."""

    def __init__(self, action: WhatsAppAction) -> None:
        self.sms = _Sms()
        super().__init__(
            primary_channel="sms", sms_sender=self.sms, whatsapp_sender=action
        )

    @staticmethod
    def code(twilio: _Twilio) -> str:
        (ask,) = [s for s in twilio.sent if s["content_sid"] == ASK_TEMPLATE]
        return str(json.loads(ask["content_variables"])["4"])


async def _propose(
    store: StateStore, site: Site, asker: _Asker, timeout: int = 30
) -> tuple[ActionDispatcher, asyncio.Task[Any], list[str]]:
    acts: list[str] = []
    dispatcher = ActionDispatcher(
        state_store=store,
        alert_sender=asker,
        config={"operator_contact": OPERATOR, "relay_enabled": True},
        authority_facts=lambda zone_id=None: _facts(),
        approvers=lambda: SimpleNamespace(registry=site.registry),
    )

    async def act(*_args: object, **_kwargs: object) -> bool:
        acts.append("trip_relay")
        return True

    async def safe_default(*_args: object, **_kwargs: object) -> bool:
        acts.append("log_to_dashboard")
        return True

    dispatcher.register_executor("trip_relay", act)
    dispatcher.register_executor("log_to_dashboard", safe_default)
    task = asyncio.create_task(
        dispatcher.dispatch(
            action="trip_relay",
            tier="C",
            context=SkillContext(
                skill=_Skill(), event=_event(), state_store=store, trigger_name="t"
            ),
            result=ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            approval_timeout=timeout,
        )
    )
    await wait_until(lambda: bool(dispatcher._open_asks), what="the ask")
    return dispatcher, task, acts


async def _proposal(store: StateStore, column: str) -> str:
    def read(conn: sqlite3.Connection) -> sqlite3.Row:
        return conn.execute(f"SELECT {column} FROM tier_c_proposals").fetchone()

    row = await store._run_read(read)
    return str(row[0])


async def test_a_whatsapp_approver_is_asked_there_and_their_coded_reply_approves(
    twilio: _Twilio, store: StateStore, caplog: pytest.LogCaptureFixture
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    await _enrol(store, site, ingress, twilio, APPROVER)
    asker = _Asker(ingress.action)
    with caplog.at_level("DEBUG"):
        dispatcher, task, acts = await _propose(store, site, asker)
        assert [s["to"] for s in twilio.sent] == ["whatsapp:" + APPROVER]
        assert asker.sms.asked == []
        code = asker.code(twilio)
        proposal_id = await _proposal(store, "proposal_id")
        now = now_ms()
        twilio.records = [  # neither a bare reply nor the public ID decides
            _record("YES", at_ms=now - 2_000),
            _record(f"YES-{proposal_id}", at_ms=now - 1_000),
        ]
        await ingress.once()
        # The bare one is heard and refused; the other is left unread.
        await wait_until_consumed(store, 1)
        assert acts == [] and not task.done()
        twilio.records.append(_record(f"YES-{code}"))
        await ingress.once()
        outcome = await asyncio.wait_for(task, 30)
        await drained(dispatcher)
    assert outcome.approved is True and outcome.executed is True
    assert outcome.operator_response is None
    assert acts == ["trip_relay"]
    assert await _proposal(store, "ingress_channel") == "whatsapp"
    assert code not in caplog.text and APPROVER not in caplog.text


async def wait_until_consumed(store: StateStore, count: int) -> None:
    async def consumed() -> bool:
        def read(conn: sqlite3.Connection) -> int:
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM inbound_messages"
                    " WHERE consumed_at IS NOT NULL"
                ).fetchone()[0]
            )

        return bool(await store._run_read(read) >= count)

    await wait_until(consumed, what="the refused reply to be heard")


async def test_each_approver_is_asked_on_their_own_channel_alone(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    owner = await _enrol(store, site, ingress, twilio, APPROVER)
    outcome = await site.op(
        "issue",
        {
            "challenge_operation": "enrol",
            "candidate": {
                "approver_id": None,
                "channel": "sms",
                "value": OTHER_APPROVER,
            },
        },
    )
    challenge = outcome.result["challenge"]
    await site.op(
        "enrol",
        {
            "challenge_id": challenge["challenge_id"],
            "candidate": challenge["candidates"][0],
            "authorization": site.authorization(challenge, owner, "owner"),
            "possession": None,
        },
    )
    text = outcome.possession_message[2]
    await site.op("phone_text", "sms", OTHER_APPROVER, text, True)
    asker = _Asker(ingress.action)
    dispatcher, task, acts = await _propose(store, site, asker)
    assert asker.sms.asked == [OTHER_APPROVER]
    assert [s["to"] for s in twilio.sent] == ["whatsapp:" + APPROVER]
    twilio.records = [_record(f"NO-{asker.code(twilio)}")]
    await ingress.once()
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is False and "trip_relay" not in acts


async def test_a_reply_admitted_after_the_deadline_approves_nothing(
    twilio: _Twilio, store: StateStore
) -> None:
    """Sent in time by the provider's account and heard while the listener
    waits: the proposal's own clock is past its deadline by then."""
    site = _site(store)
    ingress = _Ingress(store, site)
    await _enrol(store, site, ingress, twilio, APPROVER)
    asker = _Asker(ingress.action)
    dispatcher, task, acts = await _propose(store, site, asker)
    real = dispatcher._clock
    twilio.records = [_record(f"YES-{asker.code(twilio)}")]
    dispatcher._clock = lambda: real() + 3600.0
    await ingress.once()
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is not True
    assert "trip_relay" not in acts
    assert await _proposal(store, "decision_state") == "proposal_expired"


async def test_a_candidate_enrolled_after_the_proposal_opened_cannot_answer_it(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    ingress = _Ingress(store, site)
    owner = await _enrol(store, site, ingress, twilio, APPROVER)
    asker = _Asker(ingress.action)
    dispatcher, task, acts = await _propose(store, site, asker, timeout=2)
    code = await _pending(site, owner, CANDIDATE)
    twilio.records = [_record(code, CANDIDATE)]
    await ingress.once()
    assert CANDIDATE in await _enrolled(store, site)
    twilio.records = [
        _record(f"YES-{asker.code(twilio)}", CANDIDATE),
        _record(f"YES-{asker.code(twilio)}", STRANGER),
    ]
    await ingress.once()
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is not True
    assert "trip_relay" not in acts


# ── Each layer on its own ────────────────────────────────────────────────────


class _Unchecked:
    """An action whose provider applied no record checks."""

    def __init__(self, records: list[InboundWhatsAppMessage]) -> None:
        self.records = records

    async def read_inbound(
        self, since_ms: int, number: str | None = None
    ) -> InboundPage:
        return InboundPage(tuple(self.records), now_ms(), partial=False)


@pytest.mark.parametrize(
    "sender",
    [CANDIDATE, "whatsapp:whatsapp:" + CANDIDATE, "sms:" + CANDIDATE, ""],
)
async def test_the_poll_refuses_a_bad_sender_whatever_its_provider_passed(
    store: StateStore, sender: str
) -> None:
    site = _site(store)
    code = await _pending(site, await site.seeded(), CANDIDATE)
    service = RegistryService(store, site.registry)

    def record(sid: str, sender: str) -> InboundWhatsAppMessage:
        return InboundWhatsAppMessage(sid, sender, code, now_ms())

    action = _Unchecked([record("SM1", sender)])
    poll = WhatsAppPollIngress(action, store, lambda: service)  # type: ignore[arg-type]
    await poll.poll_once()
    assert await _still_pending(store, site) == {CANDIDATE}
    action.records = [record("SM2", "whatsapp:" + CANDIDATE)]
    await poll.poll_once()
    assert await _enrolled(store, site) == {CANDIDATE}


async def test_a_reply_is_heard_only_on_the_channel_its_credential_holds(
    store: StateStore,
) -> None:
    since = now_ms() - 1

    async def heard(address: str) -> InboundApprovalResponse | None:
        return await next_approver_reply(
            store,
            (address,),
            since,
            0.0,
            "p",
            reply_code="AB12CD34",
            ingresses=frozenset(PhoneIngress),
        )

    async def left(channel: str, ingress: PhoneIngress) -> None:
        await store.store_incoming_message(
            channel, APPROVER, "YES-AB12CD34", ingress=ingress
        )

    await left("sms", PhoneIngress.MODEM)
    assert await heard("whatsapp:" + APPROVER) is None
    await left("whatsapp", PhoneIngress.WEBHOOK)  # no ingress of that channel
    assert await heard("whatsapp:" + APPROVER) is None
    await left("whatsapp", PhoneIngress.WHATSAPP_POLL)
    reply = await heard("whatsapp:" + APPROVER)
    assert reply is not None
    assert (reply.channel, reply.from_number) == ("whatsapp", APPROVER)
    assert reply.ingress is PhoneIngress.WHATSAPP_POLL


@pytest.mark.parametrize("first", ["sms", "whatsapp"])
@pytest.mark.parametrize("apart_ms", [0, 5])
async def test_replies_on_two_channels_are_heard_in_the_order_they_were_kept(
    store: StateStore, first: str, apart_ms: int
) -> None:
    """At the same millisecond, the one stored first."""
    ingress_of = {"sms": PhoneIngress.MODEM, "whatsapp": PhoneIngress.WHATSAPP_POLL}
    second = "sms" if first == "whatsapp" else "whatsapp"
    since = now_ms()
    for index, channel in enumerate((first, second)):
        await store.store_incoming_message(
            channel,
            APPROVER,
            ("NO", "YES")[index] + "-AB12CD34",
            received_at_ms=since + index * apart_ms,
            ingress=ingress_of[channel],
        )
    heard = []
    for _ in range(2):
        reply = await next_approver_reply(
            store,
            (APPROVER, "whatsapp:" + APPROVER),
            since,
            0.0,
            "p",
            reply_code="AB12CD34",
            ingresses=frozenset(ingress_of.values()),
        )
        assert reply is not None
        heard.append((reply.channel, reply.body))
    assert heard == [(first, "NO-AB12CD34"), (second, "YES-AB12CD34")]


async def test_only_the_approver_whose_send_was_refused_is_asked_again(
    twilio: _Twilio, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(approval_ask, "RESEND_DELAYS_S", (0.05,) * 6)
    site = await _enrolled_site(store, twilio, APPROVER, OTHER_APPROVER)
    ingress = _Ingress(store, site)
    asker = _Asker(ingress.action)
    create, refused = twilio.client.messages.create, 0

    def flaky(**kwargs: object) -> SimpleNamespace:
        nonlocal refused
        if kwargs["to"] == "whatsapp:" + OTHER_APPROVER and refused < 2:
            refused += 1
            raise ConnectionError
        return create(**kwargs)

    monkeypatch.setattr(type(twilio.client.messages), "create", staticmethod(flaky))
    dispatcher, task, _ = await _propose(store, site, asker)
    await wait_until(lambda: len(twilio.sent) == 2, what="the refused ask's resend")
    await asyncio.sleep(0.2)  # longer than the next delays
    assert [s["to"] for s in twilio.sent] == [
        "whatsapp:" + APPROVER,
        "whatsapp:" + OTHER_APPROVER,
    ]
    codes = {json.loads(s["content_variables"])["4"] for s in twilio.sent}
    assert len(codes) == 1
    twilio.records = [_record(f"NO-{codes.pop()}", OTHER_APPROVER)]
    await ingress.once()
    outcome = await asyncio.wait_for(task, 30)
    await drained(dispatcher)
    assert outcome.approved is False


async def test_a_host_tier_c_reply_by_whatsapp_needs_its_poll(
    twilio: _Twilio, store: StateStore
) -> None:
    site = _site(store)
    await _enrol(store, site, _Ingress(store, site), twilio, APPROVER)

    async def allowed(
        channel: str, ingress: PhoneIngress | None, *authenticated: PhoneIngress
    ) -> bool:
        registry = ApproverRegistry(
            dataclasses.replace(
                site.registry.context, authenticated_ingresses=frozenset(authenticated)
            ),
            clock=lambda: site.now,
        )
        reply = InboundApprovalResponse(
            body="YES-AB12CD34",
            channel=channel,
            from_number=APPROVER,
            received_at_ms=now_ms(),
            ingress=ingress,
        )
        return await may_approve(
            "C", False, reply, lambda: SimpleNamespace(registry=registry), store
        )

    poll, modem = PhoneIngress.WHATSAPP_POLL, PhoneIngress.MODEM
    assert await allowed("whatsapp", poll, poll, modem)
    assert not await allowed("whatsapp", poll, modem)
    assert not await allowed("whatsapp", None, poll, modem)
    assert not await allowed("whatsapp", modem, poll, modem)
    assert not await allowed("sms", modem, poll, modem)  # enrolled on whatsapp only
    provider = lambda: SimpleNamespace(registry=site.registry)  # noqa: E731
    assert await phone_approvers(store, provider) == ("whatsapp:" + APPROVER,)


async def test_a_host_ask_drops_a_reply_heard_after_its_window(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    dispatcher = ActionDispatcher(state_store=store)
    code = dispatcher._reply_codes.issue("AAAA1111", {})
    delay = 0.0

    async def listen(**_kwargs: object) -> InboundApprovalResponse:
        await asyncio.sleep(delay)
        return InboundApprovalResponse(
            body=f"YES-{code}",
            channel="whatsapp",
            from_number=APPROVER,
            received_at_ms=now_ms(),
            ingress=PhoneIngress.WHATSAPP_POLL,
        )

    monkeypatch.setattr(dispatcher, "_listen_for_response", listen)
    ask: Any = SimpleNamespace(receipt=SimpleNamespace(accepted=True))
    in_time = await dispatcher._heard_phone_reply(APPROVER, 1, store, "AAAA1111", ask)
    assert in_time[0] == f"YES-{code}"
    delay = 1.2
    late = await dispatcher._heard_phone_reply(APPROVER, 1, store, "AAAA1111", ask)
    assert late[:2] == (None, None)


async def test_a_recovery_leaves_nothing_an_sms_could_answer(
    store: StateStore,
) -> None:
    """A code alone names no challenge, so none is remembered for one."""
    site = _site(store)
    await _pending(site, await site.seeded(), CANDIDATE)
    pending = await store._run_read(
        lambda conn: conn.execute(
            "SELECT challenge_id FROM approver_pending_phone"
        ).fetchone()[0]
    )

    def lose(conn: sqlite3.Connection) -> None:
        conn.execute("DELETE FROM approver_registry")
        conn.commit()

    await store._run_write(lambda: lose(cast(sqlite3.Connection, store._conn)))
    recover = await site.issue("recover", None)
    await site.op("recover", {"challenge_id": recover["challenge_id"]})
    outcome = await site.op(
        "phone_text", "sms", CANDIDATE, f"ORI-POSSESS-V1 {pending} x", True
    )
    assert outcome.result == {"outcome": "pending_unavailable"}


async def test_the_tier_b_listener_judges_expiry_after_its_fetch(
    twilio: _Twilio, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.actions import whatsapp

    action = WhatsAppAction(provider=_provider())
    twilio.records = [_record("YES-AB12CD34")]
    ahead = 0.0
    real, answer = whatsapp.time.monotonic, twilio.answer
    monkeypatch.setattr(
        whatsapp, "time", SimpleNamespace(monotonic=lambda: real() + ahead)
    )

    def slow(**query: Unpack[_Query]) -> list[SimpleNamespace]:
        nonlocal ahead
        ahead += 60.0
        return answer(**query)

    twilio.answer = slow  # type: ignore[method-assign]
    heard = await action.listen_for_approval_response(
        "whatsapp:" + APPROVER, timeout_seconds=30, proposal_id="AB12CD34"
    )
    assert heard is None and len(twilio.requests) == 1


@pytest.mark.parametrize(
    "text", ["ORI-POSSESS-V1 AAAAAAAAAAAAAAAAAAAAAA== x", "ORI-ENROL-V1 a b", "0" * 15]
)
async def test_the_tier_b_listener_takes_no_registry_text(
    twilio: _Twilio, text: str
) -> None:
    action = WhatsAppAction(provider=_provider())
    twilio.records = [
        _record(text, OPERATOR, at_ms=now_ms() - 1_000),
        _record("NO", OPERATOR),
    ]
    heard = await action.listen_for_response("whatsapp:" + OPERATOR, 5)
    assert heard == "NO"


@pytest.mark.parametrize("sender", [" " + BUSINESS, "+14155238886", "whatsapp:1"])
async def test_an_address_without_the_whatsapp_prefix_submits_nothing(
    monkeypatch: pytest.MonkeyPatch, twilio: _Twilio, sender: str
) -> None:
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", sender)
    provider = _provider()
    receipt = await provider.send_template("whatsapp:" + OPERATOR, "HX" + "1" * 32, ())
    assert receipt.error == "credentials_not_configured"
    assert await provider.read_inbound(0) is None
    assert twilio.sent == [] and twilio.requests == []


@pytest.mark.parametrize("sender", [BUSINESS + " ", "WhatsApp:+14155238886"])
async def test_an_address_no_record_can_carry_still_sends_but_reads_nothing(
    monkeypatch: pytest.MonkeyPatch, twilio: _Twilio, sender: str
) -> None:
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", sender)
    provider = _provider()
    receipt = await provider.send_template("whatsapp:" + OPERATOR, "HX" + "1" * 32, ())
    assert receipt.accepted and twilio.sent[0]["from_"] == sender
    assert await provider.read_inbound(0) is None and twilio.requests == []


# ── Which channels authenticate, and the possession send ─────────────────────


@pytest.mark.parametrize(
    ("enabled", "sender", "templates", "authenticated", "possession"),
    [
        (True, BUSINESS, TEMPLATES, True, True),
        (True, BUSINESS, {}, True, False),
        (False, BUSINESS, TEMPLATES, False, False),
        (True, "+14155238886", TEMPLATES, False, False),
        (True, "WhatsApp:+14155238886", TEMPLATES, False, False),
        (True, BUSINESS + " ", TEMPLATES, False, False),
        (True, "whatsapp:+1 4155238886", TEMPLATES, False, False),
    ],
)
async def test_whatsapp_authenticates_only_while_its_poll_runs(
    monkeypatch: pytest.MonkeyPatch,
    twilio: _Twilio,
    enabled: bool,
    sender: str,
    templates: dict[str, str],
    authenticated: bool,
    possession: bool,
) -> None:
    from ori.runtime import OriRuntime, _services

    captured: dict[str, Any] = {}

    async def prepare(_store: object, _config: object, **kwargs: object) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(_services, "prepare_registry_service", prepare)
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", sender)
    runtime = OriRuntime(config_path="ori.yaml")
    runtime._state_store = SimpleNamespace()  # type: ignore[assignment]
    action = WhatsAppAction(provider=TwilioProvider(), templates=templates)
    config: Any = SimpleNamespace(
        actions=SimpleNamespace(whatsapp={"enabled": enabled})
    )
    task = runtime._start_whatsapp_ingress_if_enabled(config, action)
    try:
        await runtime._prepare_approver_registry()
        if possession:
            await runtime._send_possession_code("whatsapp", CANDIDATE, "0" * 15)
        elif not authenticated:
            with pytest.raises(RuntimeError):
                await runtime._send_possession_code("whatsapp", CANDIDATE, "0" * 15)
    finally:
        runtime._shutdown_event.set()
        if task is not None:
            await asyncio.wait_for(task, 30)
    assert (task is not None) is authenticated
    expected = {PhoneIngress.WHATSAPP_POLL} if authenticated else set()
    assert captured["authenticated_ingresses"] == expected
    assert captured["whatsapp_possession"] is possession
    assert twilio.sent == (
        [
            {
                "from_": BUSINESS,
                "to": "whatsapp:" + CANDIDATE,
                "content_sid": POSSESSION_TEMPLATE,
                "content_variables": json.dumps({"1": "0" * 15}, separators=(",", ":")),
            }
        ]
        if possession
        else []
    )


async def test_the_real_client_gives_these_records_and_logs_no_number(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The installed SDK, its HTTP answer aside: the record members this ingress
    reads are the ones it gives, and no log holds a number or a reply."""
    pytest.importorskip("twilio")
    pytest.importorskip("requests")
    import requests

    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC" + "0" * 32)
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "token")
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", BUSINESS)
    asked: list[tuple[str, dict[str, Any]]] = []

    def send(
        _session: requests.Session,
        request: requests.PreparedRequest,
        **options: object,
    ) -> requests.Response:
        asked.append((cast(str, request.url), options))
        answer = requests.Response()
        answer.status_code = 200
        message = {
            "sid": "SM1",
            "direction": "inbound",
            "from": f"whatsapp:{CANDIDATE}",
            "to": BUSINESS,
            "body": "YES-AB12CD34",
            "date_sent": "Thu, 24 Dec 2026 10:00:00 +0000",
            "date_created": "Thu, 24 Dec 2026 10:00:00 +0000",
        }
        answer._content = json.dumps(
            {"messages": [message, {**message, "direction": "outbound-api"}]}
        ).encode()
        return answer

    monkeypatch.setattr(requests.Session, "send", send)
    caplog.set_level(logging.DEBUG)
    provider = TwilioProvider()
    page = await provider.read_inbound(0, f"whatsapp:{CANDIDATE}")
    assert page is not None and not page.partial
    (record,) = page.records
    assert (record.from_number, record.body) == (
        f"whatsapp:{CANDIDATE}",
        "YES-AB12CD34",
    )
    ((url, options),) = asked
    assert "PageSize=100" in url and options["timeout"] == 5.0
    assert CANDIDATE.lstrip("+") not in caplog.text and "AB12CD34" not in caplog.text
    # The transport under it logs each request's URL at DEBUG.
    assert not logging.getLogger("urllib3.connectionpool").isEnabledFor(logging.DEBUG)
