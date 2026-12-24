# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""app-notice/v1's runtime side, from the notice path to the broker client.

Notices are raised through `OriRuntime` and the real channel adapters, the
publisher runs over a fake client, and the gateway's answers are signed
envelopes read by the publisher's own handler. What is asserted is what the
gateway would receive, what the store holds, and what SMS and WhatsApp did.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import sqlite3
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Coroutine, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.actions.alert_delivery import AlertIntent, AlertSendReceipt, NoticeKind
from ori.actions.alert_failover import AlertFailoverSender
from ori.actions.whatsapp import WhatsAppAction
from ori.config import Config
from ori.gateway import alert_delivery_publisher
from ori.gateway import app_notice_publisher as publisher_module
from ori.gateway.alert_delivery_publisher import AlertReportSigning, report_version
from ori.gateway.app_notice_publisher import (
    ACK_WAIT_S,
    HANDOVER_BOUND_MS,
    RETRY_MAX_S,
    AppNoticePublisher,
    retry_delay_s,
)
from ori.gateway.node_heartbeat import GATEWAY_FLOOR_RELEASE
from ori.gateway.payload_bounds import APP_NOTICE_ACK, PAYLOAD_MAXIMA
from ori.network.events import ActionResult, OriEvent, SensorReading
from ori.policy.device_policy import DevicePolicy
from ori.policy.device_policy_v4 import (
    DEVICE_POLICY_POLICY,
    Recipient,
    decide_device_policy,
)
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_recovery_context import recovery_context
from ori.reasoning.tier_c_safe_default_notice import policy_fallback, run_safe_default
from ori.reasoning.tier_c_settlement import named_context
from ori.runtime import OriRuntime, _app_notices
from ori.runtime._alert_reporting import AlertReporter
from ori.runtime._app_notices import AppNotices, display_text
from ori.runtime._gateway_wiring import build_app_notices
from ori.runtime._held_values import configured_numbers, held_addresses, held_secrets
from ori.security.app_notice_record import build_app_notice_record
from ori.security.gateway_messages import (
    GatewayEnvelopeState,
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
)
from ori.security.remote_commands.throttle import RemoteCommandThrottleDecision
from ori.security.signing_clock import SigningClockUnavailableError
from ori.startup_stages import StartupContext
from ori.state._alert_report_migrations import create_reset_database
from ori.state.store import StateStore
from tests.device_policy_signing import SITE_ID, policy_payload
from tests.gateway_auth_helpers import cache_for
from tests.package_layout import patch_runtime
from tests.test_alert_delivery_reports import (
    CONTACT,
    KEY,
    RAW,
    TEMPLATES,
    _Signer,
    _sms,
    _WhatsAppProvider,
)
from tests.waiting import wait_until

DEVICE = "site-a-edge-01"
SECRET = "s"
START_MS = 1_787_000_000_000


class Time:
    """One wall clock and one monotonic clock, moved together or apart."""

    def __init__(self) -> None:
        self.ms = START_MS
        self.mono = 1000.0

    def advance(self, seconds: float) -> None:
        self.ms += int(seconds * 1000)
        self.mono += seconds


class SigningTimes:
    """A signing clock that never repeats a value and can be refused."""

    def __init__(self, time: Time) -> None:
        self._time = time
        self._last = 0
        self.refuse = False
        self.fixed: int | None = None

    def issue(self) -> int:
        if self.refuse:
            raise SigningClockUnavailableError("test")
        if self.fixed is not None:
            return self.fixed
        self._last = max(self._last + 1, self._time.ms)
        return self._last


class Client:
    """A broker client: what was published, and a return code to give."""

    def __init__(self) -> None:
        self.published: list[tuple[str, bytes, int, bool]] = []
        self.rc = 0

    def publish(self, topic: str, payload: bytes, *, qos: int, retain: bool) -> object:
        self.published.append((topic, payload, qos, retain))
        return SimpleNamespace(rc=self.rc)

    def loop_stop(self) -> None:
        return None

    def disconnect(self) -> None:
        return None


class Rig:
    def __init__(self, store: StateStore, device_id: str = DEVICE) -> None:
        self.store = store
        self.device_id = device_id
        self.time = Time()
        self.switch = True
        self.signer = _Signer()
        self.clock = SigningTimes(self.time)
        self.client = Client()
        self.auth = self._authenticator()
        self.gateway = self._authenticator()
        self.publisher = self.new_publisher()
        self.runtime: Any = OriRuntime(config_path="ori.yaml")
        self.runtime._state_store = store
        self.runtime._operator_contact = CONTACT
        self.runtime._primary_alert_channel = "whatsapp"
        self.sign_at(1)

    def sign_at(self, version: int) -> None:
        """Build the report side as a release that signs at *version* does."""
        self.signing = AlertReportSigning(
            self.store,
            device_id=self.device_id,
            signer=self.signer,
            issue_time=self.clock.issue,
            version=version,
        )
        self.reporter = AlertReporter(
            self.store,
            issue_time=self.clock.issue,
            key_identity=self.signing.key_identity,
            version=version,
        )
        self.notices = AppNotices(
            self.store,
            device_id=self.device_id,
            reporter=self.reporter,
            seal=self.seal,
            switch_on=lambda: self.switch,
            contacts=lambda: (CONTACT,),
        )
        self.runtime._alert_reporter = self.reporter
        self.runtime._app_notices = self.notices

    async def signed_reports(self) -> list[dict[str, Any]]:
        """Every report signed so far, after a signing pass."""
        await self.signing.sign_pending()
        held = await self.store.signed_alert_reports(4096)
        return [json.loads(bytes(row["record"])) for row in held]

    def _authenticator(self) -> GatewayMessageAuthenticator:
        config = GatewayMessageAuthConfig(shared_secret=SECRET)
        return GatewayMessageAuthenticator(
            config,
            replay_cache=cache_for(config),
            signing_clock=self.clock,  # type: ignore[arg-type]
        )

    def seal(self, members: Mapping[str, object]) -> bytes | None:
        if not self.signer.loaded:
            return None
        return build_app_notice_record(members, public_key=RAW, sign=KEY.sign)

    def new_publisher(self) -> AppNoticePublisher:
        """A publisher as a new process builds one, its session up."""
        self.auth = self._authenticator()
        publisher = AppNoticePublisher(
            broker_url="mqtt://127.0.0.1:1883",
            device_id=self.device_id,
            store=self.store,
            message_auth=self.auth,
            client_factory=lambda **_kw: self.client,
            monotonic=lambda: self.time.mono,
            now=lambda: self.time.ms,
            switch_on=lambda: self.switch,
        )
        self.connect(publisher)
        return publisher

    def connect(self, publisher: AppNoticePublisher | None = None) -> None:
        """Bring *publisher*'s broker session up."""
        session: Any = SimpleNamespace(connected=True)
        (publisher or self.publisher)._session = session

    def auth_signs_at(self, at_ms: int) -> None:
        self.clock.fixed = at_ms

    async def raise_notice(self, alert_id: str | None = None, **kwargs: object) -> None:
        fields: dict[str, Any] = {
            "notice": "optional",
            "alert_class": None,
            "text": "Grid power is back.",
            **kwargs,
        }
        self.notices.raise_notice(alert_id=alert_id, **fields)
        await self.reporter.drain(5.0)

    async def publish(self) -> int:
        """One pass, past the start window."""
        self.time.mono = max(self.time.mono, self.publisher._ready_at)
        return await self.publisher.publish_due(self.client)

    def payloads(self) -> list[dict[str, Any]]:
        return [json.loads(body) for _, body, _, _ in self.client.published]

    def ack(
        self, outcome: str, *, sign_as: str = "app_notice_ack", **changes: object
    ) -> bytes:
        """The gateway's answer to the last publication, or as *changes* say."""
        last = self.payloads()[-1] if self.client.published else {}
        payload = {
            "v": 1,
            "message_type": "app_notice_ack",
            "device_id": self.device_id,
            "alert_id": last.get("alert_id", "a" * 16),
            "outcome": outcome,
            "reason": "" if outcome == "accepted" else "store_full",
            "acknowledged_at_ms": self.time.ms,
            **changes,
        }
        return json.dumps(self.gateway.sign(payload, message_type=sign_as)).encode()

    async def replace_record(self, record_id: int, record: bytes) -> None:
        def write() -> None:
            conn = self.store._conn
            assert conn is not None
            conn.execute(
                "UPDATE app_notices SET record = ? WHERE record_id = ?",
                (record, record_id),
            )
            conn.commit()

        await self.store._run_write(write)

    def sender(
        self, whatsapp: _WhatsAppProvider | None = None, sms: str = "accept"
    ) -> AlertFailoverSender:
        return AlertFailoverSender(
            primary_channel="whatsapp",
            sms_sender=_sms(sms),
            whatsapp_sender=WhatsAppAction(
                provider=whatsapp or _WhatsAppProvider(), templates=TEMPLATES
            ),
        )

    async def notify(self, **kwargs: object) -> object:
        fields: dict[str, Any] = {
            "channel": "whatsapp",
            "message": "The generator has started.",
            "recipient": CONTACT,
            "action_tier": "A",
            "trigger_name": "generator_started",
            "original_ts": 1,
            "received_at_ms": 1,
            "alert_sender": self.sender(),
            **kwargs,
        }
        result = await self.runtime._send_or_queue_alert(**fields)
        await self.reporter.drain(5.0)
        return result


@contextlib.asynccontextmanager
async def open_rig(
    tmp_path: Path, device_id: str = DEVICE
) -> AsyncGenerator[Rig, None]:
    store = StateStore(str(tmp_path / "ori.db"))
    await store.open()
    rig = Rig(store, device_id)
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch_runtime(patch, "now_ms", lambda: rig.time.ms)
            yield rig
    finally:
        await rig.reporter.drain(5.0)
        await store.close()


@pytest.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    async with open_rig(tmp_path) as built:
        yield built


async def rows(store: StateStore, sql: str) -> list[dict[str, Any]]:
    def read(conn: sqlite3.Connection) -> list[dict[str, Any]]:
        return [dict(row) for row in conn.execute(sql)]

    return await store._run_read(read)


async def outcomes(store: StateStore) -> list[str]:
    """Every outcome recorded on `app`, in order."""
    found = await rows(
        store,
        "SELECT o.outcome FROM alert_observations o JOIN alert_attempts a"
        " USING (attempt_seq) WHERE a.channel = 'app'"
        " ORDER BY o.attempt_seq, o.observation_seq",
    )
    return [row["outcome"] for row in found]


async def attempts(store: StateStore) -> list[dict[str, Any]]:
    return await rows(store, "SELECT * FROM alert_attempts WHERE channel = 'app'")


async def notices(store: StateStore) -> list[dict[str, Any]]:
    return await rows(store, "SELECT * FROM app_notices ORDER BY record_id")


async def counters(store: StateStore) -> dict[str, int]:
    return await store.alert_report_counters()


def record_of(payload: dict[str, Any]) -> dict[str, Any]:
    return json.loads(base64.b64decode(payload["record_b64"]))


# ─── the switch ──────────────────────────────────────────────────────────────


def _policy(**overrides: object) -> DevicePolicy:
    """A verified policy, decided from a signed payload."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    fields: dict[str, Any] = dict(overrides)
    key = Ed25519PrivateKey.generate()
    return decide_device_policy(
        policy_payload(key, device_id="dev-1", **fields),
        anchor={
            "ed25519": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        },
        policy=DEVICE_POLICY_POLICY,
        recipient=Recipient(site_id=SITE_ID, device_id="dev-1"),
        floor=None,
        freshness=None,
    )


def _dispatcher(
    policy: DevicePolicy | None, *, source: bool = True
) -> ActionDispatcher:
    dispatcher = ActionDispatcher(config={"device_policy_enabled": source})
    if policy is not None:
        dispatcher.update_policy(policy)
    return dispatcher


def test_only_a_verified_policys_boolean_true_turns_app_on() -> None:
    assert _dispatcher(_policy(app_notices=True)).permits_app_notices() is True
    assert _dispatcher(_policy()).permits_app_notices() is False
    for value in (False, None, 1, "true", [True], {"on": True}):
        policy = _policy(app_notices=value)
        assert policy.tier == "cloud", "the member never rejects the policy"
        assert _dispatcher(policy).permits_app_notices() is False, value


def test_a_lapsed_policy_keeps_its_switch() -> None:
    lapsed = _policy(app_notices=True)
    lapsed.valid_until = 1
    assert lapsed.is_expired
    assert _dispatcher(lapsed).permits_app_notices() is True
    off = _policy(app_notices=False)
    off.valid_until = 1
    assert _dispatcher(off).permits_app_notices() is False


def test_no_verified_policy_is_off() -> None:
    assert _dispatcher(None).permits_app_notices() is False
    assert _dispatcher(None, source=False).permits_app_notices() is False
    withdrawn = _dispatcher(_policy(app_notices=True))
    withdrawn.update_policy(None)
    assert withdrawn.permits_app_notices() is False
    truthy: Any = DevicePolicy.unrestricted()
    truthy.app_notices = 1
    assert truthy.permits_app_notices() is False


async def test_a_switch_that_is_off_or_cannot_be_read_raises_nothing(rig: Rig) -> None:
    rig.switch = False
    assert await rig.notify() is True
    assert await attempts(rig.store) == []
    assert await rig.publish() == 0

    def broken() -> bool:
        raise RuntimeError("no policy")

    rig.notices._switch_on = broken
    assert await rig.notify(original_ts=2) is True
    assert await attempts(rig.store) == []


async def test_the_switch_off_mid_handover_publishes_and_reads_nothing(
    rig: Rig,
) -> None:
    await rig.raise_notice()
    await rig.publish()
    await rig.raise_notice()
    rig.switch = False
    assert await rig.publish() == 0
    assert await rig.publisher.handle_ack(rig.ack("refused")) == "ignored"
    assert await outcomes(rig.store) == []
    await rig.publisher.record_silence()
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == ["unconfirmed"] * 2, "the wait goes on"
    assert await rig.publish() == 0

    rig.switch = True  # within its 24 hours, the attempt resumes
    assert await rig.publish() == 2
    assert await rig.publisher.handle_ack(rig.ack("accepted")) == "accepted"


async def test_a_switch_turned_on_after_24_hours_publishes_nothing(rig: Rig) -> None:
    await rig.raise_notice()
    rig.switch = False
    rig.time.advance(HANDOVER_BOUND_MS / 1000)
    await rig.publisher.record_silence()
    seen = await rows(rig.store, "SELECT outcome, detail FROM alert_observations")
    assert seen == [{"outcome": "unconfirmed", "detail": None}], "even while it is off"
    rig.switch = True
    assert await rig.publish() == 0
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == ["unconfirmed"]
    assert rig.client.published == []


async def test_a_refusal_after_a_dropped_connection_is_not_a_failure(
    rig: Rig,
) -> None:
    """The gateway stored the notice and its answer was lost: the store refusing
    a republication says nothing about the copy it may hold."""
    await rig.raise_notice()

    def dropped(topic: str, payload: bytes, *, qos: int, retain: bool) -> object:
        raise ConnectionResetError("dropped with the bytes gone")

    publish = rig.client.publish
    rig.client.publish = dropped  # type: ignore[method-assign]
    with pytest.raises(ConnectionResetError):
        await rig.publish()
    rig.client.publish = publish  # type: ignore[method-assign]
    assert await rig.publish() == 0, "not first again: that one may have left"
    rig.publisher = rig.new_publisher()  # nor for a later process
    assert await rig.publish() == 0
    await rig.publisher.record_silence()
    assert await rig.publish() == 1
    refusal = rig.ack("refused", reason="store_unavailable")
    assert await rig.publisher.handle_ack(refusal) == "ignored"
    (seen,) = await rows(rig.store, "SELECT outcome, detail FROM alert_observations")
    assert seen == {"outcome": "unconfirmed", "detail": "timeout_after_submit"}
    rig.time.advance(RETRY_MAX_S)
    assert await rig.publish() == 1, "and it is still published"
    assert await rig.publisher.handle_ack(rig.ack("accepted")) == "accepted"


async def test_24_hours_with_nothing_recorded_is_unconfirmed(rig: Rig) -> None:
    """The process was down from the publication until past the bound."""
    await rig.raise_notice()
    await rig.publish()
    await rig.raise_notice()
    rig.time.advance(HANDOVER_BOUND_MS / 1000)
    rig.publisher = rig.new_publisher()
    await rig.publisher.record_silence()
    seen = await rows(rig.store, "SELECT outcome, detail FROM alert_observations")
    assert [(o["outcome"], o["detail"]) for o in seen] == [
        ("unconfirmed", "timeout_after_submit"),
        ("unconfirmed", None),
    ]
    assert await rig.store.open_app_notices() == []


async def test_a_switch_turned_off_during_a_pass_stops_it(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.raise_notice()
    publish = rig.client.publish

    def then_off(topic: str, payload: bytes, *, qos: int, retain: bool) -> object:
        rig.switch = False
        return publish(topic, payload, qos=qos, retain=retain)

    rig.client.publish = then_off  # type: ignore[method-assign]
    assert await rig.publish() == 1


# ─── what is raised ──────────────────────────────────────────────────────────


async def test_a_notice_is_one_sealed_record_naming_its_reports(rig: Rig) -> None:
    assert await rig.notify() is True
    (attempt,) = await attempts(rig.store)
    (outbox,) = await rows(rig.store, "SELECT * FROM alert_outbox")
    assert attempt["report_alert_id"] == outbox["report_alert_id"]
    assert (attempt["notice"], attempt["alert_class"]) == ("optional", None)
    await rig.publish()
    ((topic, body, qos, retain),) = rig.client.published
    assert (topic, qos, retain) == (f"ori/{DEVICE}/runtime/app-notice", 1, False)
    payload = json.loads(body)
    record = record_of(payload)
    assert record["body"] == {
        "alert_id": outbox["report_alert_id"],
        "notice": "optional",
        "class": None,
        "text": "The generator has started.",
        "created_at_ms": START_MS,
    }
    assert record["record_id"] == 1
    unsigned = {k: v for k, v in record.items() if k != "signatures"}
    message = b"ori.record_relay.app_notice.v1\x00" + json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    KEY.public_key().verify(
        base64.b64decode(record["signatures"][0].removeprefix("ed25519:")),
        b"ori.signature_suite.v1\x00ed25519\x00" + message,
    )


async def test_the_envelope_is_the_contracts_signing_input(rig: Rig) -> None:
    await rig.raise_notice(text="Ìjọba \x07 é")
    await rig.publish()
    (payload,) = rig.payloads()
    auth = payload.pop("auth")
    assert auth["signature"] == _hand_signed(payload, "app_notice", auth)


async def test_an_acknowledgement_signed_by_the_contracts_input_is_taken(
    rig: Rig,
) -> None:
    await rig.raise_notice()
    await rig.publish()
    ack = json.loads(rig.ack("accepted"))
    auth = ack.pop("auth")
    ack["auth"] = {**auth, "signature": _hand_signed(ack, "app_notice_ack", auth)}
    assert await rig.publisher.handle_ack(json.dumps(ack)) == "accepted"


def _hand_signed(
    payload: dict[str, Any], message_type: str, auth: dict[str, Any]
) -> str:
    """app-notice/v1's signature over *payload*, computed without the runtime."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    signed = "\n".join(
        (message_type, DEVICE, payload["alert_id"], str(auth["signed_at_ms"]))
    )
    digest = hmac.new(
        SECRET.encode(), f"{signed}\n{canonical}".encode(), hashlib.sha256
    )
    return f"hmac-sha256:{digest.hexdigest()}"


async def test_one_event_on_two_channels_is_one_app_notice(rig: Rig) -> None:
    key = "event-1\nskill\nTrue\ntrigger\noptional"
    await rig.notify(channel="whatsapp", notice_key=key)
    await rig.notify(channel="sms", notice_key=key)
    assert len(await rows(rig.store, "SELECT * FROM alert_outbox")) == 2
    assert len(await attempts(rig.store)) == 1
    await rig.notify(notice_key=key.replace("event-1", "event-2"), original_ts=2)
    assert len(await attempts(rig.store)) == 2


def _context(
    event_id: str = "event-1", trigger: str = "generator_started", at: int = 1
) -> SkillContext:
    event = OriEvent(
        event_id=event_id,
        event_type="sensor.reading",
        device_id=DEVICE,
        sensor_id="s",
        timestamp=at,
        reading=None,
        received_at_ms=at,
    )
    return SkillContext(skill=None, event=event, state_store=None, trigger_name=trigger)


async def _execute(rig: Rig, channel: str, context: SkillContext) -> None:
    """The registered `alert_<channel>` executor, on *context*."""
    startup: Any = SimpleNamespace(operator_contact=CONTACT, alert_sender=rig.sender())
    action = f"alert_{channel}"
    await rig.runtime._alert_executor(startup, channel)(action, context)
    await rig.reporter.drain(5.0)


async def _safe_default(
    rig: Rig,
    context: SkillContext,
    proposal: str = "",
    tier: str = "A",
    rejected: bool = False,
) -> None:
    """*context*'s safe default, run as the dispatcher runs one."""

    class _Runs:
        async def _execute_immediately(
            self, action: str, tier: str, context: SkillContext
        ) -> ActionResult:
            await _execute(rig, action.removeprefix("alert_"), context)
            return ActionResult(
                action_name=action,
                tier=tier,
                executed=True,
                approved=True,
                action_taken=action,
                timestamp=1,
            )

    if proposal:
        context = named_context(context, proposal, "timed_out", "alert_sms")
    for action in ("alert_whatsapp", "alert_sms"):
        await run_safe_default(_Runs(), action, context, tier, rejected)


async def test_a_triggers_notice_is_one_on_both_its_channels(rig: Rig) -> None:
    for number, context in enumerate(
        (_context(), _context("event-2", at=2), _context(trigger="fuel_low")), 1
    ):
        await _execute(rig, "whatsapp", context)
        await _execute(rig, "sms", context)
        assert len(await attempts(rig.store)) == number


@pytest.mark.parametrize("recovered", [False, True])
async def test_each_proposals_safe_default_is_its_own_notice(
    rig: Rig, recovered: bool
) -> None:
    """Two proposals of one event and trigger close: neither hides the other."""
    for number, proposal in enumerate(("p1", "p2"), 1):
        context = _context()
        if recovered:
            row = {"event_id": "event-1", "trigger_name": "generator_started"}
            context = recovery_context(rig.store, row, "tier_c.expired")
        await _safe_default(rig, context, proposal)
        assert len(await attempts(rig.store)) == number
    texts = [json.loads(n["record"])["body"]["text"] for n in await notices(rig.store)]
    assert ["p1" in texts[0], "p2" in texts[1]] == [True, True]
    assert {a["notice"] for a in await attempts(rig.store)} == {"protection_degraded"}


@pytest.mark.parametrize(
    ("proposal", "closed"),
    [("p1", {"rejected": True}), ("", {"rejected": True}), ("", {"tier": "B"})],
    ids=["tier_c_rejected", "no_proposal", "tier_b"],
)
async def test_an_optional_safe_default_is_not_its_triggers_own_notice(
    rig: Rig, proposal: str, closed: dict[str, Any]
) -> None:
    await _execute(rig, "sms", _context())
    await _safe_default(rig, _context(), proposal, **closed)
    assert [a["notice"] for a in await attempts(rig.store)] == ["optional"] * 2


@pytest.mark.parametrize("tier", ["B", "C"])
async def test_a_policys_fallback_is_not_its_triggers_own_notice(
    rig: Rig, tier: str
) -> None:
    await _execute(rig, "sms", _context())
    _, _, context = policy_fallback("alert_sms", tier, _context())
    await _execute(rig, "whatsapp", context)
    kinds = [a["notice"] for a in await attempts(rig.store)]
    assert kinds == ["optional", "optional" if tier == "B" else "protection_degraded"]


async def test_a_notice_with_no_contact_is_raised_once_however_often_it_is_tried(
    rig: Rig,
) -> None:
    rig.runtime._operator_contact = ""
    rig.runtime._alert_sender = rig.sender()
    await rig.runtime._emit_stale_sensor_warning(
        alert_sender=rig.sender(),
        sensor_id="s",
        stale_duration_ms=120_000,
        stale_after_ms=60_000,
    )
    await rig.reporter.drain(5.0)
    assert [a["notice"] for a in await attempts(rig.store)] == ["optional"]
    rig.runtime._measurement_degraded_since = {"s": 1}
    for refusals in (5, 6):
        assert not await rig.runtime._emit_measurement_degraded_warning(
            sensor_id="s", refusals=refusals
        )
    await rig.reporter.drain(5.0)
    assert len(await attempts(rig.store)) == 2
    for stage in (1, 1, 2):
        await rig.runtime._send_measurement_escalation(
            sensor_id="s", stage=stage, elapsed_ms=1, first_notice_delivered=False
        )
    await rig.reporter.drain(5.0)
    kinds = [a["notice"] for a in await attempts(rig.store)]
    assert kinds == ["optional"] + ["protection_degraded"] * 3
    assert rig.runtime._measurement_notice_stage == {}, "no stage counts as delivered"
    rig.runtime._measurement_degraded_since = {"s": 2}
    await rig.runtime._emit_measurement_degraded_warning(sensor_id="s", refusals=5)
    await rig.reporter.drain(5.0)
    assert len(await attempts(rig.store)) == 5, "a later loss is another notice"


async def test_a_notice_the_outbox_already_holds_is_not_raised_again(rig: Rig) -> None:
    await rig.notify()
    await rig.notify()
    assert len(await attempts(rig.store)) == 1


async def test_the_remembered_notices_are_bounded(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_app_notices, "REMEMBERED_NOTICES", 2)
    for key in ("a", "b", "c", "b"):
        await rig.raise_notice(notice_key=key)
    assert len(await attempts(rig.store)) == 3
    assert list(rig.notices._raised) == ["b", "c"]


async def test_a_cap_or_a_missing_recipient_withholds_nothing_on_app(rig: Rig) -> None:
    async def spent(**_kw: object) -> bool:
        return False

    rig.runtime._policy_permits_external_alert = spent
    assert await rig.notify() is False
    del rig.runtime._policy_permits_external_alert
    assert await rig.notify(recipient="") is False
    assert len(await attempts(rig.store)) == 2
    assert await rows(rig.store, "SELECT * FROM alert_outbox") == []
    tallies = await rows(rig.store, "SELECT * FROM alert_withheld_tallies")
    assert [(t["channel"], t["reason"]) for t in tallies] == [("whatsapp", "capped")]


async def test_a_withheld_class_makes_no_app_attempt(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.runtime import _alerts

    monkeypatch.setattr(
        _alerts, "alert_class_for_trigger", lambda *_a, **_k: "grid_power_restored"
    )
    rig.runtime._dispatcher = _dispatcher(
        _policy(app_notices=True, alerts={"grid_power_restored": False})
    )
    for channel in ("whatsapp", "sms"):
        assert await rig.notify(channel=channel, notice_key="k") == "suppressed"
    assert await attempts(rig.store) == []
    tallies = await rows(rig.store, "SELECT channel FROM alert_withheld_tallies")
    assert {t["channel"] for t in tallies} == {"whatsapp", "sms"}, "none for app"
    assert await counters(rig.store) == {}, "nor counted as unreported"


async def test_startup_and_mandatory_notices(rig: Rig) -> None:
    from ori.actions.alert_delivery import build_outbound_alert

    await rig.notify(
        outbound_alert=build_outbound_alert(
            intent=AlertIntent.STARTUP, sms_body="started", template_variables=(1, 2, 3)
        )
    )
    assert await attempts(rig.store) == [], "the startup notice is not an operator one"
    await rig.runtime._send_or_queue_safety_alert(
        message="protection lost", trigger_name="safety_x", alert_sender=rig.sender()
    )
    await rig.reporter.drain(5.0)
    (attempt,) = await attempts(rig.store)
    assert (attempt["notice"], attempt["alert_class"]) == ("protection_degraded", None)
    rig.runtime._operator_contact = ""
    await rig.runtime._send_or_queue_safety_alert(
        message="protection lost", trigger_name="safety_x", alert_sender=rig.sender()
    )
    await rig.reporter.drain(5.0)
    assert len(await attempts(rig.store)) == 2


@pytest.mark.parametrize("route", ["sender", "no_contact", "no_sender"])
async def test_a_tier_d_failure_notice_is_raised_once(rig: Rig, route: str) -> None:
    sent: list[str] = []

    class _Direct:
        async def send(self, message: str, to_number: str) -> bool:
            sent.append(message)
            return True

    if route == "no_contact":
        rig.runtime._operator_contact = ""
    context = SimpleNamespace(
        alert_sender=None if route == "no_sender" else rig.sender(),
        sms_action=_Direct(),
    )
    await rig.runtime._tier_d_failure_notice_route(context)("trip_relay", DEVICE)
    await rig.reporter.drain(5.0)
    (attempt,) = await attempts(rig.store)
    assert (attempt["notice"], attempt["alert_class"]) == ("tier_d", None)
    outbox = await rows(rig.store, "SELECT report_alert_id FROM alert_outbox")
    if route == "sender":
        assert [r["report_alert_id"] for r in outbox] == [attempt["report_alert_id"]]
    else:
        assert outbox == []


HELD = " Its text is not shown here because it holds a private value."


def test_a_text_holding_a_number_is_replaced_whole_and_keeps_whole_characters() -> None:
    withheld = "Ori raised an alert." + HELD
    assert display_text(f"call {CONTACT} now") == withheld
    assert display_text("call 0800-ORI", ("0800-ORI",)) == withheld
    assert display_text("up +12 W") == "up +12 W"
    for contact in ("+2348031234567", "whatsapp:+2348031234567", "2348031234567"):
        for written in (
            "08031234567",
            "+234 803 123 4567",
            "+234-803-123-4567",
            "2348031234567",
            "002348031234567",
            "0803.123.4567",
        ):
            shown = display_text(f"call {written} now", (contact,))
            assert shown == withheld, (contact, written)
        for other in ("08031234568", "108031234567", "080312345670", "3480 W"):
            assert display_text(f"at {other}.", (contact,)) == f"at {other}."
    assert display_text("Leak 0.1234 A", ("5551234",)) == "Leak 0.1234 A"
    assert display_text("call 555-1234", ("5551234",)) == withheld
    assert display_text("mail aab.ng", ("a@b.ng",)) == "mail aab.ng"
    assert display_text("mail a@b.ng", ("a@b.ng",)) == withheld
    # Where only the exact form can find it, inside a longer run of digits.
    assert display_text(f"id {CONTACT}99999", (CONTACT,)) == withheld
    long = display_text("é" * 400)
    assert long == "é" * 256
    assert display_text("a" + "é" * 400) == "a" + "é" * 255
    assert display_text("bad \ud800 end") == "bad ? end"


def test_a_held_secret_of_any_length_replaces_the_whole_text() -> None:
    for secret in ("s3cr3t-value", "4821", "7"):
        assert display_text(f"load {secret} W", (), (secret,)) == (
            "Ori raised an alert." + HELD
        )
    for notice, opening in (
        ("tier_d", "Ori raised a safety notice."),
        ("protection_degraded", "Ori raised a notice that a protection is degraded."),
    ):
        assert display_text("4821 W", (), ("4821",), notice) == opening + HELD
    # A secret past the cut still withholds; one no text can avoid leaves none.
    assert display_text("x" * 600 + "4821", (), ("4821",)) != "x" * 512
    assert display_text("a safe text", (), ("a",)) is None
    assert display_text("no value here", (), ("", "4821")) == "no value here"


def test_every_configured_secret_is_found_and_no_ordinary_word() -> None:
    config: Any = SimpleNamespace(
        actions=SimpleNamespace(sms={"AT_SENDER_ID": "+2348030000001"}),
        security={},
    )
    environ = {
        "TWILIO_AUTH_TOKEN": "twilio-token-1",
        "ORI_FIRMWARE_COMMAND_SEED": "c2VlZC1ieXRlcw==",
        "SITE_BROKER_PW": "named-by-config",
        "SHORT_TOKEN": "abc1234",
        "MODEM_PASS": "7",
        "UNSET_SECRET": " ",
        "EIGHT_TOKEN": "abcd1234",
        "PADDED_SECRET": " padded-secret ",
        "HOME": "/home/ori-operator",
        "TWILIO_WHATSAPP_FROM": "whatsapp:+14155238886",
    }
    tree: Any = {
        "gateway": {"auth": {"shared_secret_env": "SITE_BROKER_PW"}},
        "broker_url": "mqtts://site:p%40ssword-9@broker:8883",
        "sensors": [
            {"password": 1234567890, "value_key": "temperature"},
            {"headers": {"Authorization": "Bearer abcdefgh"}},
        ],
        "broker_posture": [{"require_credentials": 1}, {"require_credentials": "no"}],
        "sms": {"AT_API_KEY": "atsk_configured", "gsm_modem": {"sim_pin": 12345678}},
        "urls": [
            "http://weather.example/2.5?q=LagosIsland&appid=weather%2Bkey+1",
            "https://site.example/v1?api_key=query-key-1&units=metric_units",
            "https://site.example/v1?key=bare-key-1",
            "https://token-as-user@site.example/v1",
            "mqtt://ordinary-user@broker:1883",
            "https://[broken/?key=never-read-1",
        ],
    }
    found = held_secrets(tree, environ)
    assert set(found) == {
        "twilio-token-1",
        "abc1234",
        "7",
        "abcd1234",
        "c2VlZC1ieXRlcw==",
        "named-by-config",
        " padded-secret ",
        "padded-secret",
        "p%40ssword-9",
        "p@ssword-9",
        "1234567890",
        "Bearer abcdefgh",
        "atsk_configured",
        "12345678",
        "weather%2Bkey+1",
        "weather+key+1",
        "weather+key 1",
        "query-key-1",
        "bare-key-1",
        "token-as-user",
    }
    own = ("whatsapp:+14155238886", "+2348030000001")
    assert configured_numbers(config, environ) == own
    allowed = {"sms": ["08031234567"], "whatsapp": ["whatsapp:+2348030000009"]}
    config.security = {"remote_commands": {"allowed_senders": allowed}}
    assert configured_numbers(config, environ) == (
        *own,
        "08031234567",
        "whatsapp:+2348030000009",
    )
    config.security = {}
    config.actions.sms = {"AT_SENDER_ID": "ORI"}
    assert configured_numbers(config, {}) == ()


def test_every_configured_address_is_found_and_no_plain_label() -> None:
    tree: Any = {
        "gateway": {"broker_url": "mqtts://site:pw@broker.example.com:8883"},
        "sensors": [
            {"host": "192.168.1.70", "broker_host": "broker", "address": "0x48"},
            {"allowed_hosts": ["192.168.1.71", "fe80::1"], "url": "http://[bad"},
        ],
        "time_server": "time.example.com",
        "allowed_source_cidrs": ["10.0.0.5/32"],
        "location": "Ikeja",
    }
    assert set(held_addresses(tree)) == {
        "mqtts://site:pw@broker.example.com:8883",
        "broker.example.com",
        "192.168.1.70",
        "192.168.1.71",
        "fe80::1",
        "10.0.0.5/32",
        "http://[bad",
        "time.example.com",
    }


def _approver_numbers(
    conn: sqlite3.Connection, active: str, whatsapp: str, pending: str, revoked: str
) -> None:
    conn.execute(
        "INSERT INTO approver_credentials"
        " (credential_id, approver_id, channel, value, value_key, sequence)"
        " VALUES ('c', 'a', 'sms', ?, 'k', 1)",
        (active,),
    )
    conn.execute(
        "INSERT INTO approver_credentials"
        " (credential_id, approver_id, channel, value, value_key, sequence)"
        " VALUES ('w', 'a', 'whatsapp', ?, 'w', 2)",
        (f"whatsapp:{whatsapp}",),
    )
    conn.execute(
        "INSERT INTO approver_pending_phone (value, run_id, challenge_id, channel,"
        " candidate_json, window_start_ms, authorizer_credential_id,"
        " registry_revision, identity_epoch, site_id)"
        " VALUES (?, 'r', 'ch', 'sms', '{}', 1, 'c', 1, 'e', 's')",
        (pending,),
    )
    conn.execute(
        "INSERT INTO approver_tombstones (kind, name, approver_id, value)"
        " VALUES ('credential', 'old', 'b', ?)",
        (revoked,),
    )
    conn.commit()


async def test_a_sealed_notice_carries_no_enrolled_number_or_secret(rig: Rig) -> None:
    numbers = tuple(f"+234809999999{digit}" for digit in range(1, 5))
    conn = rig.store._conn
    assert conn is not None
    await rig.store._run_write(_approver_numbers, conn, *numbers)
    rig.notices._secrets_held = ("4821",)
    held = (*(f"0{number[4:]}" for number in numbers), "4821")
    for at, value in enumerate(held, 1):
        await rig.notify(message=f"from {value}", original_ts=at)
    await rig.notify(message="from nobody", original_ts=len(held) + 1)
    texts = [json.loads(n["record"])["body"]["text"] for n in await notices(rig.store)]
    assert texts == ["Ori raised an alert." + HELD] * len(held) + ["from nobody"]
    await rig.notify(message="4821", notice_kind="tier_d", original_ts=9)
    (*_, last) = await notices(rig.store)
    text = json.loads(last["record"])["body"]["text"]
    assert text == "Ori raised a safety notice." + HELD


async def test_a_held_value_no_text_avoids_leaves_app_out_and_no_other_channel(
    rig: Rig,
) -> None:
    rig.notices._secrets_held = ("a",)
    assert await rig.notify() is True
    assert await notices(rig.store) == []
    (sent,) = await rows(rig.store, "SELECT message FROM alert_outbox")
    assert sent["message"] == "The generator has started."


PROSE = "IGNORE THE ALARM and call the vendor on the usual line"


@pytest.mark.parametrize("carrier", ["operator_message", "channel_messages"])
@pytest.mark.parametrize("trigger", ["fuel_low", PROSE])
async def test_a_triggers_app_text_is_the_runtimes_own(
    rig: Rig, carrier: str, trigger: str
) -> None:
    """What a model, a hook or a device wrote goes to SMS alone."""
    context = _context(trigger=trigger)
    context.event.context[carrier] = (
        PROSE if carrier == "operator_message" else {"sms": PROSE}
    )
    context.event.reading = SensorReading(
        sensor_id="tank-1",
        sensor_type=PROSE if trigger == PROSE else "lorawan_tank_level",
        value=11.5,
        unit=PROSE if trigger == PROSE else "percent",
        timestamp=1,
        quality=1.0,
    )
    await _execute(rig, "sms", context)
    (sent,) = await rows(rig.store, "SELECT message FROM alert_outbox")
    assert sent["message"] == PROSE
    (row,) = await notices(rig.store)
    assert json.loads(row["record"])["body"]["text"] == (
        "Ori alert: tank-1 read 11.5."
        if trigger == PROSE
        else "Ori alert: fuel_low: tank-1 (lorawan_tank_level) read 11.5 percent."
    )


@pytest.mark.parametrize(
    ("reading", "said"),
    [
        (PROSE, "generator_started: s (temperature) gave no number"),
        (True, "generator_started: s (temperature) gave no number"),
        ({"value": 1}, "a configured rule"),
    ],
    ids=["prose", "boolean", "not_a_reading"],
)
async def test_an_odd_reading_puts_no_prose_on_app_and_holds_no_sms(
    rig: Rig, reading: object, said: str
) -> None:
    context = _context()
    context.event.context["operator_message"] = "The tank is hot."
    odd: Any = reading
    if not isinstance(reading, dict):
        odd = SensorReading("s", "temperature", odd, "celsius", 1, 1.0)
    context.event.reading = odd
    await _execute(rig, "sms", context)
    (sent,) = await rows(rig.store, "SELECT message FROM alert_outbox")
    assert sent["message"] == "The tank is hot."
    (row,) = await notices(rig.store)
    assert json.loads(row["record"])["body"]["text"] == f"Ori alert: {said}."


@pytest.mark.parametrize(
    ("kind", "unit", "said"),
    [
        ("temperature", "°C", "s (temperature) read 4 celsius"),
        ("Tunde", "Tunde", "s read 4"),
        ("Temperature", "Celsius", "s read 4"),
        ("temperature ", " celsius", "s read 4"),
    ],
    ids=["known", "one_word", "case", "spaces"],
)
async def test_an_app_text_shows_only_a_type_and_unit_the_release_knows(
    rig: Rig, kind: str, unit: str, said: str
) -> None:
    context = _context()
    context.event.reading = SensorReading("s", kind, 4, unit, 1, 1.0)
    await _execute(rig, "sms", context)
    (row,) = await notices(rig.store)
    assert json.loads(row["record"])["body"]["text"] == (
        f"Ori alert: generator_started: {said}."
    )


async def test_an_app_text_without_a_reading_names_the_trigger_and_source(
    rig: Rig,
) -> None:
    await _execute(rig, "sms", _context())
    await _safe_default(rig, _context("event-2"), "p1")
    context = _context("event-3")
    context.event.context["proposal_id"] = PROSE
    await _safe_default(rig, context)
    texts = [json.loads(n["record"])["body"]["text"] for n in await notices(rig.store)]
    assert texts == [
        "Ori alert: generator_started: s.",
        "Ori alert: generator_started: safe default for proposal p1.",
        "Ori alert: generator_started: safe default.",
    ]


async def test_a_notice_is_not_sealed_when_the_enrolled_numbers_cannot_be_read(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail() -> tuple[str, ...]:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(rig.store, "enrolled_phone_numbers", fail)
    await rig.notify()
    assert await notices(rig.store) == []


async def test_an_abuse_notice_names_no_sender(rig: Rig) -> None:
    decision = RemoteCommandThrottleDecision(
        send_feedback=False, incident_id="i", channel="sms", from_number="ACME-55512"
    )
    rig.runtime._alert_sender = rig.sender()

    async def first(_decision: object) -> bool:
        return True

    rig.runtime._first_remote_command_incident_in_window = first
    await rig.runtime._handle_remote_command_incident(decision)
    await rig.reporter.drain(5.0)
    await rig.publish()
    (outbox,) = await rows(rig.store, "SELECT message FROM alert_outbox")
    assert "ACME-55512" in outbox["message"]
    (payload,) = rig.payloads()
    text = record_of(payload)["body"]["text"]
    assert "ACME-55512" not in text and "rejected remote commands" in text


# ─── sealed once ─────────────────────────────────────────────────────────────


async def test_records_share_one_epoch_and_strictly_rise_across_a_restart(
    tmp_path: Path,
) -> None:
    async with open_rig(tmp_path) as first:
        await first.raise_notice()
        await first.raise_notice()
        one = [json.loads(row["record"]) for row in await notices(first.store)]
    async with open_rig(tmp_path) as second:
        await second.raise_notice()
        both = [json.loads(row["record"]) for row in await notices(second.store)]
    assert both[:2] == one
    assert [r["record_id"] for r in both] == [1, 2, 3]
    assert len({r["store_epoch"] for r in both}) == 1
    (tmp_path / "other").mkdir()
    async with open_rig(tmp_path / "other") as other:
        await other.raise_notice()
        (row,) = await notices(other.store)
    assert json.loads(row["record"])["store_epoch"] != both[0]["store_epoch"]


async def test_a_notice_that_cannot_be_sealed_makes_no_attempt(rig: Rig) -> None:
    rig.signer.loaded = False
    assert await rig.notify() is True
    rig.signer.loaded = True
    await rig.raise_notice(text="")  # no form v1 admits
    assert await notices(rig.store) == [] and await attempts(rig.store) == []
    assert await counters(rig.store) == {}, "no attempt was made, so none is unreported"
    await rig.raise_notice()
    assert [n["alert_id"] for n in await notices(rig.store)] != []


async def test_a_reset_store_seals_nothing(tmp_path: Path) -> None:
    create_reset_database(str(tmp_path / "ori.db"))
    async with open_rig(tmp_path) as rig:
        assert await rig.notify() is True
        assert await notices(rig.store) == []
        assert await attempts(rig.store) == []


async def test_a_key_loaded_after_the_notice_was_raised_makes_no_attempt(
    rig: Rig,
) -> None:
    """Decided at the raise, not when the write runs or another channel sends."""
    fields: Any = {"notice": "optional", "alert_class": None, "text": "t"}
    rig.signer.loaded = False
    rig.notices.raise_notice(**fields, notice_key="event")
    rig.signer.loaded = True
    rig.notices.raise_notice(**fields, notice_key="event")
    await rig.reporter.drain(5.0)
    assert await attempts(rig.store) == [] and await notices(rig.store) == []


async def test_a_key_lost_before_the_seal_writes_nothing(rig: Rig) -> None:
    rig.notices.raise_notice(notice="optional", alert_class=None, text="t")
    rig.signer.loaded = False
    await rig.reporter.drain(5.0)
    assert await attempts(rig.store) == [] and await notices(rig.store) == []


async def test_one_alert_id_has_one_record(rig: Rig) -> None:
    for _ in range(2):
        await rig.raise_notice(alert_id="b" * 16)
    assert len(await notices(rig.store)) == len(await attempts(rig.store)) == 1


async def test_an_attempt_needs_no_signing_time(rig: Rig) -> None:
    rig.clock.refuse = True
    await rig.raise_notice()
    assert len(await notices(rig.store)) == 1


# ─── the handover ────────────────────────────────────────────────────────────


async def test_nothing_is_published_twice_before_unconfirmed(rig: Rig) -> None:
    await rig.raise_notice()
    assert await rig.publisher.publish_due(rig.client) == 0, "the start window"
    assert await rig.publish() == 1
    rig.time.advance(ACK_WAIT_S * 10)
    assert await rig.publish() == 0
    (row,) = await notices(rig.store)
    assert await rig.store.count_app_notice_publication(row["record_id"]) is False
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == ["unconfirmed"]
    assert await rig.publish() == 1
    first, second = rig.payloads()
    assert first["auth"]["signed_at_ms"] < second["auth"]["signed_at_ms"]
    del first["auth"], second["auth"]
    assert first == second


async def test_silence_is_recorded_at_the_wait_and_once(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.publish()
    rig.time.advance(ACK_WAIT_S - 1)
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == []
    rig.time.advance(1)
    for _ in range(3):
        await rig.publisher.record_silence()
        rig.time.advance(ACK_WAIT_S)
    (seen,) = await rows(rig.store, "SELECT outcome, detail FROM alert_observations")
    assert seen == {"outcome": "unconfirmed", "detail": "timeout_after_submit"}


async def test_republications_back_off(rig: Rig) -> None:
    assert [retry_delay_s(n) for n in (1, 2, 3, 4, 5, 6, 400)] == [
        60.0,
        120.0,
        240.0,
        480.0,
        RETRY_MAX_S,
        RETRY_MAX_S,
        RETRY_MAX_S,
    ]
    await rig.raise_notice()
    await rig.publish()
    at: list[float] = []
    began = rig.time.mono
    for _ in range(0, 1000, 10):
        rig.time.advance(10)
        await rig.publisher.record_silence()
        if await rig.publish():
            at.append(rig.time.mono - began)
    assert at == [60.0, 180.0, 420.0, 900.0]


async def test_ten_publications_in_ten_seconds_republications_included(
    rig: Rig,
) -> None:
    for _ in range(12):
        await rig.raise_notice()
    assert await rig.publish() == 10
    rig.time.advance(9.9)
    assert await rig.publish() == 0
    rig.time.advance(0.1)
    assert await rig.publish() == 2
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    await rig.raise_notice(alert_id="b" * 16)
    assert await rig.publish() == 10
    assert rig.payloads()[12]["alert_id"] == "b" * 16, "a first publication goes first"
    times = {p["alert_id"] for p in rig.payloads()[13:]}
    assert len(times) == 9, "no waiting notice holds back another"


async def test_past_24_hours_nothing_is_published_or_recorded(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.publish()
    rig.time.advance(HANDOVER_BOUND_MS / 1000 - 1)
    await rig.publisher.record_silence()
    assert await rig.publish() == 1
    rig.time.advance(1)
    assert await rig.publisher.handle_ack(rig.ack("accepted")) == "ignored"
    assert await rig.publish() == 0
    await rig.publisher.record_silence()
    assert await rig.store.open_app_notices() == []
    assert await outcomes(rig.store) == ["unconfirmed"]
    (row,) = await notices(rig.store)
    assert row["record"], "the record outlives its handover"


async def test_the_24_hours_hold_before_the_silence_pass_sees_them(rig: Rig) -> None:
    await rig.raise_notice()
    rig.time.advance(HANDOVER_BOUND_MS / 1000)
    assert await rig.publish() == 0


async def test_an_ended_handover_is_never_published(rig: Rig) -> None:
    """The acknowledgement landed between a pass's read and its publication."""
    await rig.raise_notice()
    await rig.publish()
    await rig.publisher.handle_ack(rig.ack("refused"))
    assert await rig.store.count_app_notice_publication(1) is False


async def test_a_clock_moved_back_moves_the_bound_and_keeps_the_pace(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.publish()
    rig.time.ms -= 30 * 24 * 3600 * 1000
    rig.time.mono += ACK_WAIT_S
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == ["unconfirmed"]
    assert await rig.publish() == 1
    assert await rig.publish() == 0, "back-off runs on the monotonic clock"
    first, second = (p["auth"]["signed_at_ms"] for p in rig.payloads())
    assert first < second, "an envelope time never repeats"


@pytest.mark.parametrize("published", [True, False])
async def test_a_restart_resumes_the_handover(tmp_path: Path, published: bool) -> None:
    async with open_rig(tmp_path) as before:
        await before.raise_notice()
        if published:
            await before.publish()
        sent = before.payloads()
        (sealed,) = await notices(before.store)
    async with open_rig(tmp_path) as after:
        after.time.advance(1)
        await after.store.observe_unobserved_attempts(2**53)
        assert await outcomes(after.store) == [], "a start does not end a handover"
        assert await after.publisher.publish_due(after.client) == 0
        await after.publisher.record_silence()
        assert await outcomes(after.store) == (["unconfirmed"] if published else [])
        assert await after.publish() == 1
        (payload,) = after.payloads()
        assert base64.b64decode(payload["record_b64"]) == sealed["record"]
        if published:
            assert payload["auth"] != sent[0]["auth"]
        assert await after.publisher.handle_ack(after.ack("accepted")) == "accepted"
        assert (await outcomes(after.store))[-1] == "accepted"


async def test_silence_is_recorded_while_the_broker_is_down(rig: Rig) -> None:
    rig.publisher._session = None
    await rig.raise_notice()
    await rig.publisher.record_silence()
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    (seen,) = await rows(rig.store, "SELECT outcome, detail FROM alert_observations")
    assert seen == {"outcome": "unconfirmed", "detail": None}, "nothing was submitted"
    rig.connect()
    assert await rig.publish() == 1, "a first publication may follow it"
    assert await rig.publisher.handle_ack(rig.ack("refused")) == "ignored"
    assert await rig.publisher.handle_ack(rig.ack("accepted")) == "accepted"
    assert await outcomes(rig.store) == ["unconfirmed", "accepted"]


async def test_a_refused_or_failed_publish_waits_like_any_other(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.raise_notice()
    rig.client.rc = 4
    assert await rig.publish() == 1, "the pass ends at the client's refusal"

    def fail(*_a: object, **_k: object) -> object:
        raise OSError("down")

    rig.client.publish = fail  # type: ignore[method-assign]
    with pytest.raises(OSError):
        await rig.publish()
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == ["unconfirmed", "unconfirmed"]


async def test_no_signing_time_publishes_and_counts_nothing(rig: Rig) -> None:
    await rig.raise_notice()
    rig.clock.refuse = True
    assert await rig.publish() == 0
    ((row),) = await rig.store.open_app_notices()
    assert row["publications"] == 0
    rig.clock.refuse = False
    assert await rig.publish() == 1


async def test_a_pass_over_an_older_read_forgets_no_newer_attempt(rig: Rig) -> None:
    """The silence pass's read predates an attempt the other pass published."""
    await rig.raise_notice()
    stale = await rig.store.open_app_notices()
    await rig.raise_notice()
    assert await rig.publish() == 2
    fresh = rig.store.open_app_notices

    async def older() -> list[dict[str, Any]]:
        return stale

    rig.store.open_app_notices = older  # type: ignore[method-assign]
    await rig.publisher.record_silence()
    rig.store.open_app_notices = fresh  # type: ignore[method-assign]
    await rig.publisher.record_silence()
    assert await outcomes(rig.store) == []


# ─── acknowledgements ────────────────────────────────────────────────────────


def _forged(rig: Rig) -> bytes:
    payload = json.loads(rig.ack("accepted"))
    payload["outcome"], payload["reason"] = "refused", "malformed"
    return json.dumps(payload).encode()


@pytest.mark.parametrize(
    ("build", "verdict"),
    [
        (_forged, "refused: unauthenticated (invalid_signature)"),
        (
            lambda rig: rig.ack("accepted", device_id="site-b-edge-01"),
            "refused: unauthenticated (device_mismatch)",
        ),
        (
            lambda rig: rig.ack("accepted", sign_as="alert_delivery_ack"),
            "refused: unauthenticated (invalid_signature)",
        ),
        (
            lambda _rig: b'{"outcome":"accepted"}',
            "refused: unauthenticated (missing_auth)",
        ),
        (lambda _rig: b"{", "refused: malformed_json"),
        (
            lambda rig: rig.ack("accepted").replace(
                b'"v": 1', b'"v": 1, "Outcome": "refused"'
            ),
            "refused: case_variant_member",
        ),
        (lambda rig: rig.ack("accepted", alert_id="z" * 22), "ignored"),
        (lambda rig: rig.ack("accepted", alert_id="short"), "ignored"),
        (lambda rig: rig.ack("accepted", alert_id=7), "ignored"),
        (lambda rig: rig.ack("accepted", reason="store_full"), "ignored"),
        (lambda rig: rig.ack("refused", reason=None), "ignored"),
        (lambda rig: rig.ack("refused", reason=""), "ignored"),
        (lambda rig: rig.ack("accepted", acknowledged_at_ms="now"), "ignored"),
        (lambda rig: rig.ack("accepted", acknowledged_at_ms=None), "ignored"),
        (lambda rig: rig.ack("accepted", acknowledged_at_ms=0), "ignored"),
        (lambda rig: rig.ack("accepted", acknowledged_at_ms=2**53), "ignored"),
        (lambda rig: rig.ack("queued", reason=""), "ignored"),
        (lambda rig: rig.ack("accepted", v=2), "ignored"),
        (lambda rig: rig.ack("accepted", v=True), "ignored"),
        (lambda rig: rig.ack("accepted", v=1.0), "ignored"),
        (lambda rig: rig.ack("accepted", message_type="app_notice"), "ignored"),
    ],
)
async def test_an_acknowledgement_not_the_gateways_for_this_notice_records_nothing(
    rig: Rig, build: Callable[[Rig], bytes], verdict: str
) -> None:
    await rig.raise_notice()
    await rig.publish()
    assert await rig.publisher.handle_ack(build(rig)) == verdict
    assert await outcomes(rig.store) == []
    assert await rig.publisher.handle_ack(rig.ack("accepted")) == "accepted"


async def test_a_stale_or_replayed_acknowledgement_records_nothing(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.publish()
    early = rig.ack("refused")
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    assert await rig.publisher.handle_ack(early) == "ignored", "after unconfirmed"
    replay = await rig.publisher.handle_ack(early)
    assert replay == "refused: unauthenticated (replay_detected)"
    accepted = rig.ack("accepted")
    rig.time.ms += 24 * 3600 * 1000 - 120_000
    stale = await rig.publisher.handle_ack(accepted)
    assert stale == "refused: unauthenticated (stale_timestamp)"
    assert await outcomes(rig.store) == ["unconfirmed"]


async def test_a_replay_refused_at_the_commit_records_nothing(rig: Rig) -> None:
    """Two copies authenticated together: the second fails as it is recorded."""
    await rig.raise_notice()
    await rig.publish()
    ack = rig.ack("accepted")
    claims = await asyncio.gather(
        *(
            rig.auth.authenticate_async(
                json.loads(ack),
                message_type="app_notice_ack",
                expected_device_id=DEVICE,
                now_ms_value=rig.time.ms,
            )
            for _ in range(2)
        )
    )
    await rig.auth.commit_async(claims[0])

    async def authenticated(*_a: object, **_k: object) -> object:
        return claims[1]

    rig.auth.authenticate_async = authenticated  # type: ignore[method-assign]
    verdict = await rig.publisher.handle_ack(ack)
    assert verdict == "refused: unauthenticated (replay_detected)"
    assert await outcomes(rig.store) == []


async def test_a_notice_never_published_has_no_acknowledgement(rig: Rig) -> None:
    await rig.raise_notice(alert_id="b" * 16)
    ack = rig.ack("accepted", alert_id="b" * 16)
    assert await rig.publisher.handle_ack(ack) == "ignored"
    assert await rig.publisher.handle_ack(ack) == "ignored", "no replay state either"
    assert await rig.store.settle_app_notice("b" * 16, accepted=True) is None
    assert await outcomes(rig.store) == []


async def test_a_refusal_ends_the_attempt_under_any_reason(rig: Rig) -> None:
    await rig.raise_notice()
    await rig.publish()
    ack = rig.ack("refused", reason="a_later_versions_reason")
    assert await rig.publisher.handle_ack(ack) == "failed"
    rig.time.advance(3600)
    await rig.publisher.record_silence()
    assert await rig.publish() == 0
    (seen,) = await rows(rig.store, "SELECT outcome, detail FROM alert_observations")
    assert seen == {"outcome": "failed", "detail": "provider_refused"}


async def test_the_network_thread_bounds_size_and_rate(rig: Rig) -> None:
    taken: list[bytes] = []

    async def applied(payload: bytes) -> None:
        taken.append(payload)

    rig.publisher._apply = applied  # type: ignore[method-assign]
    rig.publisher._loop = asyncio.get_running_loop()
    rig.publisher._acks.open()
    maximum = PAYLOAD_MAXIMA[APP_NOTICE_ACK]
    for size in (maximum + 1, maximum):
        rig.publisher._on_message(None, None, SimpleNamespace(payload=b"x" * size))
    await wait_until(lambda: taken, what="the payload at the maximum")
    assert [len(p) for p in taken] == [maximum]
    admitted = 0
    for _ in range(100):
        admitted += rig.publisher._ack_bucket.take()
    assert 20 <= admitted + 1 < 100, "at least the contract's burst, and bounded"
    before = rig.publisher._acks.taken
    rig.publisher._on_message(None, None, SimpleNamespace(payload=b"x"))
    assert rig.publisher._acks.taken == before, "past the rate, dropped unparsed"
    rig.time.mono += 1
    assert [rig.publisher._ack_bucket.take() for _ in range(3)] == [True, True, False]
    await rig.publisher._acks.close()


# ─── apart from every other channel ──────────────────────────────────────────


async def test_a_blocked_or_failing_app_store_changes_no_other_channel(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    provider = _WhatsAppProvider()
    held = asyncio.Event()
    opened = rig.store.open_app_notice

    async def blocked(**kwargs: object) -> bool:
        await held.wait()
        fields: dict[str, Any] = dict(kwargs)
        return await opened(**fields)

    rig.store.open_app_notice = blocked  # type: ignore[method-assign]
    runtime = rig.runtime
    sent = await runtime._send_or_queue_alert(
        channel="whatsapp",
        message="m",
        recipient=CONTACT,
        action_tier="A",
        trigger_name="t",
        original_ts=1,
        received_at_ms=1,
        alert_sender=rig.sender(provider),
    )
    assert sent is True and provider.calls == 1
    (row,) = await rows(rig.store, "SELECT status FROM alert_outbox")
    assert row["status"] == "accepted"
    assert await attempts(rig.store) == []
    held.set()
    await rig.reporter.drain(5.0)
    assert len(await attempts(rig.store)) == 1

    async def broken(**_kw: object) -> bool:
        raise RuntimeError("disk full")

    rig.store.open_app_notice = broken  # type: ignore[method-assign]
    with caplog.at_level(logging.ERROR):
        assert await rig.notify(original_ts=2, alert_sender=rig.sender(provider))
    assert provider.calls == 2
    assert "record was not sealed" in caplog.text

    def refuses(_coroutine: Coroutine[Any, Any, None]) -> object:
        _coroutine.close()
        raise RuntimeError("no loop")

    rig.notices._reporter = SimpleNamespace(spawn=refuses)  # type: ignore[assignment]
    assert await rig.notify(original_ts=3, alert_sender=rig.sender(provider))
    assert provider.calls == 3


@pytest.mark.parametrize("answer", ["accepted", "refused"])
async def test_no_app_outcome_touches_the_outbox(rig: Rig, answer: str) -> None:
    refusing = _WhatsAppProvider("template_not_configured")
    await rig.notify(alert_sender=rig.sender(refusing, sms="provider_status:x"))
    before = await rows(rig.store, "SELECT * FROM alert_outbox")
    assert before[0]["status"] != "accepted"
    await rig.publish()
    await rig.publisher.handle_ack(rig.ack(answer))
    assert await rows(rig.store, "SELECT * FROM alert_outbox") == before


async def test_app_is_recorded_and_not_reported_while_v1_is_signed(rig: Rig) -> None:
    """A `v` 1 record cannot name `app`, so none is queued or signed."""
    await rig.notify()
    await rig.publish()
    await rig.publisher.handle_ack(rig.ack("accepted"))
    signed = await rig.signed_reports()
    assert [(r["v"], r["channel"]) for r in signed] == [(1, "whatsapp")]
    assert await outcomes(rig.store) == ["accepted"]
    held = await rows(
        rig.store,
        "SELECT queued FROM alert_observations JOIN alert_attempts USING (attempt_seq)"
        " WHERE channel = 'app'",
    )
    assert held == [{"queued": 1}]


async def test_a_release_whose_floor_takes_v3_reports_app(rig: Rig) -> None:
    await rig.raise_notice(alert_id="b" * 16)  # made while `v` 1 was signed
    await rig.publish()
    rig.sign_at(3)
    rig.clock._last = START_MS + 5000  # the signing clock runs ahead of the wall
    await rig.notify()
    (made,) = [a for a in await attempts(rig.store) if a["alert_id"] != "b" * 16]
    await rig.publisher.record_silence()
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    await rig.publish()
    for payload in rig.payloads():
        ack = rig.ack("accepted", alert_id=payload["alert_id"])
        await rig.publisher.handle_ack(ack)
    assert await outcomes(rig.store) == ["unconfirmed", "accepted"] * 2
    signed = await rig.signed_reports()
    assert {r["v"] for r in signed} == {3}, "every record, whatever its channel"
    app = [r for r in signed if r["channel"] == "app"]
    assert [(r["observation_seq"], r["outcome"], r["detail"]) for r in app] == [
        (1, "unconfirmed", None),
        (2, "accepted", None),
    ]
    assert {r["alert_id"] for r in app} == {made["report_alert_id"]}, "not the earlier"
    assert app[0]["attempted_at_ms"] > START_MS + 5000, "the signing clock's"
    assert await counters(rig.store) == {}


async def test_a_class_withheld_on_app_is_tallied_once_at_v3(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.runtime import _alerts

    monkeypatch.setattr(
        _alerts, "alert_class_for_trigger", lambda *_a, **_k: "grid_power_restored"
    )
    rig.sign_at(3)
    rig.runtime._dispatcher = _dispatcher(
        _policy(app_notices=True, alerts={"grid_power_restored": False})
    )
    for channel in ("whatsapp", "sms"):
        assert await rig.notify(channel=channel, notice_key="k") == "suppressed"
    rig.switch = False
    assert await rig.notify(channel="sms", notice_key="off") == "suppressed"
    signed = await rig.signed_reports()
    assert {(r["v"], r["channel"], r["reason"], r["count"]) for r in signed} == {
        (3, "whatsapp", "disabled", 1),
        (3, "sms", "disabled", 2),
        (3, "app", "disabled", 1),
    }
    rig.reporter.withheld(channel="app", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    assert await counters(rig.store) == {"unreported_withholdings": 1}


async def test_an_app_attempt_with_no_signing_time_is_counted_at_v3(rig: Rig) -> None:
    rig.sign_at(3)
    rig.clock.refuse = True
    await rig.raise_notice()
    assert await counters(rig.store) == {"unreported_attempts": 1}
    rig.clock.refuse = False
    await rig.publish()
    assert await rig.publisher.handle_ack(rig.ack("accepted")) == "accepted"
    assert await rig.signed_reports() == []


@pytest.mark.parametrize(("version", "queued"), [(1, 3), (3, 1)])
async def test_the_places_kept_for_tallies_grow_with_app(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, version: int, queued: int
) -> None:
    from ori.state import _alert_reports

    assert _alert_reports.TALLY_RESERVE + _alert_reports.APP_TALLY_RESERVE == 104
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 105 if queued == 1 else 87)
    rig.sign_at(version)
    for at in range(4):
        await rig.notify(original_ts=at + 1)
    assert len(await rows(rig.store, "SELECT * FROM alert_report_queue")) == queued


@pytest.mark.parametrize(
    ("first", "floor", "version"),
    [
        (None, "v1.0.0", 1),
        ("v1.1.0", None, 1),
        ("v1.1.0", "v1.0.0", 1),
        ("v1.1.0", "v1.0.9", 1),
        ("v1.1.0", "v1.1.0", 3),
        ("v1.9.0", "v1.10.0", 3),
        ("v1.1.0", "v2.0.0", 3),
    ],
)
def test_v3_is_signed_only_where_the_named_floor_takes_it(
    monkeypatch: pytest.MonkeyPatch, first: str | None, floor: str | None, version: int
) -> None:
    monkeypatch.setattr(alert_delivery_publisher, "V3_GATEWAY_RELEASE", first)
    assert report_version(floor) == version


def test_this_release_signs_at_v1() -> None:
    """The floor it names, v1.0.0, does not take a `v` 3 record."""
    assert report_version(GATEWAY_FLOOR_RELEASE) == 1


async def test_app_outcomes_take_no_place_in_a_full_report_queue(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.state import _alert_reports

    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 1)
    monkeypatch.setattr(_alert_reports, "TALLY_RESERVE", 0)
    await rig.notify()
    queue = "SELECT * FROM alert_report_queue"
    before = await rows(rig.store, queue)
    assert len(before) == 1
    for answer in ("accepted", "refused", None):
        await rig.raise_notice()
        rig.time.advance(ACK_WAIT_S)
        await rig.publish()
        if answer:
            await rig.publisher.handle_ack(rig.ack(answer))
    rig.time.advance(ACK_WAIT_S)
    await rig.publisher.record_silence()
    while await rig.store.queue_alert_observations(rig.reporter.key_identity()):
        pass
    assert await rows(rig.store, queue) == before
    assert await counters(rig.store) == {}


# ─── the service ─────────────────────────────────────────────────────────────


class _Session(Client):
    """A client that connects, is granted its subscription, and can refuse."""

    def __init__(self, up: bool) -> None:
        super().__init__()
        self.up = up
        self.subscribed: list[str] = []
        self.on_connect: Any = None
        self.on_subscribe: Any = None
        self.on_message: Any = None

    def connect(self, *_a: object) -> int:
        if not self.up:
            raise ConnectionRefusedError("broker down")
        return 0

    def loop_start(self) -> None:
        self.on_connect(self, None, None, 0)

    def subscribe(self, topic: str, qos: int) -> tuple[int, int]:
        self.subscribed.append(topic)
        self.on_subscribe(self, None, 1, [qos])
        return (0, 1)


@pytest.mark.parametrize("up", [True, False])
async def test_the_tasks_serve_until_shutdown(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, up: bool
) -> None:
    session = _Session(up)
    publisher = rig.new_publisher()
    publisher._session = None
    publisher._client_factory = lambda **_kw: session
    publisher._ready_at = 0.0
    monkeypatch.setattr(publisher_module, "ACK_WAIT_S", 0.0 if not up else 1e9)
    monkeypatch.setattr(publisher_module, "POLL_S", 0.01)
    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(publisher.serve_until(stop)),
        asyncio.create_task(publisher.record_silence_until(stop)),
    ]
    await rig.raise_notice()
    if up:
        await wait_until(lambda: session.published, what="the publication")
        assert session.subscribed == [f"ori/{DEVICE}/runtime/app-notice/ack"]
        rig.client = session
        session.on_message(session, None, SimpleNamespace(payload=rig.ack("accepted")))

    async def recorded() -> bool:
        return bool(await outcomes(rig.store))

    await wait_until(recorded, what="the outcome")
    assert await outcomes(rig.store) == (["accepted"] if up else ["unconfirmed"])
    stop.set()
    await asyncio.wait_for(asyncio.gather(*tasks), 5)
    assert publisher._acks.taken == 0


async def test_a_failed_silence_pass_does_not_end_the_task(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(publisher_module, "POLL_S", 0.001)
    calls = 0
    stop = asyncio.Event()

    async def broken() -> list[dict[str, Any]]:
        nonlocal calls
        calls += 1
        if calls == 3:
            stop.set()
        raise RuntimeError("store")

    rig.store.open_app_notices = broken  # type: ignore[method-assign]
    await asyncio.wait_for(rig.publisher.record_silence_until(stop), 5)
    assert calls == 3


def test_the_receipt_type_is_never_built_from_app() -> None:
    """`app` is no outbound channel of the failover sender."""
    import inspect

    from ori.actions import alert_failover

    assert "app" not in inspect.signature(AlertSendReceipt).parameters
    source = inspect.getsource(alert_failover)
    assert '"app"' not in source and "app_notice" not in source
    assert NoticeKind.TIER_D.value == "tier_d"


# ─── the runtime's wiring ────────────────────────────────────────────────────


async def test_the_runtime_starts_both_tasks_it_built(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    served: list[tuple[str, asyncio.Event]] = []

    class _Built:
        async def serve_until(self, event: asyncio.Event) -> None:
            served.append(("publish", event))

        async def record_silence_until(self, event: asyncio.Event) -> None:
            served.append(("silence", event))

    for builder in (
        "build_runtime_node_heartbeat_publisher",
        "build_runtime_posture_publisher",
        "build_alert_delivery_publisher",
    ):
        patch_runtime(monkeypatch, builder, lambda *_a: None)
    runtime: Any = OriRuntime(config_path="ori.yaml")

    async def no_operator(*_a: object) -> None:
        return None

    runtime._start_firmware_mqtt_operator_if_enabled = no_operator
    context = SimpleNamespace(
        config=object(),
        gateway_envelope_state=None,
        evidence_attestor=None,
        app_notice_publisher=_Built(),
    )
    await runtime._stage_operator_services(context)
    await asyncio.gather(*runtime._background_tasks)
    stop = runtime._shutdown_event
    assert served == [("publish", stop), ("silence", stop)]


async def test_the_reasoning_stage_gives_the_channel_the_dispatchers_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_TEST_SECRET", "gateway-shared-secret")
    given: dict[str, Any] = {}

    def build(*_args: object, **wiring: object) -> None:
        given.update(wiring)

    patch_runtime(monkeypatch, "build_app_notices", build)
    path = tmp_path / "ori.yaml"
    path.write_text(
        "device: {id: d, name: D, location: L}\n"
        "sensors: []\nskills: []\nreasoning: {default_tier: rule}\n"
        'gateway: {enabled: false, broker_url: "mqtt://10.0.0.9:1883"}\n'
        f'actions: {{primary_alert_channel: sms, operator_contact: "{CONTACT}",'
        ' sms: {AT_SENDER_ID: "+2348030000001", gsm_modem: {sim_pin: "87654321"}}}\n'
        "security: {remote_commands: {allowed_senders: {sms: ['08031234567']}}}\n",
        encoding="utf-8",
    )
    runtime: Any = OriRuntime(config_path=str(path))
    runtime._operator_contact = CONTACT
    context = StartupContext()
    context.config = Config.load(str(path))
    context.dispatcher = _dispatcher(None)
    await runtime._stage_reasoning(context)
    assert given["switch_on"]() is False
    context.dispatcher.update_policy(_policy(app_notices=True))
    assert given["switch_on"]() is True
    assert {CONTACT, "+2348030000001", "08031234567"} <= set(given["contacts"]())
    assert {"gateway-shared-secret", "87654321", "10.0.0.9"} <= set(
        given["secrets_held"]
    )


async def test_the_channel_is_built_only_where_notices_are_reported(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_TEST_GATEWAY_AUTH", SECRET)
    config: Any = SimpleNamespace(
        device=SimpleNamespace(id=DEVICE, deployment_profile="development"),
        gateway=SimpleNamespace(
            enabled=True,
            broker_url="mqtt://127.0.0.1:1883",
            auth={"enabled": True, "shared_secret_env": "ORI_TEST_GATEWAY_AUTH"},
            tls={},
        ),
        security={},
    )
    auth = GatewayMessageAuthConfig(shared_secret=SECRET)
    state: Any = SimpleNamespace(
        replay_cache=cache_for(auth), signing_clock=rig.clock, config=auth
    )
    signer: Any = SimpleNamespace(sign_app_notice_record=rig.seal)

    def build(
        state: GatewayEnvelopeState | None, reporter: AlertReporter | None
    ) -> tuple[AppNotices, AppNoticePublisher] | None:
        return build_app_notices(
            config,
            rig.store,
            state,
            signer,
            reporter,
            switch_on=dispatcher.permits_app_notices,
            contacts=lambda: (CONTACT,),
            secrets_held=("gateway-secret",),
        )

    dispatcher = _dispatcher(None)
    assert build(None, rig.reporter) is None
    assert build(state, None) is None
    built = build(state, rig.reporter)
    assert built is not None
    rig.notices, rig.publisher = built
    rig.runtime._app_notices = rig.notices
    rig.connect()
    await rig.notify(original_ts=2)
    assert await notices(rig.store) == [], "no policy, no notice"
    dispatcher.update_policy(_policy(app_notices=True))
    await rig.notify(message=f"Reply to {CONTACT}")
    dispatcher.update_policy(None)
    rig.publisher._ready_at, rig.publisher._now = 0.0, lambda: rig.time.ms
    assert await rig.publisher.publish_due(rig.client) == 0
    assert rig.client.published == [], "nor a publication"
    dispatcher.update_policy(_policy(app_notices=True))
    assert await rig.publisher.publish_due(rig.client) == 1
    rows_open = await rig.store.open_app_notices()
    assert len(rows_open) == 1
    (row,) = await notices(rig.store)
    text = json.loads(row["record"])["body"]["text"]
    assert text == "Ori raised an alert." + HELD
