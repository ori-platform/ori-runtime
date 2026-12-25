# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""alert-delivery/v1's producer, driven through the runtime's notice path.

Every test sends a notice through `OriRuntime` and the real channel adapters,
or acknowledges through the publisher's own handler, against a real store,
and reads what the report says: signed bytes, queue state and loss counts.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import itertools
import json
import random
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.actions.alert_delivery import (
    AlertDeliveryReceipt,
    AlertIntent,
    AlertSendReceipt,
    build_outbound_alert,
)
from ori.actions.alert_failover import AlertFailoverSender
from ori.actions.sms import SMSAction
from ori.actions.whatsapp import InboundWhatsAppMessage, WhatsAppAction
from ori.gateway.alert_delivery_publisher import (
    AlertDeliveryPublisher,
    AlertReportSigning,
    record_digest,
)
from ori.runtime import OriRuntime, _alert_reporting
from ori.runtime._alert_reporting import AlertReporter
from ori.runtime._alert_text import build_alert_id
from ori.security.alert_delivery_record import (
    SIGNING_DOMAIN,
    build_record,
    previous_month,
    report_month,
)
from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
)
from ori.security.signing_clock import SigningClockUnavailableError
from ori.skills.loader import SkillLoader
from ori.state import _alert_reports
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.gateway_auth_helpers import cache_for
from tests.waiting import wait_until

DEVICE = "site-a-edge-01"
CONTACT = "+2348000000000"
KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"ori test key").digest())
RAW = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
TEMPLATES = {intent.value: "HX" + "a" * 32 for intent in AlertIntent}


class _Signer:
    """The attestor's two report-key methods, over a test key."""

    def __init__(self) -> None:
        self.loaded = True

    def posture_public_key(self) -> bytes | None:
        return RAW if self.loaded else None

    def sign_alert_delivery_record(
        self, members: Mapping[str, object], version: int = 1
    ) -> bytes | None:
        if not self.loaded:
            return None
        return build_record(members, public_key=RAW, sign=KEY.sign, version=version)


class _Clock:
    """A signing clock: strictly increasing, refusable."""

    def __init__(self) -> None:
        self._values = itertools.count(1_787_000_000_000)
        self.refuse = False

    def issue(self) -> int:
        if self.refuse:
            raise SigningClockUnavailableError("test")
        return next(self._values)


class _WhatsAppProvider:
    def __init__(self, answer: Any = "accept", delay_s: float = 0.0) -> None:
        self.answer = answer
        self.delay_s = delay_s
        self.calls = 0

    async def send_template(
        self, to: str, template_id: str, variables: tuple[str, ...]
    ) -> AlertSendReceipt:
        self.calls += 1
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        if self.answer == "raise":
            raise RuntimeError("provider down")
        if self.answer == "accept":
            return AlertSendReceipt(
                accepted=True,
                channel="whatsapp",
                provider_message_id=f"SM{self.calls:032d}",
                provider_status="queued",
                accepted_at_ms=1,
            )
        return AlertSendReceipt.refused(channel="whatsapp", error=str(self.answer))

    async def send_session_reply(self, to: str, message: str) -> AlertSendReceipt:
        raise AssertionError("no session reply is sent")

    async def get_incoming(
        self, from_number: str, since_ms: int
    ) -> list[InboundWhatsAppMessage]:
        return []

    async def get_delivery_receipt(
        self, provider_message_id: str
    ) -> AlertDeliveryReceipt | None:
        return None


def _sms(answer: str) -> SMSAction:
    sms = SMSAction()
    sms._resolve_transport_order = lambda: ["ip"]  # type: ignore[method-assign]

    async def submit_ip(message: str, to_number: str) -> AlertSendReceipt:
        if answer == "accept":
            return AlertSendReceipt.accepted_without_provider_receipt(channel="sms")
        return AlertSendReceipt.refused(channel="sms", error=answer)

    sms._submit_ip = submit_ip  # type: ignore[method-assign]
    return sms


class _Rig:
    def __init__(self, store: StateStore, observation_bound_s: float = 60.0) -> None:
        self.store = store
        self.clock = _Clock()
        self.signer = _Signer()
        self.signing = AlertReportSigning(
            store, device_id=DEVICE, signer=self.signer, issue_time=self.clock.issue
        )
        self.reporter = AlertReporter(
            store,
            issue_time=self.clock.issue,
            key_identity=self.signing.key_identity,
            observation_bound_s=observation_bound_s,
        )
        self.runtime = OriRuntime(config_path="ori.yaml")
        self.runtime._state_store = store
        self.runtime._operator_contact = CONTACT
        self.runtime._alert_reporter = self.reporter
        self.runtime._primary_alert_channel = "whatsapp"

    def sender(
        self, whatsapp: _WhatsAppProvider, sms: str = "accept"
    ) -> AlertFailoverSender:
        return AlertFailoverSender(
            primary_channel="whatsapp",
            sms_sender=_sms(sms),
            whatsapp_sender=WhatsAppAction(provider=whatsapp, templates=TEMPLATES),
        )

    async def notify(
        self,
        sender: AlertFailoverSender,
        trigger: str = "t",
        notice_kind: str = "optional",
    ) -> Any:
        result = await self.runtime._send_or_queue_alert(
            channel="whatsapp",
            message=f"{trigger} fired",
            recipient=CONTACT,
            action_tier="A",
            trigger_name=trigger,
            original_ts=1,
            received_at_ms=1,
            alert_sender=sender,
            notice_kind=notice_kind,
        )
        await self.reporter.drain(5.0)
        return result

    async def records(self) -> list[dict[str, Any]]:
        """Sign what is queued; every queued record, parsed, oldest first."""
        await self.signing.sign_pending()
        rows = await self.store.signed_alert_reports(4096)
        return [json.loads(bytes(row["record"])) for row in rows]


@pytest.fixture
async def rig(tmp_path: Path):
    store = StateStore(str(tmp_path / "ori.db"))
    await store.open()
    yield _Rig(store)
    await store.close()


def _verifies(record: dict[str, Any]) -> bool:
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    body = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
    try:
        KEY.public_key().verify(
            base64.b64decode(record["signature"]), SIGNING_DOMAIN + body
        )
    except Exception:
        return False
    return True


async def _outbox(store: StateStore) -> list[dict[str, Any]]:
    def read(conn: Any) -> list[dict[str, Any]]:
        return [dict(r) for r in conn.execute("SELECT * FROM alert_outbox")]

    return await store._run_read(read)


# ─── submission observations ─────────────────────────────────────────────────


async def test_an_accepted_notice_is_one_signed_observation_under_an_opaque_id(rig):
    assert await rig.notify(rig.sender(_WhatsAppProvider())) is True
    (record,) = await rig.records()
    (row,) = await _outbox(rig.store)
    assert _verifies(record)
    assert record["alert_id"] == row["report_alert_id"] != row["alert_id"]
    assert CONTACT not in json.dumps(record)
    assert (
        record["kind"],
        record["notice"],
        record["class"],
        record["channel"],
        record["attempt_seq"],
        record["observation_seq"],
        record["prior_outcome"],
        record["outcome"],
        record["detail"],
    ) == ("submission", "optional", None, "whatsapp", 1, 1, None, "accepted", None)


async def test_a_failover_is_two_attempts_of_one_notice(rig):
    assert await rig.notify(rig.sender(_WhatsAppProvider("raise"))) is True
    first, second = await rig.records()
    assert first["alert_id"] == second["alert_id"]
    assert first["delivery_attempt_id"] != second["delivery_attempt_id"]
    assert (first["attempt_seq"], first["channel"], first["outcome"]) == (
        1,
        "whatsapp",
        "unconfirmed",
    )
    assert (second["attempt_seq"], second["channel"], second["outcome"]) == (
        2,
        "sms",
        "accepted",
    )


@pytest.mark.parametrize(
    ("answer", "outcome", "detail"),
    [
        ("template_not_configured", "failed", "not_submitted"),
        ("credentials_not_configured", "failed", "not_submitted"),
        ("provider_submission_failed", "unconfirmed", None),
        ("raise", "unconfirmed", None),
    ],
)
async def test_each_refusal_is_observed_as_what_it_shows(rig, answer, outcome, detail):
    await rig.notify(rig.sender(_WhatsAppProvider(answer), sms="provider_status:x"))
    whatsapp, sms = await rig.records()
    assert (whatsapp["outcome"], whatsapp["detail"]) == (outcome, detail)
    assert (sms["outcome"], sms["detail"]) == ("failed", "provider_refused")


async def test_a_missing_template_is_never_called(rig):
    provider = _WhatsAppProvider()
    sender = AlertFailoverSender(
        primary_channel="whatsapp",
        sms_sender=None,
        whatsapp_sender=WhatsAppAction(provider=provider, templates={}),
    )
    await rig.notify(sender)
    (record,) = await rig.records()
    assert provider.calls == 0
    assert (record["outcome"], record["detail"]) == ("failed", "not_submitted")


async def test_a_safety_notice_is_reported_mandatory_with_no_class(rig):
    await rig.runtime._send_or_queue_safety_alert(
        message="protection lost",
        trigger_name="safety_profile_inactive",
        alert_sender=rig.sender(_WhatsAppProvider()),
    )
    await rig.reporter.drain(5.0)
    (record,) = await rig.records()
    assert (record["notice"], record["class"]) == ("protection_degraded", None)


async def test_the_startup_notice_is_not_reported(rig):
    await rig.runtime._send_or_queue_alert(
        channel="whatsapp",
        message="started",
        recipient=CONTACT,
        action_tier="A",
        trigger_name="runtime_setup_complete",
        original_ts=1,
        received_at_ms=1,
        alert_sender=rig.sender(_WhatsAppProvider()),
        outbound_alert=__import__(
            "ori.actions.alert_delivery", fromlist=["build_outbound_alert"]
        ).build_outbound_alert(
            intent=AlertIntent.STARTUP, sms_body="started", template_variables=(1, 2, 3)
        ),
    )
    await rig.reporter.drain(5.0)
    assert await rig.records() == []


async def test_a_call_past_its_bound_is_unconfirmed_then_resolved(tmp_path):
    store = StateStore(str(tmp_path / "ori.db"))
    await store.open()
    try:
        rig = _Rig(store, observation_bound_s=0.05)
        await rig.notify(rig.sender(_WhatsAppProvider(delay_s=0.3)))
        first, second = await rig.records()
        assert (first["observation_seq"], first["outcome"], first["detail"]) == (
            1,
            "unconfirmed",
            "timeout_after_submit",
        )
        assert (second["observation_seq"], second["prior_outcome"]) == (
            2,
            "unconfirmed",
        )
        assert second["outcome"] == "accepted"
        assert first["delivery_attempt_id"] == second["delivery_attempt_id"]
    finally:
        await store.close()


async def test_a_later_provider_failure_is_the_accepted_attempts_next_observation(rig):
    sender = rig.sender(_WhatsAppProvider())
    await rig.notify(sender)

    async def receipt(*, channel: str, provider_message_id: str) -> Any:
        return AlertDeliveryReceipt(
            provider_message_id=provider_message_id,
            provider_status="undelivered",
            observed_at_ms=2,
            terminal_failure=True,
        )

    sender.get_delivery_receipt = receipt  # type: ignore[method-assign]
    await rig.runtime._reconcile_alert_delivery_receipts(sender)
    await rig.reporter.drain(5.0)
    accepted, failed = await rig.records()
    assert accepted["outcome"] == "accepted"
    assert (
        failed["observation_seq"],
        failed["prior_outcome"],
        failed["outcome"],
        failed["detail"],
    ) == (2, "accepted", "failed", "provider_reported_failure")


# ─── reporting never gates a notice ──────────────────────────────────────────


async def test_a_failed_attempt_write_changes_nothing_about_the_notice(rig):
    async def broken(**_kwargs: Any) -> int:
        raise OSError("disk full")

    rig.store.record_alert_attempt = broken  # type: ignore[method-assign]
    assert await rig.notify(rig.sender(_WhatsAppProvider())) is True
    (row,) = await _outbox(rig.store)
    assert row["status"] == "accepted"
    assert await rig.records() == []
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_ATTEMPTS] == 1


async def test_no_signing_clock_leaves_the_attempt_unreported_and_the_notice_sent(rig):
    rig.clock.refuse = True
    provider = _WhatsAppProvider()
    assert await rig.notify(rig.sender(provider)) is True
    assert provider.calls == 1
    rig.clock.refuse = False
    assert await rig.records() == []
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_ATTEMPTS] == 1


async def test_a_mandatory_notice_never_waits_for_its_attempt_write(rig, monkeypatch):
    monkeypatch.setattr(_alert_reporting, "OPTIONAL_DURABLE_WAIT_S", 30.0)
    gate = asyncio.Event()
    real = rig.store.record_alert_attempt

    async def slow(**kwargs: Any) -> int:
        await gate.wait()
        return await real(**kwargs)

    rig.store.record_alert_attempt = slow  # type: ignore[method-assign]
    provider = _WhatsAppProvider()
    send = asyncio.ensure_future(
        rig.runtime._send_or_queue_safety_alert(
            message="protection lost",
            trigger_name="safety_profile_inactive",
            alert_sender=rig.sender(provider),
        )
    )
    assert await asyncio.wait_for(send, 2.0) is True
    assert provider.calls == 1
    gate.set()
    await rig.reporter.drain(5.0)
    (record,) = await rig.records()
    assert record["outcome"] == "accepted"


async def test_an_optional_notice_waits_its_bound_for_its_attempt_write(
    rig, monkeypatch
):
    monkeypatch.setattr(_alert_reporting, "OPTIONAL_DURABLE_WAIT_S", 30.0)
    gate = asyncio.Event()
    real = rig.store.record_alert_attempt

    async def slow(**kwargs: Any) -> int:
        await gate.wait()
        return await real(**kwargs)

    rig.store.record_alert_attempt = slow  # type: ignore[method-assign]
    provider = _WhatsAppProvider()
    send = asyncio.ensure_future(rig.notify(rig.sender(provider)))
    await asyncio.sleep(0.2)
    assert provider.calls == 0
    gate.set()
    assert await asyncio.wait_for(send, 5.0) is True
    assert provider.calls == 1


async def test_a_notice_of_another_kind_is_another_row(rig) -> None:
    """The same event and text: a mandatory notice is never held as another's."""
    kinds = ("optional", "tier_d", "protection_degraded")
    for _ in range(2):
        for kind in kinds:
            assert await rig.notify(rig.sender(_WhatsAppProvider()), notice_kind=kind)
    assert [row["notice_kind"] for row in await _outbox(rig.store)] == list(kinds)


def test_an_optional_notice_keeps_the_identity_earlier_releases_gave_it() -> None:
    """So one queued before an upgrade is still held once."""
    alert = build_outbound_alert(
        intent=AlertIntent.TIER_A_ALERT,
        sms_body="m",
        template_variables=("t", "site", "now"),
    )
    named = {
        kind: build_alert_id(
            channel="sms",
            recipient=CONTACT,
            alert=alert,
            action_tier="A",
            trigger_name="t",
            original_ts=1,
            notice_kind=kind,
        )
        for kind in ("optional", "tier_d", "protection_degraded")
    }
    assert named["optional"] == (
        "638517e1a4b914f6830a826d3ffec63cd37cd40cea3f5a45066c9699a8091c91"
    )
    assert len(set(named.values())) == 3


@pytest.mark.parametrize(
    ("kind", "proposals", "held_once"),
    [
        ("protection_degraded", ("P1", "P1"), True),
        ("protection_degraded", ("P1", "P2"), False),
        # Without a proposal, and for any other kind, the text and time decide.
        ("protection_degraded", ("", ""), False),
        ("optional", ("P1", "P1"), False),
        ("tier_d", ("P1", "P1"), False),
    ],
)
def test_a_proposal_holds_one_protection_degraded_notice(
    kind: str, proposals: tuple[str, str], held_once: bool
) -> None:
    live, resumed = (
        build_alert_id(
            channel=channel,
            recipient=CONTACT,
            alert=build_outbound_alert(
                intent=AlertIntent.TIER_A_ALERT,
                sms_body=text,
                template_variables=("t", "site", "now"),
            ),
            action_tier="A",
            trigger_name="t",
            original_ts=at,
            notice_kind=kind,
            proposal_id=proposal,
        )
        for channel, text, at, proposal in (
            ("whatsapp", "live", 1, proposals[0]),
            ("sms", "resumed", 2, proposals[1]),
        )
    )
    assert (live == resumed) is held_once


async def test_no_report_key_signs_nothing_until_one_loads(rig):
    rig.signer.loaded = False
    await rig.notify(rig.sender(_WhatsAppProvider()))
    assert await rig.records() == []
    rig.signer.loaded = True
    (record,) = await rig.records()
    assert record["key_identity"] == rig.signing.key_identity()


async def test_an_attempt_of_another_key_is_never_signed_under_this_one(rig):
    await rig.notify(rig.sender(_WhatsAppProvider()))

    def rebind(conn: Any) -> None:
        conn.execute(
            "UPDATE alert_attempts SET key_identity = 'sha256:' || ?", ("0" * 64,)
        )
        conn.commit()

    await rig.store._run_write(lambda: rebind(rig.store._conn))
    assert await rig.records() == []
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_OBSERVATIONS] == 1


async def _one_attempt(store: StateStore) -> str:
    attempt_id = secrets.token_hex(16)
    await store.record_alert_attempt(
        delivery_attempt_id=attempt_id,
        alert_id="row",
        report_alert_id="d" * 32,
        notice="optional",
        alert_class=None,
        channel="sms",
        attempted_at_ms=5,
        key_identity=None,
    )
    return attempt_id


@pytest.mark.parametrize(
    ("steps", "refused"),
    [
        ([("accepted", None)], ("accepted", None)),
        ([("failed", None)], ("failed", None)),
        ([], ("failed", "provider_reported_failure")),
        ([], ("accepted", "provider_refused")),
        ([], ("unconfirmed", "not_submitted")),
        ([("unconfirmed", None)], ("failed", "provider_reported_failure")),
        ([("accepted", None)], ("failed", "provider_refused")),
        ([("unconfirmed", None)], ("unconfirmed", None)),
    ],
)
async def test_the_store_refuses_an_observation_v1_would_refuse(rig, steps, refused):
    attempt_id = await _one_attempt(rig.store)
    for outcome, detail in steps:
        assert await rig.store.record_alert_observation(
            attempt_id, outcome=outcome, detail=detail
        )
    outcome, detail = refused
    assert not await rig.store.record_alert_observation(
        attempt_id, outcome=outcome, detail=detail
    )
    assert len(await rig.records()) == len(steps)
    counters = await rig.store.alert_report_counters()
    assert counters.get(_alert_reports.UNREPORTED_OBSERVATIONS, 0) == 0


async def test_a_stop_between_the_writes_is_derived_again_at_start(rig):
    await rig.store.record_alert_attempt(
        delivery_attempt_id="a" * 32,
        alert_id="row",
        report_alert_id="b" * 32,
        notice="tier_d",
        alert_class=None,
        channel="sms",
        attempted_at_ms=5,
        key_identity=None,
    )
    assert await rig.records() == []
    await rig.reporter.start()
    (record,) = await rig.records()
    assert (record["notice"], record["outcome"], record["detail"]) == (
        "tier_d",
        "unconfirmed",
        None,
    )


async def test_derivation_at_start_never_observes_this_process_s_attempt(
    rig, monkeypatch
):
    """Derivation runs beside the notice path, so an attempt made after start
    and still in flight is not one an earlier process left unobserved."""
    await rig.store.record_alert_attempt(
        delivery_attempt_id="a" * 32,
        alert_id="row",
        report_alert_id="b" * 32,
        notice="tier_d",
        alert_class=None,
        channel="sms",
        attempted_at_ms=5,
        key_identity=None,
    )
    release = asyncio.Event()
    observe = rig.store.observe_unobserved_attempts

    async def held(*args: Any) -> int:
        await release.wait()
        return await observe(*args)

    monkeypatch.setattr(rig.store, "observe_unobserved_attempts", held)
    recovery = rig.reporter.start()
    provider = _WhatsAppProvider(delay_s=0.3)
    send = asyncio.create_task(rig.notify(rig.sender(provider)))
    await wait_until(lambda: provider.calls == 1, what="the provider call")
    release.set()
    await recovery
    assert await send is True
    observed = sorted(
        (r["notice"], r["observation_seq"], r["outcome"]) for r in await rig.records()
    )
    assert observed == [("optional", 1, "accepted"), ("tier_d", 1, "unconfirmed")]


async def test_derivation_waits_for_a_signing_clock_not_yet_claimed(rig, monkeypatch):
    """At start the clock may not have claimed its first range: derivation
    waits for it, off the path, instead of skipping what an earlier process
    left."""
    monkeypatch.setattr(_alert_reporting, "CLOCK_RETRY_S", 0.01)
    await rig.store.record_alert_attempt(
        delivery_attempt_id="a" * 32,
        alert_id="row",
        report_alert_id="b" * 32,
        notice="tier_d",
        alert_class=None,
        channel="sms",
        attempted_at_ms=5,
        key_identity=None,
    )
    rig.clock.refuse = True
    recovery = rig.reporter.start()
    await asyncio.sleep(0.05)
    assert not recovery.done()
    rig.clock.refuse = False
    await recovery
    (record,) = await rig.records()
    assert (record["notice"], record["outcome"]) == ("tier_d", "unconfirmed")


async def test_with_a_late_clock_the_first_attempt_bounds_derivation(rig, monkeypatch):
    """When a notice takes the clock's first value, its attempt is this
    process's own, and so is everything stamped after it."""
    monkeypatch.setattr(_alert_reporting, "CLOCK_RETRY_S", 0.2)
    rig.clock.refuse = True
    recovery = rig.reporter.start()
    await asyncio.sleep(0.05)  # derivation has asked and is waiting to ask again
    rig.clock.refuse = False
    provider = _WhatsAppProvider(delay_s=0.6)
    send = asyncio.create_task(rig.notify(rig.sender(provider)))
    await wait_until(lambda: provider.calls == 1, what="the provider call")
    rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await recovery  # while the call is still in flight
    assert not send.done()
    assert await send is True
    observed = [
        (r["observation_seq"], r["outcome"])
        for r in await rig.records()
        if r["kind"] == "submission"
    ]
    assert observed == [(1, "accepted")]


async def test_a_hung_derivation_holds_no_reading_and_is_joined_at_stop(
    tmp_path, monkeypatch
):
    """Through `OriRuntime.start()`: derivation that never returns leaves the
    sensor polled and startup finished, and a stop cancels and joins it."""
    from tests.conftest import _mark_startup_complete
    from tests.package_layout import patch_runtime
    from tests.test_runtime import _stop_and_join
    from tests.test_sensor_source_late import SENSOR_ID, _Source, _start

    hung = asyncio.Event()

    async def never(self: StateStore, before_ms: int) -> int:
        hung.set()
        await asyncio.Event().wait()
        return 0

    monkeypatch.setattr(StateStore, "observe_unobserved_attempts", never)
    made: list[asyncio.Task[None]] = []

    def build(config: Any, store: Any, envelope_state: Any, signer: Any) -> Any:
        reporter = AlertReporter(
            store, issue_time=_Clock().issue, key_identity=lambda: None
        )
        start = reporter.start

        def tracked() -> asyncio.Task[None]:
            made.append(start())
            return made[-1]

        reporter.start = tracked  # type: ignore[method-assign]
        return reporter

    patch_runtime(monkeypatch, "build_alert_reporter", build)
    source = _Source()
    source.up = True
    runtime, start_task = _start(tmp_path, monkeypatch, source)
    complete = _mark_startup_complete(runtime)
    try:
        await wait_until(hung.is_set, what="derivation to start")
        await wait_until(
            lambda: SENSOR_ID in runtime._connected_sensor_ids,
            what="a reading while derivation hangs",
        )
        await asyncio.wait_for(complete.wait(), timeout=10)
        (recovery,) = made
        assert not recovery.done()
    finally:
        await _stop_and_join(runtime, start_task)
    assert made and made[0].cancelled()


# ─── the queue ───────────────────────────────────────────────────────────────


async def _observed(store: StateStore, notice: str, n: int) -> None:
    for _ in range(n):
        seq = await store.record_alert_attempt(
            delivery_attempt_id=secrets.token_hex(16),
            alert_id="row",
            report_alert_id="c" * 32,
            notice=notice,
            alert_class=None,
            channel="sms",
            attempted_at_ms=5,
            key_identity=None,
        )
        assert seq


async def _queued_notices(store: StateStore) -> list[str]:
    def read(conn: Any) -> list[str]:
        return [
            r[0]
            for r in conn.execute(
                "SELECT notice FROM alert_report_queue WHERE kind = 'submission'"
                " ORDER BY id"
            )
        ]

    return await store._run_read(read)


async def test_a_full_queue_drops_optional_observations_first(rig, monkeypatch):
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", _alert_reports.TALLY_RESERVE + 3)
    await _observed(rig.store, "optional", 2)
    await _observed(rig.store, "tier_d", 1)
    await rig.reporter.start()
    assert await _queued_notices(rig.store) == ["optional", "optional", "tier_d"]
    await _observed(rig.store, "protection_degraded", 2)
    await rig.reporter.start()
    assert await _queued_notices(rig.store) == [
        "tier_d",
        "protection_degraded",
        "protection_degraded",
    ]
    await _observed(rig.store, "optional", 1)
    await rig.reporter.start()
    # The new optional observation is itself the oldest optional: dropped.
    assert await _queued_notices(rig.store) == [
        "tier_d",
        "protection_degraded",
        "protection_degraded",
    ]
    await _observed(rig.store, "tier_d", 1)
    await rig.reporter.start()
    assert await _queued_notices(rig.store) == [
        "protection_degraded",
        "protection_degraded",
        "tier_d",
    ]
    counters = await rig.store.alert_report_counters()
    assert counters["dropped_observations:optional"] == 3
    assert counters["dropped_observations:tier_d"] == 1


async def test_a_full_queue_drops_an_earlier_epochs_record_first(rig, monkeypatch):
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", _alert_reports.TALLY_RESERVE + 2)
    await _observed(rig.store, "tier_d", 1)
    await rig.reporter.start()

    def to_earlier_key(conn: Any) -> None:
        conn.execute(
            "UPDATE alert_report_queue SET key_identity = 'sha256:' || ?", ("0" * 64,)
        )
        conn.commit()

    await rig.store._run_write(lambda: to_earlier_key(rig.store._conn))
    await _observed(rig.store, "optional", 2)
    await rig.reporter.start()
    assert await _queued_notices(rig.store) == ["optional", "optional"]
    counters = await rig.store.alert_report_counters()
    assert counters["dropped_observations:tier_d"] == 1


async def test_a_tally_v1_refuses_is_skipped_and_the_rest_signed(rig):
    for channel, alert_class in (
        ("email", None),
        ("sms", "Not-A-Class"),
        ("sms", None),
    ):
        await rig.store.count_withheld_notice(
            key_identity=rig.signing.key_identity() or "",
            channel=channel,
            alert_class=alert_class,
            reason="capped",
            month=report_month(1_787_000_000_000),
        )
    (tally,) = await rig.records()
    assert tally["class"] is None


async def test_a_tally_always_has_room(rig, monkeypatch):
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", _alert_reports.TALLY_RESERVE + 1)
    await _observed(rig.store, "tier_d", 3)
    rig.reporter.withheld(
        channel="sms", alert_class="grid_power_restored", reason="disabled"
    )
    await rig.reporter.drain(5.0)
    await rig.reporter.start()
    kinds = [r["kind"] for r in await rig.records()]
    assert kinds.count("withheld_tally") == 1
    assert kinds.count("submission") == 1


class _RotatingSigner(_Signer):
    """The attestor's report key, replaced at each new epoch."""

    def __init__(self) -> None:
        super().__init__()
        self.key = KEY

    def rotate(self) -> None:
        self.key = Ed25519PrivateKey.generate()

    def posture_public_key(self) -> bytes | None:
        return self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign_alert_delivery_record(
        self, members: Mapping[str, object], version: int = 1
    ) -> bytes | None:
        raw = self.posture_public_key()
        assert raw is not None
        return build_record(members, public_key=raw, sign=self.key.sign)


async def test_a_tally_past_the_bound_displaces_an_earlier_epoch_and_counts_it(
    rig, monkeypatch
):
    """Each epoch's tallies take the reserve without growing the queue past
    its bound: an earlier epoch's records go first, oldest first, counted."""
    monkeypatch.setattr(_alert_reports, "TALLY_RESERVE", 3)
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 5)
    signer = _RotatingSigner()
    rig.signing._signer = signer
    await _observed(rig.store, "optional", 2)
    await rig.reporter.start()
    sizes = []
    for epoch in range(3):
        if epoch:
            signer.rotate()
        key = rig.signing.key_identity() or ""
        for channel, reason in (("sms", "capped"), ("whatsapp", "capped")):
            await rig.store.count_withheld_notice(
                key_identity=key,
                channel=channel,
                alert_class=None,
                reason=reason,
                month=report_month(1_787_000_000_000),
            )
        await rig.store.count_withheld_notice(
            key_identity=key,
            channel="sms",
            alert_class="grid_power_restored",
            reason="disabled",
            month=report_month(1_787_000_000_000),
        )
        await rig.signing.sign_pending()
        sizes.append(len(await rig.store.signed_alert_reports(4096)))
    assert sizes == [5, 5, 5]
    counters = await rig.store.alert_report_counters()
    # Epoch two displaced both observations and one tally; epoch three the
    # first epoch's last two tallies and the second epoch's oldest.
    assert counters["dropped_observations:optional"] == 2
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 4


class _UnloadableSigner(_RotatingSigner):
    def posture_public_key(self) -> bytes | None:
        return super().posture_public_key() if self.loaded else None

    def sign_alert_delivery_record(
        self, members: Mapping[str, object], version: int = 1
    ) -> bytes | None:
        return (
            super().sign_alert_delivery_record(members, version)
            if self.loaded
            else None
        )


async def _queue_size(store: StateStore) -> int:
    def read(conn: Any) -> int:
        return int(
            conn.execute("SELECT COUNT(*) FROM alert_report_queue").fetchone()[0]
        )

    return await store._run_read(read)


async def _tallies(rig: _Rig, key: str, classes: tuple[str, ...]) -> None:
    for alert_class in classes:
        await rig.store.count_withheld_notice(
            key_identity=key,
            channel="sms",
            alert_class=alert_class,
            reason="disabled",
            month=report_month(1_787_000_000_000),
        )


async def _accounted(store: StateStore, retired: int = 0) -> None:
    """Every observation moved into the queue is held, retired, or counted."""

    def read(conn: Any) -> tuple[int, int]:
        moved = conn.execute(
            "SELECT COUNT(*) FROM alert_observations WHERE queued = 1"
        ).fetchone()[0]
        held = conn.execute(
            "SELECT COUNT(*) FROM alert_report_queue WHERE kind = 'submission'"
        ).fetchone()[0]
        return int(moved), int(held)

    moved, held = await store._run_read(read)
    counters = await store.alert_report_counters()
    dropped = sum(n for k, n in counters.items() if k.startswith("dropped_"))
    unreported = counters.get("unreported_observations", 0)
    assert moved == held + retired + dropped + unreported


_CLASSES = ("grid_power_restored", "grid_power_lost", "battery_low")


async def test_retained_epochs_never_take_the_queue_past_its_bound_with_no_key(
    rig, monkeypatch
):
    """Three epochs' signed tallies retained, the key then unavailable, and
    attempts recorded: the queue never passes its bound, and what it drops
    once a key loads is counted."""
    monkeypatch.setattr(_alert_reports, "TALLY_RESERVE", 3)
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 8)
    signer = _UnloadableSigner()
    rig.signing._signer = signer
    for epoch in range(3):
        if epoch:
            signer.rotate()
        await _tallies(rig, rig.signing.key_identity() or "", _CLASSES[:2])
        await rig.signing.sign_pending()
    assert await _queue_size(rig.store) == 6
    signer.loaded = False
    for _ in range(4):
        await _observed(rig.store, "optional", 2)
        await rig.reporter.start()
        await rig.signing.sign_pending()
        assert await _queue_size(rig.store) <= 8
    signer.loaded = True
    await rig.signing.sign_pending()
    assert await _queue_size(rig.store) == 7
    counters = await rig.store.alert_report_counters()
    # The two earlier epochs' four tallies went first; then the oldest optional
    # observations, so that five fit beside this epoch's two tallies.
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 4
    assert counters["dropped_observations:optional"] == 3
    await _accounted(rig.store)


async def test_observations_wait_unqueued_for_a_key_and_all_move_when_it_loads(
    rig, monkeypatch
):
    monkeypatch.setattr(_alert_reports, "QUEUE_BATCH", 2)
    rig.signer.loaded = False
    await _observed(rig.store, "tier_d", 5)
    await rig.reporter.start()
    assert await _queue_size(rig.store) == 0
    rig.signer.loaded = True
    assert len(await rig.records()) == 5


async def test_a_tally_past_its_reserve_never_displaces_a_current_observation(
    rig, monkeypatch
):
    """A tally beyond its reserve with no earlier epoch's record to displace
    is itself dropped and counted; the current observations stay."""
    monkeypatch.setattr(_alert_reports, "TALLY_RESERVE", 2)
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 5)
    await _observed(rig.store, "tier_d", 3)
    await rig.reporter.start()
    await _tallies(rig, rig.signing.key_identity() or "", _CLASSES)
    await rig.signing.sign_pending()
    assert await _queue_size(rig.store) == 5
    assert await _queued_notices(rig.store) == ["tier_d"] * 3
    counters = await rig.store.alert_report_counters()
    assert "dropped_observations:tier_d" not in counters
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 1
    await _accounted(rig.store)


async def test_a_tally_with_nothing_to_displace_is_itself_dropped_and_counted(
    rig, monkeypatch
):
    monkeypatch.setattr(_alert_reports, "TALLY_RESERVE", 1)
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 2)
    await _tallies(rig, rig.signing.key_identity() or "", _CLASSES)
    await rig.signing.sign_pending()
    assert await _queue_size(rig.store) == 2
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 1


@pytest.mark.parametrize("seed", range(8))
async def test_no_sequence_of_writes_takes_the_queue_past_its_bound(
    rig, monkeypatch, seed
):
    """Mixed keys, epochs, tallies, observations and acknowledgements: after
    every operation the queue is within its bound and every observation moved
    into it is still held or counted."""
    monkeypatch.setattr(_alert_reports, "TALLY_RESERVE", 3)
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", 8)
    monkeypatch.setattr(_alert_reports, "QUEUE_BATCH", 3)
    signer = _UnloadableSigner()
    rig.signing._signer = signer
    rng = random.Random(seed)
    await rig.reporter.start()
    retired = 0
    ops = "key", "rotate", "tally", "tally", "tally", "sign", "ack"
    for _ in range(120):
        op = rng.choice(ops + ("observe",) * 3)
        if op == "key":
            signer.loaded = not signer.loaded
        elif op == "rotate":
            signer.rotate()
        elif op == "tally":
            key = rig.signing.key_identity()
            if key is not None:
                await rig.store.count_withheld_notice(
                    key_identity=key,
                    channel=rng.choice(("sms", "whatsapp")),
                    alert_class=rng.choice(_CLASSES),
                    reason="disabled",
                    month=report_month(1_787_000_000_000),
                )
            await rig.signing.sign_pending()
        elif op == "sign":
            await rig.signing.sign_pending()
        elif op == "ack":
            rows = await rig.store.signed_alert_reports(4096)
            if rows:
                row = rng.choice(rows)
                await rig.store.retire_alert_report(row["digest"])
                retired += json.loads(bytes(row["record"]))["kind"] == "submission"
        else:
            await _observed(rig.store, rng.choice(("optional", "tier_d")), 2)
            await rig.store.observe_unobserved_attempts(now_ms())
            await rig.reporter._queue()
        assert await _queue_size(rig.store) <= 8
        await _accounted(rig.store, retired)


async def _mark_reset(store: StateStore) -> None:
    def mark(conn: Any) -> None:
        conn.execute("INSERT INTO alert_report_reset (id) VALUES (1)")
        conn.commit()

    await store._run_write(lambda: mark(store._conn))


async def test_under_a_reset_every_observation_is_unreported_never_dropped(
    rig, monkeypatch
):
    """Three observations, room for two: under a reset all three are
    unreported, whether queued or not, and none is ranked or dropped."""
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", _alert_reports.TALLY_RESERVE + 2)
    await _mark_reset(rig.store)
    await _observed(rig.store, "optional", 3)
    await rig.reporter.start()
    assert await rig.records() == []
    counters = await rig.store.alert_report_counters()
    assert counters == {_alert_reports.UNREPORTED_OBSERVATIONS: 3}
    await _accounted(rig.store)


async def test_a_reset_sweeps_queued_and_unqueued_observations_and_tallies(rig):
    """Observations queued before the signing pass, others not yet queued,
    and a tally: the pass signs nothing and counts each unreported."""
    await _observed(rig.store, "tier_d", 2)
    await rig.reporter.start()
    assert await _queue_size(rig.store) == 2
    await _mark_reset(rig.store)
    rig.signer.loaded = False
    await _observed(rig.store, "tier_d", 1)
    await rig.store.observe_unobserved_attempts(now_ms())
    rig.signer.loaded = True
    await _tallies(rig, rig.signing.key_identity() or "", _CLASSES[:2])
    assert await rig.signing.sign_pending() == 0
    assert await _queue_size(rig.store) == 0
    counters = await rig.store.alert_report_counters()
    assert counters == {
        _alert_reports.UNREPORTED_OBSERVATIONS: 3,
        _alert_reports.UNREPORTED_WITHHOLDINGS: 2,
    }
    await _accounted(rig.store)


async def test_under_a_reset_the_queue_admits_no_tally_and_counts_it(rig):
    """The admission refuses a reset store's tally on its own, whatever
    called it, and counts its increments unreported."""
    key = rig.signing.key_identity() or ""
    month = report_month(1_787_000_000_000)
    await _tallies_in(rig, key, month, 1)
    await rig.store.count_withheld_notice(
        key_identity=key,
        channel="sms",
        alert_class="class_0",
        reason="disabled",
        month=month,
    )
    await _mark_reset(rig.store)
    await rig.store.store_tally_snapshot(
        key_identity=key,
        channel="sms",
        alert_class="class_0",
        reason="disabled",
        month=month,
        count=2,
        record=b"{}",
        digest="sha256:" + "0" * 64,
        signed_at_ms=1,
    )
    assert await _queue_size(rig.store) == 0
    counters = await rig.store.alert_report_counters()
    assert counters == {_alert_reports.UNREPORTED_WITHHOLDINGS: 2}


async def _queued_tallies(store: StateStore) -> list[str]:
    def read(conn: Any) -> list[str]:
        return [
            r[0]
            for r in conn.execute(
                "SELECT identity FROM alert_report_queue WHERE kind = 'withheld_tally'"
            )
        ]

    return await store._run_read(read)


async def _tallies_in(rig: _Rig, key: str, month: str, n: int) -> None:
    for index in range(n):
        await rig.store.count_withheld_notice(
            key_identity=key,
            channel="sms",
            alert_class=f"class_{index}",
            reason="disabled",
            month=month,
        )


async def test_a_signing_pass_signs_only_the_two_months_it_pruned_to(rig, monkeypatch):
    """Both months full, and a later month's withholdings committed between
    the pass's pruning and its selection: the queue never holds more than 84
    current-epoch snapshots, and the later month waits for the pass that
    prunes to it."""
    key = rig.signing.key_identity() or ""
    month = report_month(1_787_000_000_000)
    earlier = previous_month(month)
    year, number = (int(part) for part in month.split("-"))
    later = f"{year + 1}-01" if number == 12 else f"{year}-{number + 1:02d}"

    async def full(at: str) -> None:
        for channel in ("sms", "whatsapp"):
            for index in range(10):
                for reason in ("disabled", "capped"):
                    await rig.store.count_withheld_notice(
                        key_identity=key,
                        channel=channel,
                        alert_class=f"class_{index}",
                        reason=reason,
                        month=at,
                    )
            await rig.store.count_withheld_notice(
                key_identity=key,
                channel=channel,
                alert_class=None,
                reason="capped",
                month=at,
            )

    await full(earlier)
    await full(month)
    real_prune = rig.store.prune_withheld_tallies

    async def prune_then_a_month_turns(keep: tuple[str, str]) -> int:
        pruned = await real_prune(keep)
        await _tallies_in(rig, key, later, 6)
        return pruned

    monkeypatch.setattr(rig.store, "prune_withheld_tallies", prune_then_a_month_turns)
    await rig.signing.sign_pending()
    queued = await _queued_tallies(rig.store)
    assert len(queued) == 84
    assert not [identity for identity in queued if identity.endswith(later)]
    counters = await rig.store.alert_report_counters()
    assert _alert_reports.UNREPORTED_WITHHOLDINGS not in counters


async def test_one_statement_inserts_into_the_report_queue() -> None:
    """Every record enters the queue through the one admission that applies
    its bound."""
    root = Path(__file__).resolve().parents[1] / "ori"
    sites = [
        path
        for path in root.rglob("*.py")
        for line in path.read_text().splitlines()
        if "INTO alert_report_queue" in line
    ]
    assert sites == [root / "state" / "_alert_reports.py"]


# ─── withholding tallies ─────────────────────────────────────────────────────


async def test_a_tally_is_a_coalesced_cumulative_snapshot(rig):
    for _ in range(3):
        rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    (first,) = await rig.records()
    assert (first["kind"], first["count"], first["class"]) == (
        "withheld_tally",
        3,
        None,
    )
    rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    # Within the minute: the earlier snapshot stays the one queued.
    (still,) = await rig.records()
    assert still == first
    for _ in range(60_000):
        rig.clock.issue()
    (later,) = await rig.records()
    assert later["count"] == 4


async def test_an_eleventh_class_in_a_month_overflows(rig):
    for index in range(11):
        rig.reporter.withheld(
            channel="sms", alert_class=f"class_{index}", reason="disabled"
        )
    rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    records = await rig.records()
    assert len(records) == 11
    counters = await rig.store.alert_report_counters()
    assert counters["class_overflow:disabled"] == 1


async def test_a_month_two_back_is_dropped_and_its_unacknowledged_count_kept(rig):
    await rig.store.count_withheld_notice(
        key_identity=rig.signing.key_identity() or "",
        channel="sms",
        alert_class=None,
        reason="capped",
        month="2020-01",
    )
    assert await rig.records() == []
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 1


async def test_a_withholding_with_no_key_is_unreported(rig):
    rig.signer.loaded = False
    rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 1


@pytest.mark.parametrize(
    ("channel", "alert_class", "reason"),
    [
        ("sms", None, "disabled"),
        ("sms", "Not-A-Class", "capped"),
        ("sms", "grid_power_restored", "muted"),
        ("email", None, "capped"),
    ],
)
async def test_a_tally_v1_cannot_carry_is_unreported_and_blocks_none(
    rig, channel, alert_class, reason
):
    rig.reporter.withheld(channel=channel, alert_class=alert_class, reason=reason)
    rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    (tally,) = await rig.records()
    assert (tally["reason"], tally["class"]) == ("capped", None)
    counters = await rig.store.alert_report_counters()
    assert counters[_alert_reports.UNREPORTED_WITHHOLDINGS] == 1


async def test_a_customer_preference_counts_a_disabled_tally(rig, monkeypatch):
    from ori.policy import alert_classes
    from ori.policy.device_policy import DevicePolicy
    from ori.reasoning.action_dispatcher import ActionDispatcher

    monkeypatch.setitem(
        alert_classes.TRIGGER_ALERT_CLASS,
        ("energy-anomaly-detector", "grid_phcn_restored"),
        "grid_power_restored",
    )
    dispatcher = ActionDispatcher()
    dispatcher.update_policy(
        __import__("dataclasses").replace(
            DevicePolicy.unrestricted(), alerts={"grid_power_restored": False}
        )
    )
    rig.runtime._dispatcher = dispatcher
    rig.runtime._loaded_skills = [
        SkillLoader().load_one(
            Path(__file__).resolve().parents[1] / "skills" / "energy-anomaly-detector"
        )
    ]
    provider = _WhatsAppProvider()
    await rig.runtime._send_or_queue_alert(
        channel="sms",
        message="grid back",
        recipient=CONTACT,
        action_tier="A",
        trigger_name="grid_phcn_restored",
        original_ts=1,
        received_at_ms=1,
        alert_sender=rig.sender(provider),
        skill_name="energy-anomaly-detector",
        skill_is_first_party=True,
    )
    await rig.reporter.drain(5.0)
    (tally,) = await rig.records()
    assert provider.calls == 0
    assert (tally["reason"], tally["class"], tally["count"]) == (
        "disabled",
        "grid_power_restored",
        1,
    )


# ─── publication and custody ─────────────────────────────────────────────────


class _Client:
    def __init__(self) -> None:
        self.published: list[tuple[str, bytes, int, bool]] = []

    def publish(self, topic: str, payload: bytes, qos: int, retain: bool) -> Any:
        self.published.append((topic, payload, qos, retain))
        return type("Info", (), {"rc": 0})()


class _Time:
    def __init__(self) -> None:
        self.mono = 1000.0
        self.ms = now_ms()


def _publisher(rig: _Rig, auth: GatewayMessageAuthenticator, t: _Time) -> Any:
    return AlertDeliveryPublisher(
        broker_url="mqtt://127.0.0.1:1883",
        device_id=DEVICE,
        store=rig.store,
        signing=rig.signing,
        message_auth=auth,
        client_factory=lambda **_: None,
        monotonic=lambda: t.mono,
        now=lambda: t.ms,
    )


def _auth() -> GatewayMessageAuthenticator:
    config = GatewayMessageAuthConfig(shared_secret="s")
    return GatewayMessageAuthenticator(config, replay_cache=cache_for(config))


def _ack(
    auth: GatewayMessageAuthenticator, record: bytes, outcome: str, reason: str = ""
) -> bytes:
    payload = {
        "acknowledged_at_ms": 1,
        "device_id": DEVICE,
        "outcome": outcome,
        "reason": reason,
        "record_digest": record_digest(record),
    }
    return json.dumps(auth.sign(payload, message_type="alert_delivery_ack")).encode()


async def test_a_record_is_republished_with_its_bytes_until_queued(rig):
    await rig.notify(rig.sender(_WhatsAppProvider()))
    t, auth, client = _Time(), _auth(), _Client()
    publisher = _publisher(rig, auth, t)
    assert await publisher.publish_due(client) == 0  # the start window
    t.mono += 10
    assert await publisher.publish_due(client) == 1
    topic, record, qos, retain = client.published[0]
    assert (topic, qos, retain) == (f"ori/{DEVICE}/runtime/alert-delivery", 1, False)
    t.mono += 11
    assert await publisher.publish_due(client) == 0  # backing off
    t.ms += 30_000
    assert await publisher.publish_due(client) == 1
    assert client.published[1][1] == record
    assert await publisher.handle_ack(_ack(auth, record, "queued")) == "retired"
    t.ms += 10_000_000
    t.mono += 100
    assert await publisher.publish_due(client) == 0


async def test_publication_keeps_ten_records_in_ten_seconds(rig):
    for index in range(25):
        await rig.notify(rig.sender(_WhatsAppProvider()), trigger=f"t{index}")
    t, client = _Time(), _Client()
    publisher = _publisher(rig, _auth(), t)
    t.mono += 10
    assert await publisher.publish_due(client) == 10
    t.mono += 9.9
    assert await publisher.publish_due(client) == 0
    t.mono += 0.2
    assert await publisher.publish_due(client) == 10


@pytest.mark.parametrize(
    ("outcome", "reason", "verdict", "held"),
    [
        ("refused", "queue_full", "retained", True),
        ("refused", "store_unavailable", "retained", True),
        ("refused", "unsupported_version", "retained", True),
        ("refused", "a_later_gateways_reason", "retained", True),
        ("refused", "malformed", "dropped", False),
        ("refused", "not_canonical", "dropped", False),
        ("refused", "device_mismatch", "dropped", False),
        ("delivered", "", "ignored", True),
        ("queued", "queue_full", "ignored", True),
    ],
)
async def test_each_acknowledgement_is_applied_as_custody_says(
    rig, outcome, reason, verdict, held
):
    await rig.notify(rig.sender(_WhatsAppProvider()))
    t, auth, client = _Time(), _auth(), _Client()
    publisher = _publisher(rig, auth, t)
    t.mono += 10
    await publisher.publish_due(client)
    record = client.published[0][1]
    assert await publisher.handle_ack(_ack(auth, record, outcome, reason)) == verdict
    assert await rig.store.holds_alert_report(record_digest(record)) is held
    if verdict == "dropped":
        counters = await rig.store.alert_report_counters()
        assert counters[f"refused:{reason}"] == 1


async def test_a_forged_or_replayed_acknowledgement_retires_nothing(rig):
    await rig.notify(rig.sender(_WhatsAppProvider()))
    t, auth, client = _Time(), _auth(), _Client()
    publisher = _publisher(rig, auth, t)
    t.mono += 10
    await publisher.publish_due(client)
    record = client.published[0][1]
    digest = record_digest(record)
    forged_config = GatewayMessageAuthConfig(shared_secret="x")
    forged = GatewayMessageAuthenticator(
        forged_config, replay_cache=cache_for(forged_config)
    )
    assert (await publisher.handle_ack(_ack(forged, record, "queued"))).startswith(
        "refused"
    )
    unsigned = json.dumps(
        {
            "device_id": DEVICE,
            "outcome": "queued",
            "reason": "",
            "record_digest": digest,
        }
    )
    assert (await publisher.handle_ack(unsigned)).startswith("refused")
    assert await rig.store.holds_alert_report(digest)
    refusal = _ack(auth, record, "refused", "queue_full")
    assert await publisher.handle_ack(refusal) == "retained"
    assert (await publisher.handle_ack(refusal)).startswith("refused")


async def test_an_acknowledgement_for_nothing_held_adds_no_state(rig):
    t, auth = _Time(), _auth()
    publisher = _publisher(rig, auth, t)
    ack = _ack(auth, b"never sent", "queued")
    assert await publisher.handle_ack(ack) == "ignored"
    assert await publisher.handle_ack(ack) == "ignored"  # not recorded as seen


def _ack_cases() -> list[dict[str, Any]]:
    corpus = json.loads(
        (
            Path(__file__).parent
            / "vectors"
            / "gateway_api"
            / "payload-members-v3.json"
        ).read_text()
    )
    return [
        c
        for c in corpus["cases"]
        if c["family"] == "ori/{device_id}/runtime/alert-delivery/ack"
    ]


@pytest.mark.parametrize("case", _ack_cases(), ids=lambda c: c["name"])
async def test_the_ack_route_applies_the_payload_member_rule(rig, case):
    publisher = _publisher(rig, _auth(), _Time())
    verdict = await publisher.handle_ack(bytes.fromhex(case["payload_hex"]))
    if case["expected"] == "accept":
        assert not verdict.startswith("refused: ") or "unauthenticated" in verdict
    else:
        assert verdict == f"refused: {case['expected']}"


async def test_the_runtime_serves_the_publisher_until_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """alert-delivery/v1 Rollout is met (a gateway and a receiver take v1), so
    the runtime starts the publisher it builds, under its shutdown event."""
    from types import SimpleNamespace

    from tests.package_layout import patch_runtime

    built: list[tuple[Any, ...]] = []
    served: list[asyncio.Event] = []

    class _Publisher:
        async def serve_until(self, event: asyncio.Event) -> None:
            served.append(event)

    def build(*args: Any) -> _Publisher:
        built.append(args)
        return _Publisher()

    patch_runtime(
        monkeypatch, "build_runtime_node_heartbeat_publisher", lambda *_a: None
    )
    patch_runtime(monkeypatch, "build_runtime_posture_publisher", lambda *_a: None)
    patch_runtime(monkeypatch, "build_alert_delivery_publisher", build)
    runtime: Any = OriRuntime(config_path="ori.yaml")

    async def no_operator(*_a: Any) -> None:
        return None

    runtime._start_firmware_mqtt_operator_if_enabled = no_operator
    runtime._state_store = store = object()
    config, envelope, attestor = object(), object(), object()
    context = SimpleNamespace(
        config=config,
        gateway_envelope_state=envelope,
        evidence_attestor=attestor,
        app_notice_publisher=None,
    )
    await runtime._stage_operator_services(context)
    tasks = [t for t in runtime._background_tasks if t.get_name() == "alert-delivery"]
    assert len(tasks) == 1
    await tasks[0]
    assert built == [(config, store, envelope, attestor)]
    assert served == [runtime._shutdown_event]


async def test_no_publisher_is_started_while_reports_are_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from tests.package_layout import patch_runtime

    patch_runtime(
        monkeypatch, "build_runtime_node_heartbeat_publisher", lambda *_a: None
    )
    patch_runtime(monkeypatch, "build_runtime_posture_publisher", lambda *_a: None)
    patch_runtime(monkeypatch, "build_alert_delivery_publisher", lambda *_a: None)
    runtime: Any = OriRuntime(config_path="ori.yaml")

    async def no_operator(*_a: Any) -> None:
        return None

    runtime._start_firmware_mqtt_operator_if_enabled = no_operator
    context = SimpleNamespace(
        config=object(),
        gateway_envelope_state=None,
        evidence_attestor=None,
        app_notice_publisher=None,
    )
    await runtime._stage_operator_services(context)
    assert not [
        t for t in runtime._background_tasks if t.get_name() == "alert-delivery"
    ]
