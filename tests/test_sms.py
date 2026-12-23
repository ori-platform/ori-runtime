# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Tests for ori/actions/sms.py.

The Africa's Talking SDK is never imported in these tests — it is stubbed
at the module level via monkeypatch so no live credentials are required.
"""

import sys
import types
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.actions.alert_delivery import AlertIntent, OutboundAlert
from ori.actions.sms import (
    ALLOWLISTED_BURST,
    ALLOWLISTED_RATE_PER_MINUTE,
    INBOUND_RETENTION_MS,
    MAX_APPROVAL_MESSAGE_CHARS,
    MAX_UNCONSUMED_PER_SENDER,
    SENDER_BURST,
    SENDER_RATE_PER_MINUTE,
    SMSAction,
    _ApprovalIngress,
)
from ori.security.approvers.forms import PhoneIngress
from tests.waiting import latency_bounds_apply

# ── AT SDK stub ───────────────────────────────────────────────────────────────


def _make_at_stub(
    status: str = "Success", message_id: str = "ATXid-123"
) -> types.ModuleType:
    """Build a minimal africastalking module stub that returns *status*."""
    stub: Any = types.ModuleType("africastalking")

    class _SMS:
        @staticmethod
        def send(message, recipients, sender_id):
            return {
                "SMSMessageData": {
                    "Recipients": [
                        {
                            "status": status,
                            "number": recipients[0],
                            "messageId": message_id,
                        }
                    ]
                }
            }

    stub.SMS = _SMS
    stub.initialize = lambda username, api_key: None
    return stub


def _make_at_stub_empty_recipients() -> types.ModuleType:
    stub: Any = types.ModuleType("africastalking")
    stub.SMS = type(
        "_SMS",
        (),
        {
            "send": staticmethod(
                lambda msg, recip, sid: {"SMSMessageData": {"Recipients": []}}
            )
        },
    )
    stub.initialize = lambda username, api_key: None
    return stub


def _make_at_stub_raises() -> types.ModuleType:
    stub: Any = types.ModuleType("africastalking")

    class _SMS:
        @staticmethod
        def send(message, recipients, sender_id):
            raise RuntimeError("AT network error")

    stub.SMS = _SMS
    stub.initialize = lambda username, api_key: None
    return stub


def _alert() -> OutboundAlert:
    return OutboundAlert(
        intent=AlertIntent.TIER_A_ALERT,
        sms_body="Alert: overcurrent.",
        template_variables=("overcurrent", "Ikeja", "Wednesday 23:00"),
    )


# ── Degraded mode (no credentials) ───────────────────────────────────────────


@pytest.mark.asyncio
async def test_send_returns_false_without_api_key(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    action = SMSAction()
    ok = await action.send("Alert", "+2340000000000")
    assert ok is False


@pytest.mark.asyncio
async def test_listen_returns_none_without_api_key(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    action = SMSAction()
    result = await action.listen_for_response("+2340000000000", timeout_seconds=10)
    assert result is None


@pytest.mark.parametrize("enabled_value", ["true", "1", "yes", "on", True])
def test_gsm_enabled_accepts_common_truthy_values(enabled_value):
    action = SMSAction(
        config={
            "transport": "gsm",
            "gsm": {
                "enabled": enabled_value,
                "port": "/dev/ttyUSB0",
            },
        }
    )
    assert action._gsm_enabled is True


# ── Successful send ───────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_send_returns_true_on_success(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub("Success"))
    action = SMSAction()
    ok = await action.send("Alert: overcurrent.", "+2341234567890")
    assert ok is True


@pytest.mark.asyncio
async def test_submit_retains_provider_acceptance_id(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "test-key")
    monkeypatch.setitem(
        sys.modules, "africastalking", _make_at_stub(message_id="ATXid-accepted")
    )
    action = SMSAction()

    receipt = await action.submit(_alert(), "+2341234567890")

    assert receipt.accepted is True
    assert receipt.channel == "sms"
    assert receipt.provider_message_id == "ATXid-accepted"
    assert receipt.provider_status == "success"
    assert receipt.accepted_at_ms is not None


@pytest.mark.asyncio
async def test_send_passes_message_and_number_to_sdk(monkeypatch):
    """initialize() is called exactly once at construction, not on every send."""
    monkeypatch.setenv("AT_API_KEY", "test-key")
    send_calls: list[tuple] = []
    init_calls: list[tuple] = []

    stub: Any = types.ModuleType("africastalking")

    class _SMS:
        @staticmethod
        def send(message, recipients, sender_id):
            send_calls.append((message, recipients, sender_id))
            return {"SMSMessageData": {"Recipients": [{"status": "Success"}]}}

    stub.SMS = _SMS
    stub.initialize = lambda u, k: init_calls.append((u, k))
    monkeypatch.setitem(sys.modules, "africastalking", stub)

    action = SMSAction()
    # initialize() must have fired exactly once at construction time
    assert len(init_calls) == 1, "initialize() must be called once in __init__"

    await action.send("hello from ori", "+2341111111111")
    await action.send("second alert", "+2341111111111")

    # Still exactly one init call after two sends
    assert len(init_calls) == 1, "initialize() must not be called again on send()"

    assert len(send_calls) == 2
    message, recipients, sender_id = send_calls[0]
    assert message == "hello from ori"
    assert "+2341111111111" in recipients
    assert sender_id == "ORI"


@pytest.mark.asyncio
async def test_send_uses_at_sender_id_env_var(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "key")
    monkeypatch.setenv("AT_SENDER_ID", "MYAPP")
    calls: list[str] = []

    stub: Any = types.ModuleType("africastalking")

    class _SMS:
        @staticmethod
        def send(message, recipients, sender_id):
            calls.append(sender_id)
            return {"SMSMessageData": {"Recipients": [{"status": "Success"}]}}

    stub.SMS = _SMS
    stub.initialize = lambda u, k: None
    monkeypatch.setitem(sys.modules, "africastalking", stub)

    action = SMSAction()
    await action.send("test", "+234000")
    assert calls[0] == "MYAPP"


# ── Failed send paths ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_send_returns_false_on_non_success_status(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "test-key")
    monkeypatch.setitem(
        sys.modules, "africastalking", _make_at_stub("InvalidPhoneNumber")
    )
    action = SMSAction()
    ok = await action.send("Alert", "+000")
    assert ok is False


@pytest.mark.asyncio
async def test_send_returns_false_on_empty_recipients(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub_empty_recipients())
    action = SMSAction()
    ok = await action.send("Alert", "+000")
    assert ok is False


@pytest.mark.asyncio
async def test_send_returns_false_on_sdk_exception(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub_raises())
    action = SMSAction()
    ok = await action.send("Alert", "+234000")
    assert ok is False


@pytest.mark.asyncio
async def test_send_never_raises(monkeypatch):
    """send() must never propagate any exception — always returns bool."""
    monkeypatch.setenv("AT_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub_raises())
    action = SMSAction()
    result = await action.send("Alert", "+234000")
    assert isinstance(result, bool)


# ── listen_for_response stub ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_listen_for_response_returns_none(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "key")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub())
    action = SMSAction()
    result = await action.listen_for_response("+2340000000000", timeout_seconds=30)
    assert result is None


@pytest.mark.asyncio
async def test_listen_for_response_does_not_block(monkeypatch):
    """Stub must return immediately — no sleeping or polling."""
    import time

    monkeypatch.setenv("AT_API_KEY", "key")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub())
    action = SMSAction()
    start = time.monotonic()
    await action.listen_for_response("+234000", timeout_seconds=300)
    elapsed = time.monotonic() - start
    if latency_bounds_apply():
        assert elapsed < 0.5, f"listen_for_response blocked for {elapsed:.2f}s"


# ── webhook ingest + StateStore-backed listener ──────────────────────────────


@pytest.mark.asyncio
async def test_ingest_incoming_webhook_persists_message(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders={"+2348000000000"})

    ok = await action.ingest_incoming_webhook(
        {"from": "+234 800 000 0000", "text": " YES "}, authenticated=True
    )

    assert ok is True
    store.store_incoming_message.assert_awaited_once()
    kwargs = store.store_incoming_message.await_args.kwargs
    assert kwargs["channel"] == "sms"
    assert kwargs["from_number"] == "+2348000000000"
    assert kwargs["message"] == "YES"
    # The webhook marks its own rows, whichever ingress a listener reads.
    assert kwargs["ingress"] is PhoneIngress.WEBHOOK
    # Stored under the bounds: the sender's newest unread replies, and nothing
    # older than any listener can wait.
    assert kwargs["keep_unconsumed"] == MAX_UNCONSUMED_PER_SENDER
    assert kwargs["retain_ms"] == INBOUND_RETENTION_MS


@pytest.mark.asyncio
async def test_a_webhook_reply_is_stored_only_when_the_webhook_authenticated_it(
    monkeypatch,
):
    """Unauthenticated unless the webhook says otherwise: an allowlisted
    sender's well-formed reply is refused, and nothing is stored."""
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders={"+2348000000000"})

    for kwargs in ({}, {"authenticated": False}):
        assert not await action.ingest_incoming_webhook(
            {"from": "+2348000000000", "text": "YES-AB12CD34"}, **kwargs
        )
    assert not store.store_incoming_message.called
    assert action.approval_refusals["ingress_unauthenticated"] == 2


@pytest.mark.asyncio
async def test_ingest_incoming_webhook_rejects_unlisted_approval_sender(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders={"+2348000000000"})

    ok = await action.ingest_incoming_webhook(
        {"from": "+234 811 111 1111", "text": "YES-AB12CD34"}, authenticated=True
    )

    assert ok is False
    assert not store.store_incoming_message.called


@pytest.mark.asyncio
async def test_ingest_incoming_webhook_rejects_invalid_payload(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store)
    ok = await action.ingest_incoming_webhook(
        {"from": "", "text": ""}, authenticated=True
    )
    assert ok is False
    assert not store.store_incoming_message.called


@pytest.mark.asyncio
async def test_ingest_incoming_webhook_routes_delivery_report(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(
        record_alert_delivery_status_by_provider_id=AsyncMock(return_value=True)
    )
    action = SMSAction(state_store=store)

    ok = await action.ingest_incoming_webhook(
        {"id": "ATXid-delivered", "status": "Delivered", "phoneNumber": "+2340"},
        authenticated=True,
    )

    assert ok is True
    store.record_alert_delivery_status_by_provider_id.assert_awaited_once()
    kwargs = store.record_alert_delivery_status_by_provider_id.await_args.kwargs
    assert kwargs["channel"] == "sms"
    assert kwargs["provider_message_id"] == "ATXid-delivered"
    assert kwargs["provider_status"] == "delivered"
    assert kwargs["delivered_at_ms"] is not None
    assert kwargs["terminal_failure"] is False


@pytest.mark.asyncio
async def test_ingest_delivery_report_refuses_unknown_provider_id(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(
        record_alert_delivery_status_by_provider_id=AsyncMock(return_value=False)
    )
    action = SMSAction(state_store=store)

    ok = await action.ingest_delivery_report(
        {"id": "ATXid-unknown", "status": "Delivered"}
    )

    assert ok is False


@pytest.mark.asyncio
async def test_listen_for_response_reads_from_state_store(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(
        consume_incoming_message=AsyncMock(return_value="YES")
    )
    action = SMSAction(state_store=store)

    reply = await action.listen_for_response("+234 800 000 0000", timeout_seconds=1)

    assert reply == "YES"
    store.consume_incoming_message.assert_awaited_once()
    kwargs = store.consume_incoming_message.await_args.kwargs
    assert kwargs["channel"] == "sms"
    assert kwargs["from_number"] == "+2348000000000"


@pytest.mark.asyncio
async def test_listen_for_response_returns_none_when_store_missing(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    action = SMSAction(state_store=None)
    reply = await action.listen_for_response("+2348000000000", timeout_seconds=1)
    assert reply is None


@pytest.mark.asyncio
async def test_send_uses_gsm_transport_when_configured(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    monkeypatch.setattr("ori.actions.sms._PYSERIAL_AVAILABLE", True)
    action = SMSAction(
        config={
            "enabled": True,
            "transport": "gsm",
            "gsm": {"enabled": True, "port": "/dev/ttyUSB0"},
        }
    )
    send_gsm = AsyncMock(return_value=True)
    send_ip = AsyncMock(return_value=False)
    monkeypatch.setattr(action, "_send_gsm", send_gsm)
    monkeypatch.setattr(action, "_send_ip", send_ip)

    ok = await action.send("Alert", "+2348000000000")
    assert ok is True
    send_gsm.assert_awaited_once()
    assert send_ip.await_count == 0


@pytest.mark.asyncio
async def test_send_hybrid_falls_back_to_gsm_when_ip_fails(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "key")
    monkeypatch.setenv("AT_USERNAME", "user")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub("Success"))
    monkeypatch.setattr("ori.actions.sms._PYSERIAL_AVAILABLE", True)

    action = SMSAction(
        config={
            "enabled": True,
            "transport": "hybrid",
            "hybrid_order": "ip_first",
            "gsm": {"enabled": True, "port": "/dev/ttyUSB0"},
        }
    )

    call_order: list[str] = []

    async def _ip(*_: object, **__: object) -> bool:
        call_order.append("ip")
        return False

    async def _gsm(*_: object, **__: object) -> bool:
        call_order.append("gsm")
        return True

    monkeypatch.setattr(action, "_send_ip", _ip)
    monkeypatch.setattr(action, "_send_gsm", _gsm)

    ok = await action.send("Alert", "+2348000000000")
    assert ok is True
    assert call_order == ["ip", "gsm"]


@pytest.mark.asyncio
async def test_send_hybrid_gsm_first_short_circuits_on_success(monkeypatch):
    monkeypatch.setenv("AT_API_KEY", "key")
    monkeypatch.setenv("AT_USERNAME", "user")
    monkeypatch.setitem(sys.modules, "africastalking", _make_at_stub("Success"))
    monkeypatch.setattr("ori.actions.sms._PYSERIAL_AVAILABLE", True)

    action = SMSAction(
        config={
            "enabled": True,
            "transport": "hybrid",
            "hybrid_order": "gsm_first",
            "gsm": {"enabled": True, "port": "/dev/ttyUSB0"},
        }
    )

    call_order: list[str] = []

    async def _ip(*_: object, **__: object) -> bool:
        call_order.append("ip")
        return True

    async def _gsm(*_: object, **__: object) -> bool:
        call_order.append("gsm")
        return True

    monkeypatch.setattr(action, "_send_ip", _ip)
    monkeypatch.setattr(action, "_send_gsm", _gsm)

    ok = await action.send("Alert", "+2348000000000")
    assert ok is True
    assert call_order == ["gsm"]


@pytest.mark.asyncio
async def test_send_unknown_transport_fails_closed(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    monkeypatch.setattr("ori.actions.sms._PYSERIAL_AVAILABLE", False)
    action = SMSAction(
        config={
            "enabled": True,
            "transport": "satellite",
        }
    )
    ok = await action.send("Alert", "+2348000000000")
    assert ok is False


@pytest.mark.asyncio
async def test_an_empty_allowlist_admits_no_approval_reply(monkeypatch):
    """No configured contact means no approver, not every sender."""
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders=set())

    for index in range(50):
        assert not await action.ingest_incoming_webhook(
            {"from": f"+2348000000{index:03d}", "text": "YES-prop-1"},
            authenticated=True,
        )
    assert not store.store_incoming_message.called
    assert action.approval_refusals["unlisted_sender"] == 50


@pytest.mark.asyncio
async def test_an_overlong_approval_reply_is_refused_not_truncated(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders={"+2348000000000"})
    limit = MAX_APPROVAL_MESSAGE_CHARS

    assert await action.ingest_incoming_webhook(
        {"from": "+2348000000000", "text": "Y" * limit}, authenticated=True
    )
    assert not await action.ingest_incoming_webhook(
        {"from": "+2348000000000", "text": "Y" * (limit + 1)}, authenticated=True
    )
    assert store.store_incoming_message.await_count == 1
    assert action.approval_refusals["message_too_long"] == 1


@pytest.mark.asyncio
async def test_a_strangers_flood_spends_none_of_an_operators_budget(monkeypatch):
    """Refused senders consume no bucket, so the operator's reply still lands."""
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders={"+2348000000000"})

    for index in range(500):
        await action.ingest_incoming_webhook(
            {"from": f"+2349000000{index:03d}", "text": "YES-prop-1"},
            authenticated=True,
        )
    assert await action.ingest_incoming_webhook(
        {"from": "+2348000000000", "text": "YES-prop-1"}, authenticated=True
    )
    assert store.store_incoming_message.await_count == 1


@pytest.mark.asyncio
async def test_each_allowlisted_sender_has_its_own_rate(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    operator, secondary = "+2348000000000", "+2348000000001"
    action = SMSAction(state_store=store, allowed_senders={operator, secondary})
    clock = [0.0]
    action._approval_ingress = _ApprovalIngress(
        frozenset({operator, secondary}), clock=lambda: clock[0]
    )

    accepted = [
        await action.ingest_incoming_webhook(
            {"from": operator, "text": "YES-a"}, authenticated=True
        )
        for _ in range(SENDER_BURST + 2)
    ]
    assert accepted.count(True) == SENDER_BURST
    assert action.approval_refusals["sender_rate_exceeded"] == 2
    # The secondary contact's bucket is untouched by the operator's.
    assert await action.ingest_incoming_webhook(
        {"from": secondary, "text": "YES-b"}, authenticated=True
    )
    # Refilled at the sender's rate.
    clock[0] += 60.0 / SENDER_RATE_PER_MINUTE
    assert await action.ingest_incoming_webhook(
        {"from": operator, "text": "YES-c"}, authenticated=True
    )


@pytest.mark.asyncio
async def test_all_allowlisted_senders_share_one_backstop(monkeypatch):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    senders = {f"+23480000001{index:02d}" for index in range(5)}
    action = SMSAction(state_store=store, allowed_senders=senders)
    action._approval_ingress = _ApprovalIngress(frozenset(senders), clock=lambda: 0.0)

    for sender in sorted(senders):
        for _ in range(SENDER_BURST):
            await action.ingest_incoming_webhook(
                {"from": sender, "text": "YES-a"}, authenticated=True
            )
    assert store.store_incoming_message.await_count == ALLOWLISTED_BURST
    assert action.approval_refusals["allowlisted_rate_exceeded"] == (
        5 * SENDER_BURST - ALLOWLISTED_BURST
    )


@pytest.mark.asyncio
async def test_a_reply_a_listener_can_still_read_survives_and_an_older_one_goes(
    tmp_path, monkeypatch
):
    """A listener reads only replies received after it starts and waits at most
    one proposal lifetime: a reply that old is kept, one past retention goes."""
    from ori.reasoning.approval_bounds import MAX_PROPOSAL_LIFETIME_S
    from ori.state.store import StateStore
    from ori.utils.time_utils import now_ms

    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    try:
        operator = "+2348000000000"
        now = now_ms()
        await store.store_incoming_message(
            "sms",
            operator,
            "within",
            received_at_ms=now - MAX_PROPOSAL_LIFETIME_S * 1000,
            ingress=PhoneIngress.MODEM,
        )
        await store.store_incoming_message(
            "sms",
            operator,
            "past",
            received_at_ms=now - INBOUND_RETENTION_MS - 1000,
            ingress=PhoneIngress.MODEM,
        )
        action = SMSAction(state_store=store, allowed_senders={operator})
        assert await action.ingest_incoming_webhook(
            {"from": operator, "text": "new"}, authenticated=True
        )

        assert store._conn is not None
        kept = [
            row["message"]
            for row in store._conn.execute(
                "SELECT message FROM inbound_messages ORDER BY received_at"
            )
        ]
        assert kept == ["within", "new"]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_a_flood_of_refusals_is_reported_a_line_a_minute(monkeypatch, caplog):
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    action = SMSAction(state_store=store, allowed_senders={"+2348000000000"})
    clock = [0.0]
    action._approval_ingress = _ApprovalIngress(
        frozenset({"+2348000000000"}), clock=lambda: clock[0]
    )
    with caplog.at_level("WARNING", logger="ori.actions.sms"):
        for index in range(300):
            await action.ingest_incoming_webhook(
                {"from": f"+2349000000{index:03d}", "text": "YES-a"}, authenticated=True
            )
        clock[0] = 61.0
        await action.ingest_incoming_webhook(
            {"from": "+2349111111111", "text": "x"}, authenticated=True
        )
    lines = [
        r.getMessage()
        for r in caplog.records
        if r.name == "ori.actions.sms" and "refused" in r.getMessage()
    ]
    assert len(lines) == 2
    assert "1 approval" in lines[0] and "300 approval" in lines[1]
    assert action.approval_refusals["unlisted_sender"] == 301


@pytest.mark.asyncio
async def test_a_reply_refused_by_the_shared_bucket_costs_the_sender_nothing(
    monkeypatch,
):
    """An operator retrying while the shared bucket is empty keeps their own
    allowance, so their approval lands once the shared bucket refills."""
    monkeypatch.delenv("AT_API_KEY", raising=False)
    store = types.SimpleNamespace(store_incoming_message=AsyncMock(return_value=None))
    operator, others = "+2348000000000", ["+2348000000001", "+2348000000002"]
    allowed = frozenset([operator, *others])
    action = SMSAction(state_store=store, allowed_senders=set(allowed))
    clock = [0.0]
    action._approval_ingress = _ApprovalIngress(allowed, clock=lambda: clock[0])

    for other in others:
        for _ in range(SENDER_BURST):
            assert await action.ingest_incoming_webhook(
                {"from": other, "text": "x"}, authenticated=True
            )
    assert store.store_incoming_message.await_count == ALLOWLISTED_BURST

    for _ in range(SENDER_BURST * 2):
        assert not await action.ingest_incoming_webhook(
            {"from": operator, "text": "YES-a"}, authenticated=True
        )
    assert action.approval_refusals["allowlisted_rate_exceeded"] == SENDER_BURST * 2
    assert action.approval_refusals["sender_rate_exceeded"] == 0

    clock[0] += 60.0 / ALLOWLISTED_RATE_PER_MINUTE  # one shared token back
    assert await action.ingest_incoming_webhook(
        {"from": operator, "text": "YES-a"}, authenticated=True
    )
