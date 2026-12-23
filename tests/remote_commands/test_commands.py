# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.actions.alert_delivery import (
    AlertSendReceipt,
    InboundWhatsAppMessage,
)
from ori.actions.sms import SMSAction
from ori.actions.whatsapp import WhatsAppAction
from ori.security.remote_commands.commands import (
    RemoteCommandVerifier,
    extract_remote_command_payload,
    sign_remote_command,
)
from ori.security.remote_commands.lockout import (
    LOCKOUT_RISK_CRITICAL,
    LOCKOUT_RISK_ELEVATED,
    LOCKOUT_RISK_NORMAL,
    evaluate_remote_command_lockout,
)
from ori.security.remote_commands.policy import (
    STATUS_AUDIT_ONLY,
    STATUS_DRY_RUN,
    STATUS_EXECUTED,
    STATUS_PRECONDITION_FAILED,
    command_result,
)
from ori.state.store import StateStore


def _await_args(mock: Any) -> Any:
    """The call a mock recorded, narrowed for the type checker."""
    assert mock.await_args is not None
    return mock.await_args


@pytest.fixture
async def store(tmp_path):
    s = StateStore(db_path=str(tmp_path / "commands.db"))
    await s.open()
    yield s
    await s.close()


@pytest.fixture
def fixed_now(monkeypatch):
    now = 1_780_000_000_000
    monkeypatch.setattr("ori.security.remote_commands.commands.now_ms", lambda: now)
    monkeypatch.setattr("ori.security.remote_commands.throttle.now_ms", lambda: now)
    return now


def _payload(*, now: int, command_id: str = "cmd-1", args: dict | None = None):
    return {
        "command_id": command_id,
        "channel": "sms",
        "device_id": "dev-01",
        "issued_at_ms": now,
        "command": "UPDATE_CONFIG",
        "args": args if args is not None else {"threshold": 42, "sensor_id": "s1"},
        "from_number": "+2348012345678",
    }


def _signed(payload: dict, secret: str = "shared-secret") -> dict:
    signed = dict(payload)
    signed["signature"] = sign_remote_command(payload, secret)
    return signed


def _verifier(
    secret: str = "shared-secret",
    *,
    previous_secret: str = "",
    allowed_senders: dict | None = None,
    allow_unlisted_senders: bool = False,
) -> RemoteCommandVerifier:
    return RemoteCommandVerifier(
        device_id="dev-01",
        shared_secret=secret,
        previous_shared_secret=previous_secret,
        max_skew_ms=300_000,
        allowed_senders=allowed_senders
        if allowed_senders is not None
        else {
            "sms": ["+2348012345678"],
            "whatsapp": ["whatsapp:+2348012345678"],
        },
        allow_unlisted_senders=allow_unlisted_senders,
    )


async def _seed_rejected_attempts(
    store: StateStore,
    *,
    channel: str,
    from_number: str,
    now: int,
    count: int = 5,
) -> None:
    for i in range(count):
        await store.log_remote_command_attempt(
            command_id=f"seed-reject-{channel}-{i}",
            channel=channel,
            from_number=from_number,
            command="UPDATE_CONFIG",
            accepted=False,
            reason="missing_signature",
            issued_at_ms=now - 1_000,
            received_at_ms=now - 1_000,
        )


async def _seed_security_incident(
    store: StateStore,
    *,
    channel: str,
    from_number: str,
    now: int,
    incident_id: str = "incident-1",
) -> None:
    await store.log_remote_command_security_incident(
        incident_id=incident_id,
        channel=channel,
        from_number=from_number,
        reason="remote_command_rejection_feedback_suppressed",
        rejection_count=6,
        threshold=5,
        window_ms=600_000,
        created_at_ms=now,
    )


class _InboxWhatsAppProvider:
    def __init__(self, inbox: list[str]) -> None:
        self.inbox = inbox
        self.sent: list[tuple[str, str]] = []

    async def send_template(self, to, template_id, variables):
        raise AssertionError("remote-command feedback must be an in-window reply")

    async def send_session_reply(self, to: str, message: str) -> AlertSendReceipt:
        self.sent.append((to, message))
        return AlertSendReceipt.accepted_without_provider_receipt(channel="whatsapp")

    async def get_incoming(self, from_number: str, since_ms: int):
        messages, self.inbox = self.inbox[:], []
        return [
            InboundWhatsAppMessage(
                provider_message_id=f"SM{index:032x}",
                from_number=from_number,
                body=message,
                received_at_ms=max(since_ms + 1, 1_780_000_000_000),
            )
            for index, message in enumerate(messages, start=1)
        ]

    async def get_delivery_receipt(self, provider_message_id):
        return None


class _RepeatingWhatsAppProvider:
    def __init__(self, repeated: str, final: str) -> None:
        self.repeated = repeated
        self.final = final
        self.calls = 0
        self.sent: list[tuple[str, str]] = []

    async def send_template(self, to, template_id, variables):
        raise AssertionError("remote-command feedback must be an in-window reply")

    async def send_session_reply(self, to: str, message: str) -> AlertSendReceipt:
        self.sent.append((to, message))
        return AlertSendReceipt.accepted_without_provider_receipt(channel="whatsapp")

    async def get_incoming(self, from_number: str, since_ms: int):
        self.calls += 1
        if self.calls < 3:
            messages = [self.repeated]
        else:
            messages = [self.repeated, self.final]
        return [
            InboundWhatsAppMessage(
                provider_message_id=f"SM{index:032x}",
                from_number=from_number,
                body=message,
                received_at_ms=max(since_ms + 1, 1_780_000_000_000),
            )
            for index, message in enumerate(messages, start=1)
        ]

    async def get_delivery_receipt(self, provider_message_id):
        return None


async def test_accepts_valid_hmac_command(store, fixed_now):
    payload = _signed(_payload(now=fixed_now))
    payload["from_number"] = "+2348012345678"

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is True
    assert result.reason == "accepted"
    assert result.command is not None
    assert result.command.from_number == "+2348012345678"
    assert await store.has_remote_command("cmd-1") is True
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "cmd-1"
    assert rows[0]["accepted"] is True
    assert rows[0]["from_number"] == "+2348012345678"


async def test_accepts_previous_hmac_command_during_rotation(store, fixed_now):
    payload = _signed(
        _payload(now=fixed_now, command_id="cmd-previous"),
        secret="previous-secret",
    )

    result = await _verifier(
        secret="current-secret",
        previous_secret="previous-secret",
    ).verify(payload, state_store=store)

    assert result.accepted is True
    assert result.reason == "accepted_previous_secret"
    assert await store.has_remote_command("cmd-previous") is True
    rows = await store.get_remote_command_log()
    assert rows[0]["reason"] == "accepted_previous_secret"


def test_rejects_same_current_and_previous_hmac_secret():
    with pytest.raises(ValueError, match="previous_shared_secret"):
        _verifier(secret="same-secret", previous_secret="same-secret")


async def test_rejects_sender_not_allowed_after_hmac_verification(store, fixed_now):
    # Sender check fires AFTER HMAC so only callers with the valid secret
    # can learn their sender is not on the allowlist.
    payload = _signed(_payload(now=fixed_now, command_id="blocked-sender"))
    payload["from_number"] = "+2348099999999"

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "sender_not_allowed"
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "blocked-sender"
    assert rows[0]["from_number"] == "+2348099999999"
    assert rows[0]["reason"] == "sender_not_allowed"


async def test_unsigned_command_from_non_allowlisted_sender_does_not_reveal_allowlist(
    store, fixed_now
):
    # An attacker without the HMAC secret must not be able to determine whether
    # their sender is on the allowlist by comparing rejection reasons.
    payload = _payload(now=fixed_now, command_id="probe-sender")
    payload["from_number"] = "+2348099999999"
    payload["signature"] = "hmac-sha256:badhash"

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "invalid_signature"  # not "sender_not_allowed"


async def test_rejects_all_senders_when_allowlist_is_missing(store, fixed_now):
    payload = _signed(_payload(now=fixed_now, command_id="missing-allowlist"))

    result = await _verifier(allowed_senders={}).verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "sender_not_allowed"


async def test_allow_unlisted_senders_accepts_signed_command(store, fixed_now):
    payload = _signed(_payload(now=fixed_now, command_id="unlisted-ok"))
    payload["from_number"] = "+2348099999999"

    result = await _verifier(
        allowed_senders={},
        allow_unlisted_senders=True,
    ).verify(payload, state_store=store)

    assert result.accepted is True
    assert result.reason == "accepted"


async def test_whatsapp_sender_allowlist_matches_normalized_sender(store, fixed_now):
    payload = _signed(_payload(now=fixed_now, command_id="wa-allowed"))
    payload["channel"] = "whatsapp"
    payload["from_number"] = " WhatsApp:+2348012345678 "

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is True
    assert result.command is not None
    assert result.command.channel == "whatsapp"


async def test_rejects_missing_signature(store, fixed_now):
    result = await _verifier().verify(_payload(now=fixed_now), state_store=store)

    assert result.accepted is False
    assert result.reason == "missing_signature"
    rows = await store.get_remote_command_log()
    assert rows[0]["accepted"] is False
    assert rows[0]["reason"] == "missing_signature"


async def test_rejects_bad_signature(store, fixed_now):
    payload = _signed(_payload(now=fixed_now), secret="wrong-secret")

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "invalid_signature"


async def test_rejects_wrong_device_id(store, fixed_now):
    payload = _payload(now=fixed_now)
    payload["device_id"] = "other-device"
    payload = _signed(payload)

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "device_mismatch"


async def test_rejects_stale_timestamp(store, fixed_now):
    payload = _signed(_payload(now=fixed_now - 300_001))

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "stale_timestamp"


async def test_rejects_future_timestamp(store, fixed_now):
    payload = _signed(_payload(now=fixed_now + 300_001))

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "future_timestamp"


async def test_rejects_replayed_command_id(store, fixed_now):
    payload = _signed(_payload(now=fixed_now))

    first = await _verifier().verify(payload, state_store=store)
    second = await _verifier().verify(payload, state_store=store)

    assert first.accepted is True
    assert second.accepted is False
    assert second.reason == "replay_detected"


async def test_logs_rejected_command_attempt(store, fixed_now):
    payload = _payload(now=fixed_now)
    payload["args"] = []

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    rows = await store.get_remote_command_log()
    assert rows[0]["reason"] == "invalid_args"


async def test_rejects_disable_tier_d_command(store, fixed_now):
    payload = _payload(now=fixed_now)
    payload["command"] = "DISABLE_TIER_D"
    payload = _signed(payload)

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "forbidden_command"


async def test_rejects_nested_tier_d_disable_arg(store, fixed_now):
    payload = _payload(
        now=fixed_now,
        args={"skills": [{"trigger": {"action_tier": "D", "enabled": False}}]},
    )
    payload = _signed(payload)

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "forbidden_safety_mutation"


async def test_rejects_force_actuator_command(store, fixed_now):
    payload = _payload(now=fixed_now)
    payload["command"] = "FORCE_ACTUATOR"
    payload = _signed(payload)

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == "forbidden_command"


def test_canonical_json_signature_is_order_independent(fixed_now):
    first = _payload(now=fixed_now, args={"b": 2, "a": 1})
    second = _payload(now=fixed_now, args={"a": 1, "b": 2})

    assert sign_remote_command(first, "shared-secret") == sign_remote_command(
        second, "shared-secret"
    )


def test_extract_remote_command_ignores_plain_approval_reply():
    payload = {"from": "+2348012345678", "text": "YES"}

    result = extract_remote_command_payload(
        payload, channel="sms", from_number="+2348012345678"
    )

    assert result is None


@pytest.mark.parametrize(
    "text",
    [
        "ORI_COMMAND " + '{"a":' * 50_000 + "1" + "}" * 50_000,
        'ORI_COMMAND {"command_id":' + "9" * 5_000 + "}",
        '{"command_id":' + "9" * 5_000 + "}",
    ],
    ids=["deep nesting", "5000-digit integer", "raw 5000-digit integer"],
)
def test_extract_remote_command_treats_hostile_json_as_no_command(text):
    payload = {"from": "+2348012345678", "text": text}

    result = extract_remote_command_payload(
        payload, channel="sms", from_number="+2348012345678"
    )

    assert result is None


def test_extract_remote_command_uses_ingress_channel_not_payload_channel(fixed_now):
    command = _payload(now=fixed_now)
    command["channel"] = "sms"
    payload = {"from": "whatsapp:+2348012345678", "text": json.dumps(command)}

    result = extract_remote_command_payload(
        payload,
        channel="whatsapp",
        from_number="whatsapp:+2348012345678",
    )

    assert result is not None
    assert result["channel"] == "whatsapp"
    assert result["from_number"] == "whatsapp:+2348012345678"


async def test_sms_command_handler_rejects_unsigned_config_change(store, fixed_now):
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
    )
    command = _payload(now=fixed_now)
    payload = {"from": "+2348012345678", "text": f"ORI_COMMAND {json.dumps(command)}"}

    ok = await action.ingest_incoming_webhook(payload)

    assert ok is False
    rows = await store.get_remote_command_log()
    assert rows[0]["reason"] == "missing_signature"
    assert await store.consume_incoming_message("sms", "+2348012345678", 0) is None


async def test_sms_command_handler_audits_when_verifier_disabled(store, fixed_now):
    action = SMSAction(state_store=store, config={})
    command = _payload(now=fixed_now)
    payload = {"from": "+2348012345678", "text": f"ORI_COMMAND {json.dumps(command)}"}

    ok = await action.ingest_incoming_webhook(payload)

    assert ok is False
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "cmd-1"
    assert rows[0]["reason"] == "remote_command_verifier_disabled"


async def test_sms_approval_yes_no_is_not_treated_as_remote_command(store):
    action = SMSAction(state_store=store, config={}, allowed_senders={"+2348012345678"})

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": "YES"}, authenticated=True
    )

    assert ok is True
    assert await store.consume_incoming_message("sms", "+2348012345678", 0) == "YES"
    assert await store.get_remote_command_log() == []


async def test_sms_handler_accepts_signed_command_without_storing_approval(
    store, fixed_now
):
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
    )
    command = _signed(_payload(now=fixed_now))
    payload = {"from": "+2348012345678", "text": json.dumps(command)}

    ok = await action.ingest_incoming_webhook(payload)

    assert ok is True
    rows = await store.get_remote_command_log()
    assert rows[0]["accepted"] is True
    assert await store.consume_incoming_message("sms", "+2348012345678", 0) is None


async def test_sms_approval_allowlist_does_not_bypass_remote_command_audit(
    store, fixed_now
):
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(allowed_senders={"sms": ["+2348012345678"]}),
        allowed_senders={"+2349999999999"},
    )
    command = _signed(_payload(now=fixed_now))
    payload = {"from": "+2348012345678", "text": json.dumps(command)}

    ok = await action.ingest_incoming_webhook(payload)

    assert ok is True
    rows = await store.get_remote_command_log()
    assert rows[0]["accepted"] is True
    assert rows[0]["reason"] == "accepted"
    assert await store.consume_incoming_message("sms", "+2348012345678", 0) is None


async def test_sms_approval_allowlist_preserves_remote_command_sender_audit(
    store, fixed_now
):
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(allowed_senders={"sms": ["+234000"]}),
        allowed_senders={"+2349999999999"},
    )
    command = _signed(_payload(now=fixed_now))
    payload = {"from": "+2348012345678", "text": json.dumps(command)}

    ok = await action.ingest_incoming_webhook(payload)

    assert ok is False
    rows = await store.get_remote_command_log()
    assert rows[0]["accepted"] is False
    assert rows[0]["reason"] == "sender_not_allowed"
    assert await store.consume_incoming_message("sms", "+2348012345678", 0) is None


async def test_sms_handler_invokes_runtime_command_handler(store, fixed_now):
    handler = AsyncMock()
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    command = _signed(_payload(now=fixed_now, command_id="sms-handler"))
    payload = {"from": "+2348012345678", "text": json.dumps(command)}

    ok = await action.ingest_incoming_webhook(payload)

    assert ok is True
    handler.assert_awaited_once()
    handled = _await_args(handler).args[0]
    assert handled.command_id == "sms-handler"
    assert handled.command == "UPDATE_CONFIG"


async def test_sms_handler_sends_execution_feedback(store, fixed_now):
    async def handler(command):
        return command_result(
            command,
            status=STATUS_EXECUTED,
            detail="threshold updated",
            executed=True,
        )

    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _signed(_payload(now=fixed_now, command_id="sms-exec"))

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": json.dumps(command)}
    )

    assert ok is True
    action.send.assert_awaited_once()
    message, to_number = _await_args(action.send).args
    assert to_number == "+2348012345678"
    assert "executed" in message
    assert "sms-exec" in message


async def test_sms_handler_sends_dry_run_feedback(store, fixed_now):
    async def handler(command):
        return command_result(
            command,
            status=STATUS_DRY_RUN,
            detail="would update warn_threshold",
            executed=False,
        )

    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _signed(
        _payload(
            now=fixed_now,
            command_id="sms-dry-run",
            args={"dry_run": True},
        )
    )

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": json.dumps(command)}
    )

    assert ok is True
    message, to_number = _await_args(action.send).args
    assert to_number == "+2348012345678"
    assert "DRY RUN" in message
    assert "sms-dry-run" in message
    assert "would update warn_threshold" in message


async def test_sms_handler_sends_precondition_feedback(store, fixed_now):
    async def handler(command):
        return command_result(
            command,
            status=STATUS_PRECONDITION_FAILED,
            detail="skill 'missing' is not loaded",
            executed=False,
        )

    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _signed(_payload(now=fixed_now, command_id="sms-precondition"))

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": json.dumps(command)}
    )

    assert ok is True
    message, _to_number = _await_args(action.send).args
    assert "precondition failed" in message
    assert "sms-precondition" in message


async def test_sms_handler_sends_audit_only_feedback(store, fixed_now):
    async def handler(command):
        return command_result(
            command,
            status=STATUS_AUDIT_ONLY,
            detail="handler is not enabled",
            executed=False,
        )

    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _signed(_payload(now=fixed_now, command_id="sms-audit"))

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": json.dumps(command)}
    )

    assert ok is True
    message, _to_number = _await_args(action.send).args
    assert "audit-only" in message


async def test_sms_handler_sends_generic_rejection_feedback(store, fixed_now):
    action = SMSAction(
        state_store=store,
        config={},
        allowed_senders={"+2348012345678"},
        remote_command_verifier=_verifier(),
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _payload(now=fixed_now, command_id="sms-unsigned")

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": json.dumps(command)}
    )

    assert ok is False
    action.send.assert_awaited_once()
    message, to_number = _await_args(action.send).args
    assert to_number == "+2348012345678"
    assert "rejected" in message
    assert "missing_signature" not in message


async def test_sms_rejection_feedback_goes_to_no_unlisted_sender(store, fixed_now):
    """An unlisted sender can make the runtime send no SMS, so it can neither
    spend the deployment's SMS nor hold the modem's serial session."""
    action = SMSAction(
        state_store=store,
        config={},
        allowed_senders={"+2348012345678"},
        remote_command_verifier=_verifier(),
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    for index, sender in enumerate(("+2348099990001", "+2348099990002")):
        command = _payload(now=fixed_now, command_id=f"sms-unlisted-{index}")
        ok = await action.ingest_incoming_webhook(
            {"from": sender, "text": json.dumps(command)}
        )
        assert ok is False
    action.send.assert_not_awaited()
    rows = await store.get_remote_command_log()
    assert sum(1 for row in rows if not row["accepted"]) == 2


async def test_sms_rejection_feedback_is_throttled_after_repeated_failures(
    store, fixed_now
):
    from_number = "+2348012345678"
    incident_handler = AsyncMock()
    await _seed_rejected_attempts(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
    )
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_incident_handler=incident_handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _payload(now=fixed_now, command_id="sms-throttled")

    ok = await action.ingest_incoming_webhook(
        {"from": from_number, "text": json.dumps(command)}
    )

    assert ok is False
    action.send.assert_not_awaited()
    incident_handler.assert_awaited_once()
    decision = _await_args(incident_handler).args[0]
    assert decision.channel == "sms"
    assert decision.from_number == from_number
    assert decision.rejection_count == 6
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "sms-throttled"
    assert rows[0]["from_number"] == from_number
    assert rows[0]["accepted"] is False
    assert (
        await store.count_recent_remote_command_rejections(
            channel="sms",
            from_number=from_number,
            since_ms=fixed_now - 600_000,
        )
        == 6
    )
    incidents = await store.get_remote_command_security_incidents()
    assert len(incidents) == 1
    assert incidents[0]["channel"] == "sms"
    assert incidents[0]["from_number"] == from_number
    assert incidents[0]["rejection_count"] == 6
    assert incidents[0]["threshold"] == 5
    assert incidents[0]["window_ms"] == 600_000


async def test_remote_command_lockout_risk_is_computed_from_incident_history(
    store, fixed_now
):
    from_number = "+2348012345678"
    await _seed_security_incident(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
    )

    elevated = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number=from_number,
        now_ms_value=fixed_now,
    )

    assert elevated.risk_level == LOCKOUT_RISK_ELEVATED
    assert elevated.locked_out is False
    assert elevated.enforcement_enabled is False
    assert elevated.incident_count == 1

    for idx in range(2, 4):
        await _seed_security_incident(
            store,
            channel="sms",
            from_number=from_number,
            now=fixed_now,
            incident_id=f"incident-{idx}",
        )

    critical = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number=from_number,
        now_ms_value=fixed_now,
    )

    assert critical.risk_level == LOCKOUT_RISK_CRITICAL
    assert critical.locked_out is False
    assert critical.incident_count == 3


async def test_remote_command_lockout_risk_is_normal_for_clean_sender(store, fixed_now):
    state = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number="+2348012345678",
        now_ms_value=fixed_now,
    )

    assert state.risk_level == LOCKOUT_RISK_NORMAL
    assert state.locked_out is False
    assert state.enforcement_enabled is False
    assert state.incident_count == 0
    assert state.rejection_count == 0
    assert state.reason == "below_threshold"


async def test_remote_command_lockout_risk_is_computed_from_rejection_volume(
    store, fixed_now
):
    from_number = "+2348012345678"
    await _seed_rejected_attempts(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
        count=5,
    )

    elevated = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number=from_number,
        now_ms_value=fixed_now,
    )

    assert elevated.risk_level == LOCKOUT_RISK_ELEVATED
    assert elevated.locked_out is False
    assert elevated.incident_count == 0
    assert elevated.rejection_count == 5
    assert elevated.reason == "elevated_rejection_volume"

    await _seed_rejected_attempts(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
        count=10,
    )

    critical = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number=from_number,
        now_ms_value=fixed_now,
    )

    assert critical.risk_level == LOCKOUT_RISK_CRITICAL
    assert critical.locked_out is False
    assert critical.incident_count == 0
    assert critical.rejection_count == 15
    assert critical.reason == "critical_rejection_volume"


async def test_remote_command_lockout_risk_uses_configured_thresholds(store, fixed_now):
    from_number = "+2348012345678"
    for idx in range(2):
        await _seed_security_incident(
            store,
            channel="sms",
            from_number=from_number,
            now=fixed_now,
            incident_id=f"configured-incident-{idx}",
        )

    state = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number=from_number,
        critical_incident_threshold=2,
        now_ms_value=fixed_now,
    )

    assert state.risk_level == LOCKOUT_RISK_CRITICAL
    assert state.locked_out is False
    assert state.enforcement_enabled is False
    assert state.incident_count == 2
    assert state.reason == "critical_incident_volume"


async def test_remote_command_lockout_enforcement_blocks_critical_risk(
    store, fixed_now
):
    from_number = "+2348012345678"
    for idx in range(2):
        await _seed_security_incident(
            store,
            channel="sms",
            from_number=from_number,
            now=fixed_now,
            incident_id=f"enforced-incident-{idx}",
        )

    state = await evaluate_remote_command_lockout(
        state_store=store,
        channel="sms",
        from_number=from_number,
        enforcement_enabled=True,
        critical_incident_threshold=2,
        now_ms_value=fixed_now,
    )

    assert state.risk_level == LOCKOUT_RISK_CRITICAL
    assert state.locked_out is True
    assert state.enforcement_enabled is True
    assert state.reason == "critical_incident_volume"


async def test_sms_rejection_incident_is_deduped_within_window(store, fixed_now):
    from_number = "+2348012345678"
    incident_handler = AsyncMock()
    await _seed_rejected_attempts(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
    )
    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_incident_handler=incident_handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]

    for command_id in ("sms-throttled-1", "sms-throttled-2"):
        command = _payload(now=fixed_now, command_id=command_id)
        ok = await action.ingest_incoming_webhook(
            {"from": from_number, "text": json.dumps(command)}
        )
        assert ok is False

    action.send.assert_not_awaited()
    incident_handler.assert_awaited_once()
    incidents = await store.get_remote_command_security_incidents()
    assert len(incidents) == 1
    assert incidents[0]["rejection_count"] == 6


async def test_sms_rejection_feedback_still_sends_at_threshold_boundary(
    store, fixed_now
):
    from_number = "+2348012345678"
    await _seed_rejected_attempts(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
        count=4,
    )
    action = SMSAction(
        state_store=store,
        config={},
        allowed_senders={from_number},
        remote_command_verifier=_verifier(),
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _payload(now=fixed_now, command_id="sms-threshold-boundary")

    ok = await action.ingest_incoming_webhook(
        {"from": from_number, "text": json.dumps(command)}
    )

    assert ok is False
    action.send.assert_awaited_once()
    assert await store.get_remote_command_security_incidents() == []
    message, to_number = _await_args(action.send).args
    assert to_number == from_number
    assert "rejected" in message
    assert (
        await store.count_recent_remote_command_rejections(
            channel="sms",
            from_number=from_number,
            since_ms=fixed_now - 600_000,
        )
        == 5
    )


async def test_accepted_sms_command_feedback_is_not_rejection_throttled(
    store, fixed_now
):
    from_number = "+2348012345678"
    await _seed_rejected_attempts(
        store,
        channel="sms",
        from_number=from_number,
        now=fixed_now,
    )

    async def handler(command):
        return command_result(
            command,
            status=STATUS_EXECUTED,
            detail="policy refreshed",
            executed=True,
        )

    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    action.send = AsyncMock(return_value=True)  # type: ignore[method-assign]
    command = _signed(_payload(now=fixed_now, command_id="sms-accepted-throttle"))

    ok = await action.ingest_incoming_webhook(
        {"from": from_number, "text": json.dumps(command)}
    )

    assert ok is True
    action.send.assert_awaited_once()
    message, to_number = _await_args(action.send).args
    assert to_number == from_number
    assert "executed" in message
    assert "sms-accepted-throttle" in message


async def test_sms_feedback_failure_does_not_affect_execution_log(store, fixed_now):
    async def handler(command):
        result = command_result(
            command,
            status=STATUS_EXECUTED,
            detail="threshold updated",
            executed=True,
        )
        await store.log_remote_command_execution(
            command_id=result.command_id,
            channel=result.channel,
            command=result.command,
            status=result.status,
            detail=result.detail,
            executed=result.executed,
            executed_at_ms=result.executed_at_ms,
        )
        return result

    action = SMSAction(
        state_store=store,
        config={},
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )
    action.send = AsyncMock(return_value=False)  # type: ignore[method-assign]
    command = _signed(_payload(now=fixed_now, command_id="sms-feedback-fails"))

    ok = await action.ingest_incoming_webhook(
        {"from": "+2348012345678", "text": json.dumps(command)}
    )

    assert ok is True
    action.send.assert_awaited_once()
    rows = await store.get_remote_command_execution_log()
    assert rows[0]["command_id"] == "sms-feedback-fails"
    assert rows[0]["status"] == STATUS_EXECUTED
    assert rows[0]["executed"] is True


async def test_whatsapp_approval_yes_no_is_not_treated_as_remote_command(store):
    provider = _InboxWhatsAppProvider(["YES"])
    action = WhatsAppAction(provider=provider, state_store=store)

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "YES"
    assert await store.get_remote_command_log() == []


async def test_whatsapp_rejects_unsigned_command_and_continues_to_approval(
    store, fixed_now
):
    command = _payload(now=fixed_now, command_id="wa-unsigned")
    provider = _InboxWhatsAppProvider([json.dumps(command), "YES"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
    )

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "YES"
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "wa-unsigned"
    assert rows[0]["channel"] == "whatsapp"
    assert rows[0]["accepted"] is False
    assert rows[0]["reason"] == "missing_signature"


async def test_whatsapp_accepts_signed_command_without_returning_it_as_approval(
    store, fixed_now
):
    command = _signed(_payload(now=fixed_now, command_id="wa-signed"))
    provider = _InboxWhatsAppProvider([f"ORI_COMMAND {json.dumps(command)}", "NO"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
    )

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "NO"
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "wa-signed"
    assert rows[0]["channel"] == "whatsapp"
    assert rows[0]["accepted"] is True


async def test_whatsapp_invokes_runtime_command_handler(store, fixed_now):
    handler = AsyncMock()
    command = _signed(_payload(now=fixed_now, command_id="wa-handler"))
    provider = _InboxWhatsAppProvider([json.dumps(command), "NO"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "NO"
    handler.assert_awaited_once()
    handled = _await_args(handler).args[0]
    assert handled.command_id == "wa-handler"
    assert handled.channel == "whatsapp"


async def test_whatsapp_sends_execution_feedback(store, fixed_now):
    async def handler(command):
        return command_result(
            command,
            status=STATUS_EXECUTED,
            detail="threshold updated",
            executed=True,
        )

    command = _signed(_payload(now=fixed_now, command_id="wa-exec"))
    provider = _InboxWhatsAppProvider([json.dumps(command), "YES"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "YES"
    assert provider.sent
    to_number, message = provider.sent[0]
    assert to_number == "whatsapp:+2348012345678"
    assert "executed" in message
    assert "wa-exec" in message


async def test_whatsapp_sends_generic_rejection_feedback(store, fixed_now):
    command = _payload(now=fixed_now, command_id="wa-unsigned-feedback")
    provider = _InboxWhatsAppProvider([json.dumps(command), "YES"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
    )

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "YES"
    assert provider.sent
    _to_number, message = provider.sent[0]
    assert "rejected" in message
    assert "missing_signature" not in message


async def test_whatsapp_rejection_feedback_is_throttled_after_repeated_failures(
    store, fixed_now
):
    from_number = "whatsapp:+2348012345678"
    incident_handler = AsyncMock()
    await _seed_rejected_attempts(
        store,
        channel="whatsapp",
        from_number=from_number,
        now=fixed_now,
    )
    command = _payload(now=fixed_now, command_id="wa-throttled")
    provider = _InboxWhatsAppProvider([json.dumps(command), "YES"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
        remote_command_incident_handler=incident_handler,
    )

    reply = await action.listen_for_response(
        from_number=from_number,
        timeout_seconds=1,
    )

    assert reply == "YES"
    assert provider.sent == []
    incident_handler.assert_awaited_once()
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "wa-throttled"
    assert rows[0]["channel"] == "whatsapp"
    assert rows[0]["from_number"] == from_number
    assert rows[0]["accepted"] is False
    incidents = await store.get_remote_command_security_incidents()
    assert len(incidents) == 1
    assert incidents[0]["channel"] == "whatsapp"
    assert incidents[0]["from_number"] == from_number


async def test_whatsapp_rejection_incident_is_deduped_within_window(store, fixed_now):
    from_number = "whatsapp:+2348012345678"
    incident_handler = AsyncMock()
    await _seed_rejected_attempts(
        store,
        channel="whatsapp",
        from_number=from_number,
        now=fixed_now,
    )
    provider = _InboxWhatsAppProvider(
        [
            json.dumps(_payload(now=fixed_now, command_id="wa-throttled-1")),
            json.dumps(_payload(now=fixed_now, command_id="wa-throttled-2")),
            "YES",
        ]
    )
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
        remote_command_incident_handler=incident_handler,
    )

    reply = await action.listen_for_response(
        from_number=from_number,
        timeout_seconds=1,
    )

    assert reply == "YES"
    assert provider.sent == []
    incident_handler.assert_awaited_once()
    incidents = await store.get_remote_command_security_incidents()
    assert len(incidents) == 1
    assert incidents[0]["channel"] == "whatsapp"
    assert incidents[0]["from_number"] == from_number
    assert incidents[0]["rejection_count"] == 6


async def test_accepted_whatsapp_command_feedback_is_not_rejection_throttled(
    store, fixed_now
):
    from_number = "whatsapp:+2348012345678"
    await _seed_rejected_attempts(
        store,
        channel="whatsapp",
        from_number=from_number,
        now=fixed_now,
    )

    async def handler(command):
        return command_result(
            command,
            status=STATUS_EXECUTED,
            detail="policy refreshed",
            executed=True,
        )

    command = _signed(_payload(now=fixed_now, command_id="wa-accepted-throttle"))
    provider = _InboxWhatsAppProvider([json.dumps(command), "YES"])
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
        remote_command_handler=handler,
    )

    reply = await action.listen_for_response(
        from_number=from_number,
        timeout_seconds=1,
    )

    assert reply == "YES"
    assert provider.sent
    to_number, message = provider.sent[0]
    assert to_number == from_number
    assert "executed" in message
    assert "wa-accepted-throttle" in message


async def test_whatsapp_audits_command_when_verifier_disabled(store, fixed_now):
    command = _payload(now=fixed_now, command_id="wa-disabled")
    provider = _InboxWhatsAppProvider([json.dumps(command), "YES"])
    action = WhatsAppAction(provider=provider, state_store=store)

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "YES"
    rows = await store.get_remote_command_log()
    assert rows[0]["command_id"] == "wa-disabled"
    assert rows[0]["channel"] == "whatsapp"
    assert rows[0]["accepted"] is False
    assert rows[0]["reason"] == "remote_command_verifier_disabled"


async def test_whatsapp_repeated_poll_result_is_audited_once(store, fixed_now):
    command = _signed(_payload(now=fixed_now, command_id="wa-repeat"))
    provider = _RepeatingWhatsAppProvider(json.dumps(command), "YES")
    action = WhatsAppAction(
        provider=provider,
        state_store=store,
        remote_command_verifier=_verifier(),
    )
    action._POLL_INTERVAL_SECONDS = 0

    reply = await action.listen_for_response(
        from_number="whatsapp:+2348012345678",
        timeout_seconds=1,
    )

    assert reply == "YES"
    rows = await store.get_remote_command_log()
    assert len([row for row in rows if row["command_id"] == "wa-repeat"]) == 1
    assert rows[0]["accepted"] is True


@pytest.mark.parametrize(
    "overrides, reason",
    [
        ({"command_id": "cmd-\ud800"}, "invalid_encoding"),
        ({"command": "UPDATE_\udc00"}, "invalid_encoding"),
        ({"args": {"k\ud800": 1}}, "invalid_encoding"),
        ({"issued_at_ms": float("inf")}, "invalid_timestamp"),
        ({"issued_at_ms": 10**30}, "invalid_timestamp"),
        ({"signature": "hmac-sha256:\u00e9"}, "invalid_signature"),
        ({"signature": 5}, "invalid_signature"),
    ],
    ids=[
        "surrogate command_id",
        "surrogate command",
        "surrogate args key",
        "infinite timestamp",
        "timestamp past int64",
        "non-ASCII signature",
        "non-string signature",
    ],
)
async def test_hostile_commands_are_refused_and_still_audited(
    store, fixed_now, overrides, reason
):
    payload = _payload(now=fixed_now)
    payload.update(overrides)
    before = len(await store.get_remote_command_log(limit=500))

    result = await _verifier().verify(payload, state_store=store)

    assert result.accepted is False
    assert result.reason == reason
    # Refusals feed the throttle and lockout, so each one must be recorded.
    assert len(await store.get_remote_command_log(limit=500)) == before + 1


async def test_a_command_the_verifier_cannot_judge_is_refused_and_audited(
    store, fixed_now, monkeypatch
):
    verifier = _verifier()
    monkeypatch.setattr(
        verifier, "_verify", AsyncMock(side_effect=RuntimeError("verifier broke"))
    )
    before = len(await store.get_remote_command_log(limit=500))

    result = await verifier.verify(_payload(now=fixed_now), state_store=store)

    assert result.accepted is False
    assert result.reason == "verifier_error"
    assert len(await store.get_remote_command_log(limit=500)) == before + 1


async def test_an_out_of_range_timestamp_is_audited_as_null_not_clamped(
    store, fixed_now
):
    payload = _payload(now=fixed_now, command_id="cmd-huge-ts")
    payload["issued_at_ms"] = 2**64

    result = await _verifier().verify(payload, state_store=store)

    assert result.reason == "invalid_timestamp"
    rows = [
        row
        for row in await store.get_remote_command_log(limit=500)
        if row["command_id"] == "cmd-huge-ts"
    ]
    assert len(rows) == 1
    assert rows[0]["issued_at_ms"] is None
