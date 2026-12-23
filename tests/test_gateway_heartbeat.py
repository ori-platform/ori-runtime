# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

import pytest

import ori.gateway.heartbeat as heartbeat_module
from ori.gateway.heartbeat import (
    _HEARTBEAT_MESSAGE_TYPE,
    MqttGatewayHeartbeatSubscriber,
)
from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
)
from ori.utils.time_utils import now_ms as _now_ms
from tests.gateway_auth_helpers import cache_for

# ── helpers ───────────────────────────────────────────────────────────────────


class _FakePostureTracker:
    """Minimal posture-tracker stand-in that records record_gateway_heartbeat calls."""

    def __init__(self) -> None:
        self.recorded: list[int] = []

    def record_gateway_heartbeat(self, timestamp_ms: int | None = None) -> None:
        self.recorded.append(timestamp_ms if timestamp_ms is not None else 0)


#: Structural double for the declared parameter type.
_fakeposturetracker: Any = _FakePostureTracker


def _auth(
    *, max_skew_ms: int = 5_000, replay_ttl_ms: int = 5_000
) -> GatewayMessageAuthenticator:
    return GatewayMessageAuthenticator(
        GatewayMessageAuthConfig(
            shared_secret="site-test-secret",
            max_skew_ms=max_skew_ms,
            replay_ttl_ms=replay_ttl_ms,
        ),
        replay_cache=cache_for(
            GatewayMessageAuthConfig(
                shared_secret="site-test-secret",
                max_skew_ms=max_skew_ms,
                replay_ttl_ms=replay_ttl_ms,
            )
        ),
    )


def _subscriber(
    posture_tracker=None,
    *,
    device_id: str = "dev-01",
    broker_url: str = "mqtt://localhost",
    authenticator=None,
    client_factory=None,
):
    return MqttGatewayHeartbeatSubscriber(
        broker_url=broker_url,
        posture_tracker=posture_tracker or _fakeposturetracker(),
        device_id=device_id,
        authenticator=authenticator,
        client_factory=client_factory or (lambda **_: _FakeClient()),
    )


def _heartbeat_payload(
    status="healthy",
    uptime_s=12.5,
    provider="echo",
    timestamp_ms=1_000_000,
) -> bytes:
    return json.dumps(
        {
            "status": status,
            "uptime_s": uptime_s,
            "provider": provider,
            "timestamp_ms": timestamp_ms,
        }
    ).encode()


def _message(payload: bytes) -> SimpleNamespace:
    return SimpleNamespace(payload=payload)


class _FakeClient:
    """Minimal paho.mqtt.Client stand-in sufficient for heartbeat subscriber tests."""

    def __init__(self):
        self.on_connect = None
        self.on_message = None
        self.on_subscribe: Any = None
        self.subscribed: list[str] = []
        self.connected: tuple | None = None
        self.loop_started = False
        self.loop_stopped = False
        self.disconnected = False
        self._connect_rc = 0

    def username_pw_set(self, username, password):
        pass

    def tls_set_context(self, context):
        pass

    def connect(self, host, port, keepalive):
        self.connected = (host, port, keepalive)
        if self.on_connect is not None:
            self.on_connect(self, None, None, self._connect_rc)

    def subscribe(self, topic, qos=0):
        self.subscribed.append(topic)
        if self.on_subscribe is not None:
            self.on_subscribe(self, None, 1, [qos], None)
        return (0, 1)

    def loop_start(self):
        self.loop_started = True

    def loop_stop(self):
        self.loop_stopped = True

    def disconnect(self):
        self.disconnected = True


# ── _on_message → posture tracker update tests ───────────────────────────────
#
# _on_message posts to the event loop via call_soon_threadsafe, so each async
# test must await asyncio.sleep(0) once to let the scheduled callback execute.


async def test_valid_heartbeat_calls_record_gateway_heartbeat(monkeypatch):
    """Recorded at the receive time; the gateway's own clock decides nothing."""
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 123_000)
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(_heartbeat_payload(timestamp_ms=9_876_543)))
    await asyncio.sleep(0)

    assert len(tracker.recorded) == 1
    assert tracker.recorded[0] == 123_000


async def test_degraded_status_still_updates_posture():
    """A gateway reporting 'degraded' is still alive — posture must be updated."""
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(_heartbeat_payload(status="degraded")))
    await asyncio.sleep(0)

    assert len(tracker.recorded) == 1


async def test_unknown_status_still_updates_posture(monkeypatch):
    """Forward-compatibility: unknown status values must not suppress posture update."""
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 7_000)
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    payload = json.dumps(
        {"status": "future_unknown_status", "timestamp_ms": 5}
    ).encode()
    sub._on_message(None, None, _message(payload))
    await asyncio.sleep(0)

    assert len(tracker.recorded) == 1
    assert tracker.recorded[0] == 7_000


async def test_missing_timestamp_ms_falls_back_to_now(monkeypatch):
    """When timestamp_ms is absent the subscriber uses the local clock."""
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 42_000)

    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    payload = json.dumps({"status": "healthy", "uptime_s": 1.0}).encode()
    sub._on_message(None, None, _message(payload))
    await asyncio.sleep(0)

    assert tracker.recorded[0] == 42_000


async def test_non_numeric_timestamp_ms_falls_back_to_now(monkeypatch):
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 99_000)

    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    payload = json.dumps({"status": "healthy", "timestamp_ms": "not-a-number"}).encode()
    sub._on_message(None, None, _message(payload))
    await asyncio.sleep(0)

    assert tracker.recorded[0] == 99_000


async def test_malformed_json_silently_discarded():
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(b"not json at all {{{"))
    await asyncio.sleep(0)

    assert tracker.recorded == []


async def test_non_dict_json_silently_discarded():
    """A JSON array or scalar must be discarded — only objects are valid."""
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(b'["healthy", 12.5]'))
    await asyncio.sleep(0)
    sub._on_message(None, None, _message(b"null"))
    await asyncio.sleep(0)

    assert tracker.recorded == []


async def test_empty_payload_silently_discarded():
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(b""))
    await asyncio.sleep(0)

    assert tracker.recorded == []


def test_message_before_loop_set_logs_warning(caplog):
    """Messages received before serve_until() is called must be safely discarded."""
    sub = _subscriber()
    assert sub._loop is None

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        sub._on_message(None, None, _message(_heartbeat_payload()))

    assert "before event loop ready" in caplog.text


# ── authentication tests ──────────────────────────────────────────────────────


async def test_auth_disabled_accepts_unsigned_heartbeat():
    """No authenticator set → unsigned heartbeats update posture without auth block."""
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=None)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(_heartbeat_payload()))
    await asyncio.sleep(0)

    assert len(tracker.recorded) == 1


async def test_auth_enabled_accepts_valid_signed_heartbeat():
    """Valid HMAC envelope → heartbeat updates posture."""
    authenticator = _auth()
    raw = json.loads(_heartbeat_payload().decode())
    signed = authenticator.sign(
        raw,
        message_type=_HEARTBEAT_MESSAGE_TYPE,
        signed_at_ms=_now_ms(),
        topic_device_id="dev-01",
    )

    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=_auth())
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(json.dumps(signed).encode()))
    await asyncio.sleep(0)

    assert len(tracker.recorded) == 1


@pytest.mark.parametrize("signed_for", ["dev-02", ""])
async def test_a_heartbeat_signed_for_another_device_is_refused(signed_for, caplog):
    """gateway-api/v3: a heartbeat verifies only under this device's binding.
    One signed for a sibling, or v2's empty-device broadcast, is refused even
    under the same secret."""
    raw = json.loads(_heartbeat_payload().decode())
    signer = _auth()
    signed = (
        signer.sign(
            raw,
            message_type=_HEARTBEAT_MESSAGE_TYPE,
            signed_at_ms=_now_ms(),
            topic_device_id=signed_for,
        )
        if signed_for
        else _v2_broadcast(signer, raw)
    )
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=_auth())
    sub._loop = asyncio.get_running_loop()

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        sub._on_message(None, None, _message(json.dumps(signed).encode()))
        await asyncio.sleep(0)

    assert tracker.recorded == []
    assert "rejected heartbeat" in caplog.text


def _v2_broadcast(
    signer: GatewayMessageAuthenticator, raw: dict[str, Any]
) -> dict[str, Any]:
    """A heartbeat signed as gateway-api/v2 did: an empty `device_id`."""
    signed_at = _now_ms()
    signature = signer._signature(
        payload=raw,
        message_type=_HEARTBEAT_MESSAGE_TYPE,
        device_id="",
        signed_at_ms=signed_at,
    )
    return {
        **raw,
        "auth": {
            "scheme": "hmac-sha256",
            "signed_at_ms": signed_at,
            "signature": signature,
        },
    }


async def test_auth_enabled_rejects_unsigned_heartbeat(caplog):
    """Auth enabled but no auth block in payload → discarded with WARNING."""
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=_auth())
    sub._loop = asyncio.get_running_loop()

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        sub._on_message(None, None, _message(_heartbeat_payload()))
        await asyncio.sleep(0)

    assert tracker.recorded == []
    assert "rejected heartbeat" in caplog.text


async def test_auth_enabled_rejects_tampered_payload(caplog):
    """Valid signature over original payload, then field mutated → invalid_signature."""
    authenticator = _auth()
    raw = json.loads(_heartbeat_payload().decode())
    signed = authenticator.sign(
        raw,
        message_type=_HEARTBEAT_MESSAGE_TYPE,
        signed_at_ms=10_000,
        topic_device_id="dev-01",
    )
    signed["uptime_s"] = 9999.0  # tamper after signing

    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=_auth())
    sub._loop = asyncio.get_running_loop()

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        with patch.object(heartbeat_module, "now_ms", return_value=10_000):
            sub._on_message(None, None, _message(json.dumps(signed).encode()))
            await asyncio.sleep(0)

    assert tracker.recorded == []
    assert "rejected heartbeat" in caplog.text


async def test_auth_enabled_rejects_replayed_heartbeat(caplog):
    """Same signed heartbeat delivered twice → second delivery rejected as replay."""
    authenticator = _auth()
    raw = json.loads(_heartbeat_payload().decode())
    signed = authenticator.sign(
        raw,
        message_type=_HEARTBEAT_MESSAGE_TYPE,
        signed_at_ms=_now_ms(),
        topic_device_id="dev-01",
    )
    signed_bytes = json.dumps(signed).encode()

    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=authenticator)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(signed_bytes))
    await asyncio.sleep(0)

    assert len(tracker.recorded) == 1

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        sub._on_message(None, None, _message(signed_bytes))
        await asyncio.sleep(0)

    assert len(tracker.recorded) == 1  # second delivery rejected
    assert "rejected heartbeat" in caplog.text


async def test_auth_enabled_rejects_stale_heartbeat(caplog):
    """Heartbeat signed beyond max_skew_ms in the past → stale_timestamp."""
    authenticator = _auth(max_skew_ms=1_000)
    raw = json.loads(_heartbeat_payload().decode())
    signed = authenticator.sign(
        raw,
        message_type=_HEARTBEAT_MESSAGE_TYPE,
        signed_at_ms=0,
        topic_device_id="dev-01",
    )

    tracker = _fakeposturetracker()
    sub = _subscriber(tracker, authenticator=authenticator)
    sub._loop = asyncio.get_running_loop()

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        with patch.object(heartbeat_module, "now_ms", return_value=10_000):
            sub._on_message(None, None, _message(json.dumps(signed).encode()))
            await asyncio.sleep(0)

    assert tracker.recorded == []
    assert "rejected heartbeat" in caplog.text


# ── _on_connect unit tests ────────────────────────────────────────────────────


async def _connect(sub, fake):
    from ori.gateway.mqtt_retry import MqttSession

    session = MqttSession(
        asyncio.get_running_loop(),
        log=heartbeat_module.logger,
        service="gateway-heartbeat",
    )
    await sub._connect(session)
    await asyncio.sleep(0)
    return session


async def test_a_granted_subscription_brings_the_session_up():
    fake = _FakeClient()
    sub = _subscriber(client_factory=lambda **_: fake)

    session = await _connect(sub, fake)

    assert fake.subscribed == ["ori/dev-01/gateway/health"]
    assert session.connected and not session.lost.is_set()


async def test_a_refused_connection_does_not_subscribe(caplog):
    fake = _FakeClient()
    fake._connect_rc = 5
    sub = _subscriber(client_factory=lambda **_: fake)

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        session = await _connect(sub, fake)

    assert fake.subscribed == []
    assert not session.connected and session.lost.is_set()
    assert "connect failed" in caplog.text


@pytest.mark.parametrize("refusal", [0x80, 0x87, 3, []])
async def test_a_refused_subscription_is_not_up(caplog, refusal):
    """SUBACK refusing the health topic ends the session, naming topic and code."""
    fake = _FakeClient()

    def refuse(topic, qos=0):
        fake.subscribed.append(topic)
        fake.on_subscribe(fake, None, 1, refusal if refusal == [] else [refusal], None)
        return (0, 1)

    fake.subscribe = refuse
    sub = _subscriber(client_factory=lambda **_: fake)

    with caplog.at_level(logging.WARNING, logger="ori.gateway.heartbeat"):
        session = await _connect(sub, fake)

    assert not session.connected and not session.ever_connected
    assert session.lost.is_set()
    assert "refused subscription to ori/dev-01/gateway/health" in caplog.text


# ── serve_until integration tests ────────────────────────────────────────────


async def test_serve_until_connects_subscribes_and_stops():
    fake = _FakeClient()
    sub = _subscriber(client_factory=lambda **_: fake)
    shutdown = asyncio.Event()

    async def _stop():
        await asyncio.sleep(0)
        shutdown.set()

    await asyncio.gather(sub.serve_until(shutdown), _stop())

    assert fake.connected == ("localhost", 1883, 60)
    assert fake.subscribed == ["ori/dev-01/gateway/health"]
    assert fake.loop_started is True
    assert fake.loop_stopped is True
    assert fake.disconnected is True


async def test_serve_until_tls_applies_context():
    """mqtts:// scheme must trigger TLS context creation on the paho client."""
    fake = _FakeClient()
    tls_contexts: list = []
    original_tls_set = fake.tls_set_context

    def _capture_tls(ctx):
        tls_contexts.append(ctx)
        original_tls_set(ctx)

    cast(Any, fake).tls_set_context = _capture_tls

    sub = MqttGatewayHeartbeatSubscriber(
        broker_url="mqtts://localhost",
        posture_tracker=_fakeposturetracker(),
        device_id="dev-01",
        client_factory=lambda **_: fake,
    )
    shutdown = asyncio.Event()

    async def _stop():
        await asyncio.sleep(0)
        shutdown.set()

    await asyncio.gather(sub.serve_until(shutdown), _stop())

    assert len(tls_contexts) == 1
    assert tls_contexts[0] is not None


async def test_serve_until_heartbeat_updates_posture_tracker(monkeypatch):
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 3_100_000)
    """End-to-end: MQTT heartbeat → posture tracker updated directly."""
    from ori.reasoning.capability_posture import CapabilityPostureTracker

    tracker = CapabilityPostureTracker(gateway_heartbeat_ttl_seconds=60)

    class _ActiveFakeClient(_FakeClient):
        def loop_start(self):
            super().loop_start()
            if self.on_message is not None:
                self.on_message(
                    self, None, _message(_heartbeat_payload(timestamp_ms=3_000_000))
                )

    sub = MqttGatewayHeartbeatSubscriber(
        broker_url="mqtt://localhost",
        posture_tracker=tracker,
        device_id="dev-01",
        client_factory=lambda **_: _ActiveFakeClient(),
    )
    shutdown = asyncio.Event()

    async def _stop():
        # One yield: call_soon_threadsafe schedules a direct synchronous call.
        await asyncio.sleep(0)
        shutdown.set()

    await asyncio.gather(sub.serve_until(shutdown), _stop())

    assert tracker._last_gateway_heartbeat_ms == 3_100_000


# ── paho unavailable guard ────────────────────────────────────────────────────


def test_paho_unavailable_raises():
    with patch.object(heartbeat_module, "_PAHO_AVAILABLE", False):
        with pytest.raises(RuntimeError, match="paho-mqtt is not installed"):
            MqttGatewayHeartbeatSubscriber(
                broker_url="mqtt://localhost",
                posture_tracker=_fakeposturetracker(),
                device_id="dev-01",
            )


@pytest.mark.parametrize("raw", [b"Infinity", b"-Infinity"])
async def test_a_non_finite_literal_heartbeat_is_refused_and_records_nothing(
    monkeypatch, raw
):
    """gateway-api/v2 Payload Member Rule: not JSON, so nothing is read."""
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(
        None, None, _message(b'{"status": "healthy", "timestamp_ms": ' + raw + b"}")
    )
    await asyncio.sleep(0)

    assert tracker.recorded == []


@pytest.mark.parametrize("raw", [b"1e400", b"-1e400", b"9" * 5000])
async def test_a_timestamp_int_cannot_hold_falls_back_to_now(monkeypatch, raw):
    """int() raises OverflowError for these; raised on paho's thread it would
    stop the heartbeat route silently."""
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 99_000)
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(
        None, None, _message(b'{"status": "healthy", "timestamp_ms": ' + raw + b"}")
    )
    await asyncio.sleep(0)

    assert tracker.recorded[0] == 99_000


async def test_a_heartbeat_from_the_far_future_does_not_hold_the_gateway_reachable(
    monkeypatch,
):
    """A gateway clock ahead by any amount must not outlive the gateway."""
    from ori.reasoning import capability_posture

    clock = [1_000_000]
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: clock[0])
    monkeypatch.setattr(capability_posture, "now_ms", lambda: clock[0])
    monkeypatch.setattr(capability_posture, "monotonic_ms", lambda: clock[0])
    tracker = capability_posture.CapabilityPostureTracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(_heartbeat_payload(timestamp_ms=2**62)))
    await asyncio.sleep(0)

    assert tracker._last_gateway_heartbeat_ms == 1_000_000
    clock[0] += 60 * 60 * 1000
    assert tracker._is_gateway_reachable() is False


async def test_a_status_nested_past_the_recursion_limit_is_not_read(monkeypatch):
    """An interpreter that parses it would raise from str() on paho's thread."""
    nested: object = "x"
    for _ in range(200_000):
        nested = [nested]
    # Past the rule's own depth bound, so the parser that follows admission is
    # stood in for: this guards what the heartbeat reads, not the parse.
    monkeypatch.setattr(
        "ori.security.payload_members.json.loads",
        lambda *_args, **_kwargs: {"status": nested},
    )
    monkeypatch.setattr(heartbeat_module, "now_ms", lambda: 5_000)
    tracker = _fakeposturetracker()
    sub = _subscriber(tracker)
    sub._loop = asyncio.get_running_loop()

    sub._on_message(None, None, _message(b"{}"))
    await asyncio.sleep(0)

    assert tracker.recorded == [5_000]
