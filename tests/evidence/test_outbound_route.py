# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The route carrying evidence artifacts to the courier, per gateway-api/v1.

Retention is the property under test. A PUBACK retires nothing; a `queued`
acknowledgement retires a checkpoint but never an envelope; and only bytes the
gateway can verify were signed by this device ever leave.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import pathlib
import threading
from typing import Any, cast

import pytest

from ori.gateway.evidence_outbound import (
    ARTIFACT_DELIVERY_ENVELOPE,
    EVIDENCE_OUTBOUND_ACK_MESSAGE_TYPE,
    RETRY_BACKOFF_MAX_S,
    RETRY_INTERVAL_S,
    ROUTED_APPLIED,
    ROUTED_IGNORED,
    ROUTED_REFUSED,
    EvidenceOutboundAckRouter,
    MqttEvidenceOutboundPublisher,
    artifact_digest,
    carriage_payload,
    retry_due,
)
from ori.security.evidence.bound import BoundOutboundQueue
from ori.security.evidence.chain import EvidenceChain, attestation_event_id
from ori.security.evidence.device_key import EvidenceDeviceKey
from ori.security.evidence.executor import EvidenceExecutor
from ori.security.evidence.ledger import (
    OUTBOX_CHECKPOINT,
    RETIRE_QUEUED,
    RETIRE_REFUSED,
    EvidenceDeliveryLedger,
)
from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
    GatewayReplayCache,
)
from tests.waiting import DEADLINE_S, wait_until

DEVICE = "energy-monitor-ikeja-01"
ENVELOPE_SECRET = "site-envelope-secret"
VECTOR = (
    pathlib.Path(__file__).resolve().parent.parent
    / "vectors"
    / "gateway_api"
    / "outbound-evidence.json"
)

pytestmark = pytest.mark.usefixtures("state_database_files")


class Rig:
    """A real ledger on its own thread, reached only through the façade."""

    def __init__(self, tmp_path: pathlib.Path) -> None:
        self.executor = EvidenceExecutor()
        self.key = EvidenceDeviceKey.load_or_create(tmp_path / "k.key", "secret")
        self.chain = EvidenceChain(tmp_path / "chain.db", self.key, DEVICE)
        self.ledger = self.executor.run(
            lambda: EvidenceDeliveryLedger(
                tmp_path / "ledger.db",
                self.key,
                DEVICE,
                anchor_epoch_id="epoch-1",
                key_id="key-1",
            )
        )
        self.outbox = BoundOutboundQueue(self.executor, self.ledger)

    def seal(self, action_log_id: int, *, handed_off: bool = False) -> dict[str, Any]:
        row = self.chain.append(
            event_id=attestation_event_id(DEVICE, action_log_id),
            event_type="SAFETY_ACTION_EXECUTED",
            emitted_at_ms=1751500800000,
            payload={"kind": "runtime_action", "action_log_id": action_log_id},
            created_at_ms=1751500800040,
        )
        sealed = dict(
            self.executor.run(self.ledger.seal, row, sealed_at_ms=1751500800500)
        )
        if handed_off:
            # What the publisher records before the bytes leave.
            self.executor.run(
                self.ledger.record_attempt, sealed["local_seq"], at_ms=1, failure=None
            )
        return sealed

    def queue_checkpoint(self) -> dict[str, Any]:
        return dict(self.executor.run(self.ledger.issue_checkpoint, issued_at_ms=5))

    def hand_off(self, digest: str) -> None:
        """Record the attempt the publisher records before a copy leaves."""
        self.executor.run(self.ledger.note_artifact_attempt, digest, at_ms=2)

    def envelope(self, local_seq: int) -> dict[str, Any]:
        row = self.executor.run(self.ledger.find_by_local_seq, local_seq)
        assert row is not None
        return dict(row)

    def artifact(self, digest: str) -> dict[str, Any] | None:
        row = self.executor.run(self.ledger.find_artifact, digest)
        return None if row is None else dict(row)

    def failures(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.executor.run(self.ledger.local_failures)]

    def close(self) -> None:
        self.chain.close()
        self.executor.close(teardown=self.ledger.close)


@pytest.fixture
def rig(tmp_path):
    rig = Rig(tmp_path)
    yield rig
    rig.close()


_CONFIG = GatewayMessageAuthConfig(shared_secret=ENVELOPE_SECRET)


def _cache(config: GatewayMessageAuthConfig, **kwargs: Any) -> GatewayReplayCache:
    """A replay cache whose start floor precedes this file's synthetic clocks."""
    return GatewayReplayCache(
        ttl_ms=config.replay_ttl_ms,
        max_skew_ms=config.max_skew_ms,
        start_ms=0,
        **kwargs,
    )


def _auth(secret: str = ENVELOPE_SECRET) -> GatewayMessageAuthenticator:
    config = GatewayMessageAuthConfig(shared_secret=secret)
    return GatewayMessageAuthenticator(config, replay_cache=_cache(config))


def _ack(
    artifact_type: str,
    digest: str,
    *,
    outcome: str = "queued",
    reason: str = "",
    device_id: str = DEVICE,
    secret: str | None = ENVELOPE_SECRET,
    signed_at_ms: int = 1787000003000,
) -> dict[str, Any]:
    payload = {
        "device_id": device_id,
        "artifact_type": artifact_type,
        "artifact_digest": digest,
        "outcome": outcome,
        "reason": reason,
        "acknowledged_at_ms": 1787000003000,
    }
    if secret is None:
        return payload
    return _auth(secret).sign(
        payload,
        message_type=EVIDENCE_OUTBOUND_ACK_MESSAGE_TYPE,
        signed_at_ms=signed_at_ms,
    )


def _router(rig: Rig, *, authenticated: bool = True) -> EvidenceOutboundAckRouter:
    return EvidenceOutboundAckRouter(
        device_id=DEVICE,
        outbox=rig.outbox,
        message_auth=_auth() if authenticated else None,
        now=lambda: 1787000004000,
    )


# --------------------------------------------------------------------------
# Carriage
# --------------------------------------------------------------------------


def test_the_carriage_reproduces_the_published_fixture():
    vector = json.loads(VECTOR.read_text())
    case = next(c for c in vector["cases"] if c["name"] == "checkpoint_carriage")
    wire = bytes.fromhex(case["decoded_artifact_hex"])
    payload = json.loads(carriage_payload(DEVICE, "checkpoint", wire))
    assert payload == case["payload"]
    assert base64.b64decode(payload["artifact_b64"], validate=True) == wire
    assert artifact_digest(wire) == case["artifact_digest"]


def test_the_carriage_refuses_a_type_the_courier_does_not_accept():
    with pytest.raises(ValueError):
        carriage_payload(DEVICE, "commissioning_authorization", b"{}")


def test_retry_backoff_doubles_and_caps():
    assert retry_due(0, None, at_ms=0)
    assert not retry_due(1, 0, at_ms=int(RETRY_INTERVAL_S * 1000) - 1)
    assert retry_due(1, 0, at_ms=int(RETRY_INTERVAL_S * 1000))
    assert not retry_due(2, 0, at_ms=int(RETRY_INTERVAL_S * 2000) - 1)
    assert retry_due(2, 0, at_ms=int(RETRY_INTERVAL_S * 2000))
    assert not retry_due(20, 0, at_ms=int(RETRY_BACKOFF_MAX_S * 1000) - 1)
    assert retry_due(20, 0, at_ms=int(RETRY_BACKOFF_MAX_S * 1000))


# --------------------------------------------------------------------------
# Acknowledgements
# --------------------------------------------------------------------------


async def test_the_published_acknowledgement_retires_the_published_checkpoint(rig):
    """The vendored gateway-api fixture, end to end through the router."""
    vector = json.loads(VECTOR.read_text())
    carriage = next(c for c in vector["cases"] if c["name"] == "checkpoint_carriage")
    ack = next(c for c in vector["cases"] if c["name"] == "queued_acknowledgement")
    wire = bytes.fromhex(carriage["decoded_artifact_hex"])
    queued = rig.executor.run(
        rig.ledger.queue_artifact, OUTBOX_CHECKPOINT, wire, created_at_ms=1
    )
    assert queued["artifact_digest"] == ack["payload"]["artifact_digest"]
    rig.hand_off(queued["artifact_digest"])

    router = EvidenceOutboundAckRouter(
        device_id=DEVICE,
        outbox=rig.outbox,
        message_auth=_auth(vector["shared_secret"]),
        now=lambda: ack["signed_at_ms"] + 1,
    )
    routed = await router.handle_ack(json.dumps(ack["payload"]).encode())
    assert routed.outcome == ROUTED_APPLIED, routed
    retired = rig.artifact(queued["artifact_digest"])
    assert retired is not None and retired["retire_outcome"] == RETIRE_QUEUED


async def test_a_queued_acknowledgement_retires_a_checkpoint_once(rig):
    queued = rig.queue_checkpoint()
    rig.hand_off(queued["artifact_digest"])
    router = _router(rig)
    first_ack = _ack("checkpoint", queued["artifact_digest"])
    first = await router.handle_ack(first_ack)
    assert first.outcome == ROUTED_APPLIED
    replayed = await router.handle_ack(first_ack)
    assert replayed.outcome == ROUTED_REFUSED, "a byte-identical replay is refused"
    # A republish draws a newly signed acknowledgement from the courier.
    again = await router.handle_ack(
        _ack("checkpoint", queued["artifact_digest"], signed_at_ms=1787000003500)
    )
    assert again.outcome == ROUTED_APPLIED
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None
    assert artifact["retired_at_ms"] == 1787000004000
    assert artifact["retire_outcome"] == RETIRE_QUEUED


async def test_a_queued_acknowledgement_never_marks_custody_on_an_envelope(rig):
    sealed = rig.seal(1, handed_off=True)
    routed = await _router(rig).handle_ack(
        _ack(ARTIFACT_DELIVERY_ENVELOPE, sealed["envelope_digest"])
    )
    assert routed.outcome == ROUTED_APPLIED
    after = rig.envelope(int(sealed["local_seq"]))
    assert after["custody_state"] == "none"
    assert after["attempts"] == 1  # the handoff alone; the answer adds none
    assert (await rig.outbox.awaiting_custody()) != []


async def test_a_full_queue_defers_without_dropping(rig):
    sealed = rig.seal(1, handed_off=True)
    queued = rig.queue_checkpoint()
    rig.hand_off(queued["artifact_digest"])
    router = _router(rig)
    for artifact_type, digest in (
        (ARTIFACT_DELIVERY_ENVELOPE, sealed["envelope_digest"]),
        ("checkpoint", queued["artifact_digest"]),
    ):
        routed = await router.handle_ack(
            _ack(artifact_type, digest, outcome="refused", reason="queue_full")
        )
        assert routed.outcome == ROUTED_APPLIED and routed.reason == "queue_full"
    envelope = rig.envelope(int(sealed["local_seq"]))
    # The handoff, and the deferral the queue-full answer records.
    assert envelope["attempts"] == 2 and envelope["courier_answer"] == "queue_full"
    assert envelope["custody_state"] == "none"
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None
    # One handoff, and the deferral counted as a further attempt.
    assert artifact["retired_at_ms"] is None and artifact["attempts"] == 2
    assert rig.failures() == []


@pytest.mark.parametrize("reason", ["malformed", "binding_mismatch"])
async def test_a_refused_envelope_is_recorded_as_a_local_delivery_failure(rig, reason):
    sealed = rig.seal(1, handed_off=True)
    routed = await _router(rig).handle_ack(
        _ack(
            ARTIFACT_DELIVERY_ENVELOPE,
            sealed["envelope_digest"],
            outcome="refused",
            reason=reason,
        )
    )
    assert routed.outcome == ROUTED_APPLIED
    failures = rig.failures()
    assert [f["local_seq"] for f in failures] == [sealed["local_seq"]]
    assert failures[0]["reason"] == "refused"
    assert rig.envelope(int(sealed["local_seq"]))["custody_state"] == "none"


async def test_a_refusal_episode_is_recorded_once_while_retries_continue(rig):
    sealed = rig.seal(1, handed_off=True)
    local_seq = int(sealed["local_seq"])
    router = _router(rig)

    def refusal(signed_at_ms: int) -> dict[str, Any]:
        return _ack(
            ARTIFACT_DELIVERY_ENVELOPE,
            sealed["envelope_digest"],
            outcome="refused",
            reason="malformed",
            signed_at_ms=signed_at_ms,
        )

    await router.handle_ack(refusal(1787000003000))
    await router.handle_ack(refusal(1787000003100))
    await router.handle_ack(refusal(1787000003200))
    assert len(rig.failures()) == 1
    assert rig.envelope(local_seq)["attempts"] == 4  # the handoff and three retries
    assert (await rig.outbox.awaiting_custody()) != [], "still retained for retry"

    # A republish is not an answer, and its transport outcome is its own:
    # neither a clean carriage nor an unreachable broker ends the episode.
    for failure in (None, "unreachable", None):
        await rig.outbox.record_attempt(local_seq, at_ms=1787000003300, failure=failure)
        await router.handle_ack(refusal(1787000003400))
    assert len(rig.failures()) == 1
    assert rig.envelope(local_seq)["courier_answer"] == "refused"

    # A different answer from the courier ends it; a later refusal is new.
    for different, later in (("queue_full", 1787000003500), ("queued", 1787000003700)):
        await router.handle_ack(
            _ack(
                ARTIFACT_DELIVERY_ENVELOPE,
                sealed["envelope_digest"],
                outcome="queued" if different == "queued" else "refused",
                reason="" if different == "queued" else different,
                signed_at_ms=later,
            )
        )
        assert rig.envelope(local_seq)["courier_answer"] == different
        await router.handle_ack(refusal(later + 100))
    assert len(rig.failures()) == 3


async def test_concurrent_refusals_open_one_episode(rig):
    sealed = rig.seal(1, handed_off=True)
    router = _router(rig)
    refusals = [
        _ack(
            ARTIFACT_DELIVERY_ENVELOPE,
            sealed["envelope_digest"],
            outcome="refused",
            reason="malformed",
            signed_at_ms=1787000003000 + n,
        )
        for n in range(8)
    ]
    await asyncio.gather(*(router.handle_ack(r) for r in refusals))
    assert len(rig.failures()) == 1
    assert rig.envelope(int(sealed["local_seq"]))["attempts"] == 9  # handoff + 8


async def test_a_publish_writes_the_transport_outcome_and_never_the_answer(rig):
    sealed = rig.seal(1, handed_off=True)
    local_seq = int(sealed["local_seq"])
    await _router(rig).handle_ack(
        _ack(
            ARTIFACT_DELIVERY_ENVELOPE,
            sealed["envelope_digest"],
            outcome="refused",
            reason="malformed",
        )
    )
    await rig.outbox.record_attempt(local_seq, at_ms=1, failure="unreachable")
    assert rig.envelope(local_seq)["last_failure"] == "unreachable"
    await rig.outbox.record_attempt(local_seq, at_ms=2, failure=None)
    row = rig.envelope(local_seq)
    assert row["last_failure"] is None and row["courier_answer"] == "refused"


@pytest.mark.parametrize("reason", ["malformed", "binding_mismatch"])
async def test_a_refused_checkpoint_is_retired_as_refused(rig, reason):
    queued = rig.queue_checkpoint()
    rig.hand_off(queued["artifact_digest"])
    await _router(rig).handle_ack(
        _ack("checkpoint", queued["artifact_digest"], outcome="refused", reason=reason)
    )
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None and artifact["retire_outcome"] == RETIRE_REFUSED


async def test_an_unsigned_acknowledgement_is_refused_when_auth_is_enabled(rig):
    queued = rig.queue_checkpoint()
    routed = await _router(rig).handle_ack(
        _ack("checkpoint", queued["artifact_digest"], secret=None)
    )
    assert routed.outcome == ROUTED_REFUSED
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None and artifact["retired_at_ms"] is None


async def test_a_forged_acknowledgement_is_refused(rig):
    queued = rig.queue_checkpoint()
    ack = _ack(
        "checkpoint", queued["artifact_digest"], outcome="refused", reason="malformed"
    )
    ack["outcome"] = "queued"
    ack["reason"] = ""
    routed = await _router(rig).handle_ack(json.dumps(ack))
    assert routed.outcome == ROUTED_REFUSED
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None and artifact["retired_at_ms"] is None


async def test_an_acknowledgement_for_another_device_is_refused(rig):
    queued = rig.queue_checkpoint()
    signed_for_other = _ack(
        "checkpoint", queued["artifact_digest"], device_id="another-device"
    )
    assert (await _router(rig).handle_ack(signed_for_other)).outcome == ROUTED_REFUSED
    unsigned_for_other = _ack(
        "checkpoint", queued["artifact_digest"], device_id="another-device", secret=None
    )
    assert (
        await _router(rig, authenticated=False).handle_ack(unsigned_for_other)
    ).outcome == ROUTED_REFUSED


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (
            lambda a: a.update(artifact_type="commissioning_authorization"),
            ROUTED_REFUSED,
        ),
        (lambda a: a.update(artifact_digest="sha256:short"), ROUTED_REFUSED),
        (lambda a: a.update(outcome="stored"), ROUTED_REFUSED),
        (lambda a: a.update(outcome="refused", reason="disk_on_fire"), ROUTED_REFUSED),
        (lambda a: a.update(reason="queue_full"), ROUTED_REFUSED),
        (lambda a: a.update(artifact_digest="sha256:" + "0" * 64), ROUTED_IGNORED),
    ],
)
async def test_malformed_and_unknown_acknowledgements_change_nothing(
    rig, mutate, expected
):
    queued = rig.queue_checkpoint()
    payload = {
        "device_id": DEVICE,
        "artifact_type": "checkpoint",
        "artifact_digest": queued["artifact_digest"],
        "outcome": "queued",
        "reason": "",
        "acknowledged_at_ms": 1,
    }
    mutate(payload)
    signed = _auth().sign(
        payload,
        message_type=EVIDENCE_OUTBOUND_ACK_MESSAGE_TYPE,
        signed_at_ms=1787000003000,
    )
    routed = await _router(rig).handle_ack(signed)
    assert routed.outcome == expected, routed
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None and artifact["retired_at_ms"] is None


async def test_an_acknowledgement_naming_the_wrong_type_for_a_digest_is_ignored(rig):
    queued = rig.queue_checkpoint()
    routed = await _router(rig).handle_ack(
        _ack("anchor_registration", queued["artifact_digest"])
    )
    assert routed.outcome == ROUTED_IGNORED
    artifact = rig.artifact(queued["artifact_digest"])
    assert artifact is not None and artifact["retired_at_ms"] is None


@pytest.mark.parametrize("payload", [b"not json", b"[1]", b"null"])
async def test_unparseable_acknowledgements_are_refused(rig, payload):
    assert (await _router(rig).handle_ack(payload)).outcome == ROUTED_REFUSED


# --------------------------------------------------------------------------
# The publisher
# --------------------------------------------------------------------------


class _Message:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload


class _FakeClient:
    def __init__(self, *, granted_qos: int = 1, publish_failures: int = 0) -> None:
        self.on_connect = None
        self.on_subscribe = None
        self.on_disconnect = None
        self.on_message = None
        self.subscriptions: list[tuple[str, int]] = []
        self.published: list[tuple[str, bytes, int]] = []
        self.disconnected = 0
        self._granted_qos = granted_qos
        self._publish_failures = publish_failures

    def username_pw_set(self, *_args, **_kwargs) -> None:
        pass

    def connect(self, *_args, **_kwargs) -> None:
        pass

    def loop_start(self) -> None:
        if self.on_connect is not None:
            self.on_connect(self, None, None, 0)

    def subscribe(self, topic: str, qos: int = 0):
        self.subscriptions.append((topic, qos))
        if self.on_subscribe is not None:
            self.on_subscribe(self, None, 1, [self._granted_qos], None)
        return (0, 1)

    def publish(self, topic, payload, qos=0, retain=False):
        if self._publish_failures > 0:
            self._publish_failures -= 1
            raise OSError("broker gone")
        self.published.append((topic, payload, qos))

    def deliver(self, payload: dict[str, Any]) -> None:
        assert self.on_message is not None
        self.on_message(self, None, _Message(json.dumps(payload).encode()))

    def loop_stop(self) -> None:
        pass

    def disconnect(self) -> None:
        self.disconnected += 1


def _publisher(
    rig: Rig, client: _FakeClient, **kwargs
) -> MqttEvidenceOutboundPublisher:
    return MqttEvidenceOutboundPublisher(
        broker_url="mqtt://localhost:1883",
        router=_router(rig),
        device_id=DEVICE,
        outbox=rig.outbox,
        client_factory=lambda **_kwargs: client,
        retry_interval_s=kwargs.pop("retry_interval_s", 0.05),
        now=kwargs.pop("now", lambda: 1787000004000),
    )


async def _stop(shutdown: asyncio.Event, task: asyncio.Task[None]) -> None:
    shutdown.set()
    await asyncio.wait_for(task, 2.0)


def _carried(client: _FakeClient) -> list[dict[str, Any]]:
    return [
        json.loads(p) for topic, p, _ in client.published if topic.endswith("/outbound")
    ]


async def test_retained_artifacts_are_carried_as_exact_bytes_at_qos_1(rig):
    sealed = rig.seal(1)
    checkpoint = rig.queue_checkpoint()
    client = _FakeClient()
    publisher = _publisher(rig, client)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(
            lambda: len(_carried(client)) == 2,
            what="len(_carried(client)) == 2",
        )
        assert client.subscriptions == [(f"ori/{DEVICE}/evidence/outbound/ack", 1)]
        assert {qos for _, _, qos in client.published} == {1}
        by_type = {c["artifact_type"]: c for c in _carried(client)}
        envelope_wire = base64.b64decode(by_type["delivery_envelope"]["artifact_b64"])
        assert envelope_wire == sealed["envelope_json"].encode("utf-8")
        assert (
            "sha256:" + hashlib.sha256(envelope_wire).hexdigest()
            == sealed["envelope_digest"]
        )
        checkpoint_wire = base64.b64decode(by_type["checkpoint"]["artifact_b64"])
        assert checkpoint_wire == checkpoint["artifact_json"].encode("utf-8")
        assert all(c["device_id"] == DEVICE for c in _carried(client))
        assert rig.envelope(int(sealed["local_seq"]))["attempts"] == 1
        # Carried is not released: PUBACK retires nothing on either table.
        assert rig.envelope(int(sealed["local_seq"]))["custody_state"] == "none"
        retained = rig.artifact(checkpoint["artifact_digest"])
        assert retained is not None and retained["retired_at_ms"] is None
    finally:
        await _stop(shutdown, task)


async def test_nothing_is_carried_once_the_broker_drops_the_session(rig):
    rig.seal(1)
    client = _FakeClient()
    publisher = _publisher(rig, client, retry_interval_s=60.0)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(
            lambda: len(_carried(client)) == 1,
            what="len(_carried(client)) == 1",
        )
        rig.seal(2)
        # The state `_on_disconnect` leaves before the serve loop tears the
        # client down: the session is gone but the handle still exists.
        assert publisher._session is not None
        publisher._session.set_connected(False)
        assert await publisher.flush(1.0) == 0
        assert len(_carried(client)) == 1
    finally:
        await _stop(shutdown, task)


async def test_a_drain_in_flight_stops_when_the_session_drops(rig):
    """The session can drop between two publishes of one pass; the pass stops there."""
    rig.seal(1)
    rig.seal(2)
    client = _FakeClient()
    publisher = _publisher(rig, client, retry_interval_s=60.0)
    carry = client.publish

    def dropping(topic, payload, qos=0, retain=False):
        carry(topic, payload, qos, retain)
        # The broker drops the session as the first artifact goes out.
        assert client.on_disconnect is not None
        client.on_disconnect(client, None, 7)

    client.publish = dropping  # type: ignore[method-assign]
    publisher._begin_session(client).set_connected(True)
    assert await publisher.drain() == 1
    assert len(_carried(client)) == 1


async def test_nothing_is_published_until_the_broker_grants_the_ack_subscription(rig):
    rig.seal(1)
    client = _FakeClient(granted_qos=0x80)
    publisher = _publisher(rig, client)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await asyncio.sleep(0.2)
        assert _carried(client) == []
        assert not publisher.connected
    finally:
        await _stop(shutdown, task)


async def test_puback_retires_nothing_and_the_envelope_is_republished_after_backoff(
    rig,
):
    sealed = rig.seal(1)
    clock = {"now": 1787000004000}
    client = _FakeClient()
    publisher = _publisher(rig, client, now=lambda: clock["now"])
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(
            lambda: len(_carried(client)) == 1,
            what="len(_carried(client)) == 1",
        )
        await asyncio.sleep(0.2)
        assert len(_carried(client)) == 1, "republished before backoff elapsed"
        clock["now"] += int(RETRY_INTERVAL_S * 1000)
        publisher.nudge()
        await wait_until(
            lambda: len(_carried(client)) == 2,
            what="len(_carried(client)) == 2",
        )
        # The attempt reaches the ledger before the bytes reach the client.
        assert rig.envelope(int(sealed["local_seq"]))["attempts"] == 2
        assert rig.envelope(int(sealed["local_seq"]))["custody_state"] == "none"
    finally:
        await _stop(shutdown, task)


async def test_a_queued_acknowledgement_arriving_on_the_route_retires_the_checkpoint(
    rig,
):
    checkpoint = rig.queue_checkpoint()
    client = _FakeClient()
    publisher = _publisher(rig, client)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(
            lambda: len(_carried(client)) == 1,
            what="len(_carried(client)) == 1",
        )
        client.deliver(_ack("checkpoint", checkpoint["artifact_digest"]))
        await wait_until(
            lambda: (
                (rig.artifact(checkpoint["artifact_digest"]) or {}).get("retired_at_ms")
                is not None
            ),
            what="the checkpoint to retire",
        )
        publisher.nudge()
        await asyncio.sleep(0.2)
        assert len(_carried(client)) == 1, "a retired checkpoint was republished"
    finally:
        await _stop(shutdown, task)


async def test_a_publish_failure_is_recorded_and_the_drain_stops(rig):
    first = rig.seal(1)
    rig.seal(2)
    client = _FakeClient(publish_failures=1)
    publisher = _publisher(rig, client, retry_interval_s=10.0)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        # The attempt is recorded before the publish, its failure after it.
        await wait_until(
            lambda: (
                rig.envelope(int(first["local_seq"]))["last_failure"] == "unreachable"
            ),
            what="the failed publish on the ledger",
        )
        assert rig.envelope(int(first["local_seq"]))["attempts"] == 1
        assert rig.envelope(2)["attempts"] == 0
        assert _carried(client) == []
    finally:
        await _stop(shutdown, task)


async def test_flush_carries_what_is_due_and_returns_the_count(rig):
    rig.seal(1)
    rig.queue_checkpoint()
    client = _FakeClient()
    publisher = _publisher(rig, client, retry_interval_s=60.0)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(lambda: publisher.connected, what="publisher.connected")
        await wait_until(
            lambda: len(_carried(client)) == 2,
            what="len(_carried(client)) == 2",
        )
        rig.queue_checkpoint()
        assert await publisher.flush(1.0) == 0, (
            "an identical checkpoint is one artifact"
        )
        rig.seal(2)
        assert await publisher.flush(1.0) == 1
    finally:
        await _stop(shutdown, task)
    assert await publisher.flush(1.0) == 0, "nothing is carried once disconnected"


# --------------------------------------------------------------------------
# Runtime wiring
# --------------------------------------------------------------------------


class _Cfg:
    class _Gateway:
        def __init__(self, *, enabled: bool, auth: dict) -> None:
            self.enabled = enabled
            self.broker_url = "mqtt://localhost:1883"
            self.tls: dict = {}
            self.auth = auth

    class _Device:
        id = DEVICE
        deployment_profile = "development"

    def __init__(self, *, enabled: bool = True, auth: dict | None = None) -> None:
        self.gateway = _Cfg._Gateway(enabled=enabled, auth=auth or {})
        self.device = _Cfg._Device()


class _StubAttestor:
    def __init__(self, *, available: bool, outbound: object) -> None:
        self.available = available
        self.outbound = outbound


@pytest.mark.parametrize(
    "name, config, attestor",
    [
        (
            "no gateway",
            _Cfg(enabled=False),
            _StubAttestor(available=True, outbound=object()),
        ),
        ("no attestor", _Cfg(), None),
        (
            "attestor unavailable",
            _Cfg(),
            _StubAttestor(available=False, outbound=object()),
        ),
        (
            "attestor without outbox",
            _Cfg(),
            _StubAttestor(available=True, outbound=None),
        ),
    ],
)
def test_the_route_is_not_built_without_somewhere_to_carry_from(name, config, attestor):
    from ori.runtime._evidence_wiring import (
        build_evidence_outbound_publisher as _build_evidence_outbound_publisher,
    )

    assert (
        _build_evidence_outbound_publisher(cast(Any, config), cast(Any, attestor))
        is None
    ), name


def test_the_route_is_built_with_envelope_auth_when_configured(monkeypatch):
    from ori.runtime._evidence_wiring import (
        build_evidence_outbound_publisher as _build_evidence_outbound_publisher,
    )

    monkeypatch.setenv("ORI_TEST_ENVELOPE_SECRET", ENVELOPE_SECRET)
    config = _Cfg(
        auth={"enabled": True, "shared_secret_env": "ORI_TEST_ENVELOPE_SECRET"}
    )
    publisher = _build_evidence_outbound_publisher(
        cast(Any, config), cast(Any, _StubAttestor(available=True, outbound=object()))
    )
    assert publisher is not None
    assert publisher.topic == f"ori/{DEVICE}/evidence/outbound"
    assert publisher.ack_topic == f"ori/{DEVICE}/evidence/outbound/ack"
    assert publisher._router.envelope_authenticated


def test_a_development_runtime_without_gateway_auth_still_carries():
    from ori.runtime._evidence_wiring import (
        build_evidence_outbound_publisher as _build_evidence_outbound_publisher,
    )

    publisher = _build_evidence_outbound_publisher(
        cast(Any, _Cfg(auth={"enabled": False})),
        cast(Any, _StubAttestor(available=True, outbound=object())),
    )
    assert publisher is not None
    assert not publisher._router.envelope_authenticated


class _RecordingAttestor:
    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.checkpoints = 0

    async def issue_checkpoint(self) -> dict[str, Any] | None:
        self.checkpoints += 1
        return {"artifact_type": "checkpoint"}


class _RecordingPublisher:
    def __init__(self) -> None:
        self.flushes: list[float] = []
        self.nudges = 0

    async def flush(self, timeout_s: float) -> int:
        self.flushes.append(timeout_s)
        return 0

    def nudge(self) -> None:
        self.nudges += 1


def _runtime(attestor, publisher):
    from ori.runtime import OriRuntime

    runtime = object.__new__(OriRuntime)
    runtime._evidence_attestor = attestor
    runtime._evidence_outbound_publisher = publisher
    runtime._shutdown_event = asyncio.Event()
    return runtime


async def test_shutdown_retains_a_checkpoint_before_flushing_the_route():
    from ori.runtime import EVIDENCE_SHUTDOWN_FLUSH_TIMEOUT_S

    attestor = _RecordingAttestor()
    publisher = _RecordingPublisher()
    await _runtime(attestor, publisher)._issue_shutdown_checkpoint()
    assert attestor.checkpoints == 1
    assert publisher.flushes == [EVIDENCE_SHUTDOWN_FLUSH_TIMEOUT_S]


@pytest.mark.parametrize(
    "attestor",
    [None, _RecordingAttestor(available=False)],
    ids=["absent", "unavailable"],
)
async def test_shutdown_issues_nothing_without_a_usable_attestor(attestor):
    publisher = _RecordingPublisher()
    await _runtime(attestor, publisher)._issue_shutdown_checkpoint()
    assert publisher.flushes == []
    if attestor is not None:
        assert attestor.checkpoints == 0


async def test_shutdown_retains_the_checkpoint_even_without_a_route():
    attestor = _RecordingAttestor()
    await _runtime(attestor, None)._issue_shutdown_checkpoint()
    assert attestor.checkpoints == 1


async def test_the_checkpoint_loop_issues_on_the_release_owned_interval(monkeypatch):
    from tests.package_layout import patch_runtime

    patch_runtime(monkeypatch, "DEFAULT_CHECKPOINT_INTERVAL_S", 0.02)
    attestor = _RecordingAttestor()
    runtime = _runtime(attestor, None)
    task = asyncio.create_task(runtime._evidence_checkpoint_loop(cast(Any, attestor)))
    await wait_until(
        lambda: attestor.checkpoints >= 3,
        what="attestor.checkpoints >= 3",
    )
    runtime._shutdown_event.set()
    await asyncio.wait_for(task, DEADLINE_S)


async def test_the_checkpoint_loop_issues_nothing_when_shut_down_first():
    attestor = _RecordingAttestor()
    runtime = _runtime(attestor, None)
    runtime._shutdown_event.set()
    await asyncio.wait_for(
        runtime._evidence_checkpoint_loop(cast(Any, attestor)), DEADLINE_S
    )
    assert attestor.checkpoints == 0


async def test_shutdown_drains_what_was_retained_before_closing(rig):
    client = _FakeClient()
    publisher = _publisher(rig, client, retry_interval_s=60.0)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(lambda: publisher.connected, what="publisher.connected")
        checkpoint = rig.queue_checkpoint()
        assert _carried(client) == []
    finally:
        shutdown.set()
        await asyncio.wait_for(task, 2.0)
    carried = _carried(client)
    assert [c["artifact_type"] for c in carried] == ["checkpoint"]
    assert (
        base64.b64decode(carried[0]["artifact_b64"])
        == checkpoint["artifact_json"].encode()
    )
    assert client.disconnected == 1, "the route was closed after the final drain"


async def test_a_flush_overlapping_a_nudged_drain_carries_each_artifact_once(rig):
    release = threading.Event()
    in_flight = threading.Event()

    class _SlowClient(_FakeClient):
        def publish(self, topic, payload, qos=0, retain=False):
            in_flight.set()
            release.wait(2.0)
            return super().publish(topic, payload, qos, retain)

    client = _SlowClient()
    publisher = _publisher(rig, client, retry_interval_s=60.0)
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(lambda: publisher.connected, what="publisher.connected")
        rig.queue_checkpoint()
        publisher.nudge()
        await asyncio.to_thread(in_flight.wait, 2.0)
        flush = asyncio.create_task(publisher.flush(2.0))
        await asyncio.sleep(0.05)
        release.set()
        assert await flush == 0
    finally:
        shutdown.set()
        await asyncio.wait_for(task, 2.0)
    assert [c["artifact_type"] for c in _carried(client)] == ["checkpoint"]
    (row,) = rig.executor.run(rig.ledger.pending_artifacts, 10)
    assert int(row["attempts"]) == 1


async def test_stop_flushes_the_shutdown_checkpoint_while_routes_are_up():
    """The shutdown event tears the routes down, so the flush precedes it."""
    from ori.runtime import OriRuntime

    runtime = OriRuntime(config_path="/unused/ori.yaml")
    seen: dict[str, Any] = {}

    class _Attestor:
        available = True

        async def issue_checkpoint(self):
            seen["issued_while_shutting_down"] = runtime._shutdown_event.is_set()
            return {"artifact_type": "checkpoint"}

        def set_sealed_listener(self, listener):
            pass

        def close(self):
            pass

    class _Publisher:
        async def flush(self, timeout_s: float) -> int:
            seen["flushed_while_shutting_down"] = runtime._shutdown_event.is_set()
            return 1

    runtime._evidence_attestor = cast(Any, _Attestor())
    runtime._evidence_outbound_publisher = cast(Any, _Publisher())
    await runtime.stop()
    assert seen == {
        "issued_while_shutting_down": False,
        "flushed_while_shutting_down": False,
    }
    assert runtime._shutdown_event.is_set()


class _AnsweringClient(_FakeClient):
    """A courier that answers every envelope during the publish, or after it."""

    def __init__(self, answer: dict[str, Any], *, during_publish: bool) -> None:
        super().__init__()
        self.answer = answer
        self.during_publish = during_publish
        self.pending: list[dict[str, Any]] = []

    def publish(self, topic, payload, qos=0, retain=False):
        super().publish(topic, payload, qos, retain)
        if not topic.endswith("/outbound"):
            return
        if self.during_publish:
            self.deliver(self.answer)
        else:
            self.pending.append(self.answer)


@pytest.mark.parametrize("order", ["answer-first", "write-first"])
@pytest.mark.parametrize("reason", ["queue_full", "malformed", "binding_mismatch"])
async def test_a_courier_answer_survives_the_publish_in_either_order(
    rig, monkeypatch, reason, order
):
    sealed = rig.seal(1)
    local_seq = int(sealed["local_seq"])
    stored = "queue_full" if reason == "queue_full" else "refused"
    original = BoundOutboundQueue.record_attempt
    writes: list[int] = []

    async def observed_publish_write(self, seq, *, at_ms, failure):
        if order == "answer-first" and failure is None:
            # Slowed so a write racing the answer would lose; the handoff
            # is recorded before the publish, so the answer still applies.
            await asyncio.sleep(0.2)
        result = await original(self, seq, at_ms=at_ms, failure=failure)
        writes.append(seq)
        return result

    monkeypatch.setattr(BoundOutboundQueue, "record_attempt", observed_publish_write)
    clock = {"now": 1787000004000}
    answer = _ack(
        ARTIFACT_DELIVERY_ENVELOPE,
        sealed["envelope_digest"],
        outcome="refused",
        reason=reason,
    )
    client = _AnsweringClient(answer, during_publish=order == "answer-first")
    publisher = _publisher(rig, client, now=lambda: clock["now"])
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        for carried in (1, 2, 3):
            await wait_until(
                lambda: len(_carried(client)) == carried,
                what="len(_carried(client)) == carried",
            )
            if order == "write-first":
                # The publisher's write has committed; only then does the
                # courier answer.
                await wait_until(
                    lambda: len(writes) == carried,
                    what="len(writes) == carried",
                )
                client.deliver(client.pending.pop())
            await wait_until(
                lambda: (
                    rig.envelope(local_seq)["courier_answer"] == stored
                    and len(writes) == carried
                ),
                what=f"the courier's answer {stored!r} on write {carried}",
            )
            await asyncio.sleep(0.05)
            assert rig.envelope(local_seq)["courier_answer"] == stored
            clock["now"] += int(RETRY_BACKOFF_MAX_S * 1000)
            publisher.nudge()
        expected = 0 if reason == "queue_full" else 1
        assert len(rig.failures()) == expected, "one row per refusal episode"
    finally:
        await _stop(shutdown, task)


@pytest.mark.parametrize("answer", ["refused", "queue_full"])
async def test_a_courier_answer_is_not_a_transport_outcome(rig, answer):
    from ori.security.evidence.ledger import DeliveryLedgerError

    sealed = rig.seal(1)
    with pytest.raises(DeliveryLedgerError, match="courier's answer"):
        await rig.outbox.record_attempt(
            int(sealed["local_seq"]), at_ms=1, failure=answer
        )


async def test_an_answer_that_fails_halfway_leaves_no_failure_row(rig):
    """The gap row and the answer commit together or not at all."""
    sealed = rig.seal(1)
    local_seq = int(sealed["local_seq"])
    await rig.outbox.record_attempt(local_seq, at_ms=0, failure=None)

    def arm() -> None:
        rig.ledger._connection.execute(
            """
            CREATE TRIGGER fail_answer BEFORE UPDATE OF courier_answer
            ON evidence_delivery_ledger
            BEGIN SELECT RAISE(ABORT, 'injected'); END
            """
        )

    rig.executor.run(arm)
    with pytest.raises(Exception, match="injected"):
        await rig.outbox.apply_courier_answer(
            local_seq, answer="refused", at_ms=1, answered_at_ms=1
        )
    assert rig.failures() == []
    rig.executor.run(lambda: rig.ledger._connection.execute("DROP TRIGGER fail_answer"))
    assert await rig.outbox.apply_courier_answer(
        local_seq, answer="refused", at_ms=2, answered_at_ms=2
    )
    assert len(rig.failures()) == 1


def _answer(
    digest: str, outcome: str, reason: str, signed_at_ms: int
) -> dict[str, Any]:
    return _ack(
        ARTIFACT_DELIVERY_ENVELOPE,
        digest,
        outcome=outcome,
        reason=reason,
        signed_at_ms=signed_at_ms,
    )


async def test_a_delayed_older_refusal_does_not_overturn_a_newer_queued(rig):
    sealed = rig.seal(1, handed_off=True)
    local_seq = int(sealed["local_seq"])
    router = _router(rig)
    digest = sealed["envelope_digest"]
    await router.handle_ack(_answer(digest, "queued", "", 1787000003200))
    await router.handle_ack(_answer(digest, "refused", "malformed", 1787000003100))
    row = rig.envelope(local_seq)
    assert (row["courier_answer"], row["courier_answer_at_ms"]) == (
        "queued",
        1787000003200,
    )
    assert rig.failures() == []


async def test_a_delayed_older_queued_does_not_end_a_newer_refusal(rig):
    sealed = rig.seal(1, handed_off=True)
    local_seq = int(sealed["local_seq"])
    router = _router(rig)
    digest = sealed["envelope_digest"]
    await router.handle_ack(_answer(digest, "refused", "malformed", 1787000003200))
    await router.handle_ack(_answer(digest, "queued", "", 1787000003100))
    await router.handle_ack(_answer(digest, "refused", "malformed", 1787000003300))
    assert rig.envelope(local_seq)["courier_answer"] == "refused"
    assert len(rig.failures()) == 1, "the older queued did not end the episode"


@pytest.mark.parametrize("first", ["older", "newer"])
async def test_concurrent_answers_leave_the_newest_standing(rig, first):
    sealed = rig.seal(1, handed_off=True)
    local_seq = int(sealed["local_seq"])
    router = _router(rig)
    digest = sealed["envelope_digest"]
    older = _answer(digest, "queued", "", 1787000003100)
    newer = _answer(digest, "refused", "malformed", 1787000003200)
    pair = [older, newer] if first == "older" else [newer, older]
    await asyncio.gather(*(router.handle_ack(a) for a in pair))
    row = rig.envelope(local_seq)
    assert (row["courier_answer"], row["courier_answer_at_ms"]) == (
        "refused",
        1787000003200,
    )
    assert len(rig.failures()) == 1


async def test_an_unknown_answer_cannot_be_stored_in_a_fresh_ledger(rig):
    import sqlite3

    sealed = rig.seal(1)

    def corrupt() -> None:
        rig.ledger._connection.execute(
            "UPDATE evidence_delivery_ledger SET courier_answer = 'accepted'"
            " WHERE local_seq = ?",
            (int(sealed["local_seq"]),),
        )

    with pytest.raises(sqlite3.IntegrityError):
        rig.executor.run(corrupt)


def _with_signed_at(message: dict[str, Any], value: Any) -> dict[str, Any]:
    tampered = json.loads(json.dumps(message))
    tampered["auth"]["signed_at_ms"] = value
    return tampered


@pytest.mark.parametrize(
    "value", ["1787000003100", 1787000003100.0, True], ids=["string", "float", "bool"]
)
async def test_an_authenticated_time_that_is_not_an_integer_is_refused(rig, value):
    sealed = rig.seal(1)
    router = _router(rig)
    signed = _answer(sealed["envelope_digest"], "refused", "malformed", 1787000003100)
    routed = await router.handle_ack(_with_signed_at(signed, value))
    assert routed.outcome == ROUTED_REFUSED
    assert "invalid_signed_at_ms" in routed.reason
    assert rig.envelope(int(sealed["local_seq"]))["courier_answer"] is None


async def test_a_malformed_time_cannot_reorder_a_delayed_older_answer(rig):
    """The older answer cannot regain control through arrival order."""
    sealed = rig.seal(1, handed_off=True)
    local_seq = int(sealed["local_seq"])
    router = _router(rig)
    digest = sealed["envelope_digest"]
    await router.handle_ack(_answer(digest, "queued", "", 1787000003200))
    older = _answer(digest, "refused", "malformed", 1787000003100)
    await router.handle_ack(_with_signed_at(older, "1787000003100"))
    assert rig.envelope(local_seq)["courier_answer"] == "queued"
    assert rig.failures() == []


@pytest.mark.parametrize("acknowledged_at_ms", [2**63, -(2**63), 2**53])
async def test_a_courier_time_past_the_integer_zone_is_not_stored(
    rig, acknowledged_at_ms
):
    """Unauthenticated, the courier names its own time; past 64 bits the store
    raises from a route that never raises, so the receive time stands in."""
    sealed = rig.seal(1, handed_off=True)
    payload = _ack(
        ARTIFACT_DELIVERY_ENVELOPE,
        sealed["envelope_digest"],
        outcome="refused",
        reason="queue_full",
        secret=None,
    )
    payload["acknowledged_at_ms"] = acknowledged_at_ms

    routed = await _router(rig, authenticated=False).handle_ack(
        json.dumps(payload).encode()
    )

    assert routed.reason == "queue_full"
    stored = rig.envelope(int(sealed["local_seq"]))["courier_answer_at_ms"]
    assert stored is not None and abs(stored) <= 2**53 - 1


RECEIVED_AT = 1787000004000


@pytest.mark.parametrize("acknowledged_at_ms", [RECEIVED_AT + 10**9, 1, RECEIVED_AT])
async def test_an_unauthenticated_courier_time_is_never_the_ordering_time(
    rig, acknowledged_at_ms
):
    """Anything on the site network can send it, so receipt orders the answer."""
    sealed = rig.seal(1, handed_off=True)
    payload = _ack(
        ARTIFACT_DELIVERY_ENVELOPE,
        sealed["envelope_digest"],
        outcome="refused",
        reason="queue_full",
        secret=None,
    )
    payload["acknowledged_at_ms"] = acknowledged_at_ms

    await _router(rig, authenticated=False).handle_ack(json.dumps(payload).encode())

    stored = rig.envelope(int(sealed["local_seq"]))["courier_answer_at_ms"]
    assert stored == RECEIVED_AT


async def test_an_authenticated_signing_time_inside_the_skew_orders_the_answer(rig):
    sealed = rig.seal(1, handed_off=True)
    signed_at = RECEIVED_AT + 1_000
    await _router(rig).handle_ack(
        _ack(
            ARTIFACT_DELIVERY_ENVELOPE,
            sealed["envelope_digest"],
            outcome="refused",
            reason="queue_full",
            signed_at_ms=signed_at,
        )
    )

    stored = rig.envelope(int(sealed["local_seq"]))["courier_answer_at_ms"]
    assert stored == signed_at


@pytest.mark.parametrize(
    "signed_at, expected",
    [
        (RECEIVED_AT + 300_000, RECEIVED_AT + 300_000),
        (RECEIVED_AT + 300_001, RECEIVED_AT),
        (2**53, RECEIVED_AT),
        (True, RECEIVED_AT),
        (None, RECEIVED_AT),
    ],
)
def test_a_signing_time_past_the_skew_or_the_zone_is_replaced_by_receipt(
    rig, signed_at, expected
):
    """Checked by the router itself, not only by the envelope verifier before it."""
    router = _router(rig)
    assert router._message_auth is not None
    assert router._message_auth.max_skew_ms == 300_000
    assert router._answered_at(signed_at, RECEIVED_AT) == expected


async def test_an_auth_block_on_an_unauthenticated_route_orders_nothing(rig):
    """With gateway auth off nothing was verified, whatever the message claims."""
    sealed = rig.seal(1, handed_off=True)
    payload = _ack(
        ARTIFACT_DELIVERY_ENVELOPE,
        sealed["envelope_digest"],
        outcome="refused",
        reason="queue_full",
    )
    payload["auth"]["signed_at_ms"] = RECEIVED_AT + 1_000

    await _router(rig, authenticated=False).handle_ack(json.dumps(payload).encode())

    stored = rig.envelope(int(sealed["local_seq"]))["courier_answer_at_ms"]
    assert stored == RECEIVED_AT


@pytest.mark.parametrize(
    "member", ["artifact_type", "artifact_digest", "outcome", "reason"]
)
async def test_a_member_nested_past_the_recursion_limit_is_refused_outbound(
    rig, member
):
    """str() of it raises from a route that never raises; members are text only."""
    sealed = rig.seal(1)
    payload = _ack(ARTIFACT_DELIVERY_ENVELOPE, sealed["envelope_digest"], secret=None)
    nested: object = "x"
    for _ in range(200_000):
        nested = [nested]
    payload[member] = nested

    routed = await _router(rig, authenticated=False).handle_ack(payload)

    assert routed.outcome == "refused"


async def test_an_acknowledgement_for_nothing_sent_adds_no_replay_state(rig, tmp_path):
    """gateway-api/v2 Payload Volume: authenticated, it is still recorded as
    seen only once it answers something this device sent."""
    import sqlite3

    db = tmp_path / "replay.db"

    def rows() -> int:
        with sqlite3.connect(db) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM gateway_replay_cache"
            ).fetchone()[0]

    router = EvidenceOutboundAckRouter(
        device_id=DEVICE,
        outbox=rig.outbox,
        message_auth=GatewayMessageAuthenticator(
            _CONFIG, replay_cache=_cache(_CONFIG, db_path=str(db))
        ),
        now=lambda: 1787000004000,
    )
    unknown = "sha256:" + "b" * 64
    for artifact_type in (ARTIFACT_DELIVERY_ENVELOPE, "checkpoint"):
        routed = await router.handle_ack(_ack(artifact_type, unknown))
        assert routed.outcome == ROUTED_IGNORED, routed
    never_sent = rig.queue_checkpoint()
    routed = await router.handle_ack(_ack("checkpoint", never_sent["artifact_digest"]))
    assert routed.outcome == ROUTED_REFUSED
    assert routed.reason == "copy never handed off"
    assert rows() == 0
    sealed = rig.seal(1)
    before = rig.envelope(int(sealed["local_seq"]))
    for outcome, reason in (("queued", ""), ("refused", "queue_full")):
        routed = await router.handle_ack(
            _ack(
                ARTIFACT_DELIVERY_ENVELOPE,
                sealed["envelope_digest"],
                outcome=outcome,
                reason=reason,
            )
        )
        assert routed.outcome == ROUTED_REFUSED and routed.reason == "never handed off"
    assert rig.envelope(int(sealed["local_seq"])) == before
    assert rig.failures() == []
    assert rows() == 0

    rig.hand_off(never_sent["artifact_digest"])
    applied = _ack("checkpoint", never_sent["artifact_digest"])
    assert (await router.handle_ack(applied)).outcome == ROUTED_APPLIED
    assert rows() == 1
    replayed = await router.handle_ack(applied)
    assert replayed.outcome == ROUTED_REFUSED
    assert "replay_detected" in replayed.reason


async def test_a_replayed_envelope_acknowledgement_is_refused(rig):
    sealed = rig.seal(1, handed_off=True)
    router = _router(rig)
    ack = _ack(ARTIFACT_DELIVERY_ENVELOPE, sealed["envelope_digest"])

    assert (await router.handle_ack(ack)).outcome == ROUTED_APPLIED
    replayed = await router.handle_ack(ack)
    assert replayed.outcome == ROUTED_REFUSED
    assert "replay_detected" in replayed.reason


async def test_a_signal_from_the_first_session_does_nothing_to_the_second(
    rig, monkeypatch
):
    """Through `serve_until`: the first client's callbacks are bound to its own
    session, so once replaced they can neither end nor claim the second."""
    monkeypatch.setattr(
        "ori.gateway.evidence_outbound._RECONNECT_MIN_S", 0.01, raising=False
    )
    clients = [_FakeClient(), _FakeClient()]
    made: list[_FakeClient] = []

    def factory(**_kwargs: Any) -> _FakeClient:
        client = clients[len(made)]
        made.append(client)
        return client

    publisher = _publisher(rig, clients[0])
    publisher._client_factory = factory
    shutdown = asyncio.Event()
    task = asyncio.create_task(publisher.serve_until(shutdown))
    try:
        await wait_until(lambda: publisher.connected, what="the first session")
        first = made[0]
        assert first.on_disconnect is not None and first.on_subscribe is not None
        first.on_disconnect(first, None, 7)
        await wait_until(
            lambda: len(made) == 2 and publisher.connected, what="the second session"
        )
        second = publisher._session
        assert second is not None and second.client is made[1]
        # The first client, left running, speaks again.
        assert first.on_connect is not None
        first.on_disconnect(first, None, 7)
        first.on_subscribe(first, None, 1, [0x80], None)
        first.on_connect(first, None, None, 5)
        await asyncio.sleep(0)
        assert publisher.connected
        assert not second.lost.is_set()
    finally:
        await _stop(shutdown, task)


@pytest.mark.parametrize("route", ["inbound", "outbound"])
async def test_a_grant_racing_the_close_never_reports_the_route_up(rig, route):
    """A grant the broker sent before `close()`, delivered after it."""
    if route == "outbound":
        client: Any = _FakeClient()
        owner: Any = _publisher(rig, client)
    else:
        from tests.evidence.test_inbound_route import _FakeClient as InboundClient
        from tests.evidence.test_inbound_route import _subscriber as inbound_subscriber

        client = InboundClient()
        owner = inbound_subscriber(client)
    owner._loop = asyncio.get_running_loop()
    owner._begin_session(client)

    await owner.close()
    client.on_subscribe(client, None, 1, [1], None)
    assert owner.connected is False


async def test_an_acknowledgement_writes_its_replay_key_off_the_event_loop(
    rig, tmp_path, monkeypatch
):
    import threading

    from ori.security.gateway_messages import GatewayReplayCache

    writes: list[int] = []
    persist = GatewayReplayCache._write_change

    def recorded(self, *args, **kwargs):
        writes.append(threading.get_ident())
        return persist(self, *args, **kwargs)

    monkeypatch.setattr(GatewayReplayCache, "_write_change", recorded)
    router = EvidenceOutboundAckRouter(
        device_id=DEVICE,
        outbox=rig.outbox,
        message_auth=GatewayMessageAuthenticator(
            GatewayMessageAuthConfig(shared_secret=ENVELOPE_SECRET),
            replay_cache=GatewayReplayCache(
                max_skew_ms=300_000, db_path=str(tmp_path / "replay.db"), start_ms=0
            ),
        ),
        now=lambda: 1787000004000,
    )
    sealed = rig.seal(1, handed_off=True)
    routed = await router.handle_ack(
        _ack(ARTIFACT_DELIVERY_ENVELOPE, sealed["envelope_digest"])
    )

    assert routed.outcome == ROUTED_APPLIED
    assert writes and threading.get_ident() not in writes
