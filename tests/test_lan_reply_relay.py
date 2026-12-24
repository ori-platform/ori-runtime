# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The LAN Tier C reply relay through its envelope, the store and the registry.

The relay records and admits nothing itself: these drive a gateway-signed
reply through `LanReplyRouter` and the proposal projection through
`LanProposalProjector`, against the real store, registry and authenticator.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ori.gateway.evidence_inbound import InboundRefusal, MqttEvidenceInboundSubscriber
from ori.gateway.lan_reply_relay import (
    LanProposalProjector,
    LanReplyRouter,
    Relayed,
    RelayUndecidedError,
    summary_for,
)
from ori.gateway.payload_bounds import LAN_REPLY
from ori.reasoning.tier_c_approvers import lan_reply_source, next_approver_reply
from ori.runtime._gateway_wiring import build_lan_reply_relay
from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
    GatewayMessageAuthError,
    GatewayReplayCache,
)
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.evidence.test_inbound_route import DEVICE as _CFG_DEVICE
from tests.evidence.test_inbound_route import _Cfg, _FakeClient
from tests.test_approver_registry_engine import Site
from tests.test_lan_reply_admission import (
    AUTHORITY,
    OTHER,
    PROPOSAL,
    _admit,
    _reply,
    _seeded,
    _spki,
    store,
)
from tests.waiting import DEADLINE_S, wait_until

__all__ = ["store"]

DEVICE = "edge-1"
SECRET = "lan-relay-test-secret-0123456789abcdef"
#: The SMS side of a listener: a LAN reply names the proposal, never a code,
#: and no SMS ingress is read here.
CODE = "AB12CD34"
NO_INGRESS: frozenset[Any] = frozenset()


def _auth(secret: str = SECRET) -> GatewayMessageAuthenticator:
    config = GatewayMessageAuthConfig(shared_secret=secret)
    cache = GatewayReplayCache(
        ttl_ms=config.replay_ttl_ms, max_skew_ms=config.max_skew_ms, start_ms=0
    )
    return GatewayMessageAuthenticator(config, replay_cache=cache)


def _envelope(
    reply: dict[str, Any],
    *,
    secret: str = SECRET,
    spki: str | None = None,
    at: int | None = None,
    **over: Any,
) -> bytes:
    body = (
        reply
        | {"message_type": "lan_customer_reply", "app_spki_b64": spki or _spki()}
        | over
    )
    signed = _auth(secret).sign(
        body, message_type="lan_customer_reply", signed_at_ms=at
    )
    return json.dumps(signed).encode()


def _router(
    store: StateStore, site: Site, auth: GatewayMessageAuthenticator | None = None
) -> LanReplyRouter:
    return LanReplyRouter(
        device_id=DEVICE,
        store=store,
        message_auth=auth or _auth(),
        registry=lambda: site.registry,
    )


def _result(routed: Any) -> str:
    outcome = routed.outcome
    if isinstance(outcome, InboundRefusal):
        return f"refused:{outcome.reason}:{outcome.detail}"
    assert isinstance(outcome, Relayed)
    return outcome.result


async def test_a_relayed_yes_is_recorded_heard_and_admitted(store: StateStore) -> None:
    site, owner = await _seeded(store)
    routed = await _router(store, site).route(_envelope(await _reply(site)))
    assert _result(routed) == "recorded"
    heard = await next_approver_reply(
        store,
        (),
        0,
        1.0,
        PROPOSAL,
        lan_registry=lambda: site.registry,
        reply_code=CODE,
        ingresses=NO_INGRESS,
    )
    assert heard is not None and heard.body == f"YES-{PROPOSAL}"
    assert await _admit(site, heard.provider_message_id) == "committed"
    proposal = await store.get_tier_c_proposal(PROPOSAL)
    assert proposal is not None and proposal["admitted_credential_id"] == owner
    # The proposal is closed: the same reply relayed again records nothing.
    resent = _envelope(await _reply(site), at=now_ms() + 1)
    assert _result(await _router(store, site).route(resent)) == "not_open"


async def test_a_replayed_envelope_is_refused_and_records_once(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    router = _router(store, site)
    payload = _envelope(await _reply(site))
    assert _result(await router.route(payload)) == "recorded"
    assert _result(await router.route(payload)) == (
        "refused:envelope_unauthenticated:replay_detected"
    )


async def test_a_resigned_republish_is_a_duplicate_and_new_bytes_conflict(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    router = _router(store, site)
    reply = await _reply(site)
    at = now_ms()
    assert _result(await router.route(_envelope(reply, at=at))) == "recorded"
    # The gateway signs every retry anew: a later envelope, the same reply.
    assert _result(await router.route(_envelope(reply, at=at + 1))) == "duplicate"
    other = await _reply(site, reply="no")
    assert _result(await router.route(_envelope(other, at=at + 2))) == "nonce_conflict"


@pytest.mark.parametrize(
    ("over", "secret", "reason"),
    [
        ({"device_id": "edge-2"}, SECRET, "device_mismatch"),
        ({}, "another-secret-0123456789abcdef0123", "invalid_signature"),
    ],
)
async def test_an_envelope_that_does_not_verify_records_nothing(
    store: StateStore, over: dict[str, Any], secret: str, reason: str
) -> None:
    site, _ = await _seeded(store)
    payload = _envelope(await _reply(site), secret=secret, **over)
    assert _result(await _router(store, site).route(payload)) == (
        f"refused:envelope_unauthenticated:{reason}"
    )
    assert await store.consume_lan_reply(PROPOSAL, site.registry) is None


async def test_a_stale_envelope_records_nothing(store: StateStore) -> None:
    site, _ = await _seeded(store)
    body = await _reply(site) | {
        "message_type": "lan_customer_reply",
        "app_spki_b64": _spki(),
    }
    signed = _auth().sign(
        body, message_type="lan_customer_reply", signed_at_ms=now_ms() - 3_600_000
    )
    routed = await _router(store, site).route(json.dumps(signed).encode())
    assert _result(routed) == "refused:envelope_unauthenticated:stale_timestamp"


async def test_the_envelope_correlates_by_the_proposal_it_names(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    signed = json.loads(_envelope(await _reply(site)))
    message = _auth().authenticate(
        signed,
        message_type="lan_customer_reply",
        expected_device_id=DEVICE,
        expected_request_id=PROPOSAL,
    )
    assert message.replay_key.split("\n")[2] == PROPOSAL
    with pytest.raises(GatewayMessageAuthError, match="request_id_mismatch"):
        _auth().authenticate(
            signed,
            message_type="lan_customer_reply",
            expected_device_id=DEVICE,
            expected_request_id=OTHER,
        )


async def test_another_message_type_member_records_nothing(store: StateStore) -> None:
    site, _ = await _seeded(store)
    payload = _envelope(await _reply(site), message_type="lan_proposal")
    assert _result(await _router(store, site).route(payload)) == (
        "refused:wrong_message_type:not a lan_customer_reply"
    )


@pytest.mark.parametrize(
    ("key", "spki_key", "reply"),
    [
        ("stranger", "stranger", "no"),  # an unenrolled app's no changes nothing
        ("stranger", "owner", "yes"),  # signed by one key, forwarded as another
    ],
)
async def test_a_reply_no_active_credential_signed_is_not_recorded(
    store: StateStore, key: str, spki_key: str, reply: str
) -> None:
    site, _ = await _seeded(store)
    forged = await _reply(site, key=key, reply=reply)
    routed = await _router(store, site).route(_envelope(forged, spki=_spki(spki_key)))
    assert _result(routed) == "refused"
    proposal = await store.get_tier_c_proposal(PROPOSAL)
    assert proposal is not None and proposal["decision_state"] == "proposed"


async def test_a_reply_for_a_proposal_not_open_is_not_recorded(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    reply = await _reply(site, proposal_id=OTHER)
    assert _result(await _router(store, site).route(_envelope(reply))) == "not_open"


async def test_a_repeated_member_is_refused_before_the_envelope(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    payload = _envelope(await _reply(site)).replace(
        b'"reply": "yes"', b'"reply": "no", "reply": "yes"'
    )
    routed = await _router(store, site).route(payload)
    assert isinstance(routed.outcome, InboundRefusal)
    assert routed.outcome.reason == "duplicate_member"


async def test_without_a_registry_nothing_is_recorded(store: StateStore) -> None:
    site, _ = await _seeded(store)
    router = LanReplyRouter(
        device_id=DEVICE, store=store, message_auth=_auth(), registry=lambda: None
    )
    routed = await router.route(_envelope(await _reply(site)))
    assert _result(routed).startswith("refused:registry_unavailable")


async def test_a_store_fault_leaves_the_message_undecided(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, _ = await _seeded(store)
    auth = _auth()
    router = _router(store, site, auth)
    payload = _envelope(await _reply(site))

    async def fails(*_: Any) -> str:
        raise OSError("disk")

    monkeypatch.setattr(store, "record_lan_reply", fails)
    with pytest.raises(OSError):
        await router.route(payload)
    monkeypatch.undo()
    # Its replay key was never recorded: the broker's redelivery is decided.
    assert _result(await router.route(payload)) == "recorded"


async def test_a_busy_replay_store_leaves_the_message_undecided(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, _ = await _seeded(store)
    auth = _auth()

    async def busy(*_: Any, **__: Any) -> Any:
        raise GatewayMessageAuthError("replay_store_busy")

    monkeypatch.setattr(auth, "authenticate_async", busy)
    with pytest.raises(RelayUndecidedError):
        await _router(store, site, auth).route(_envelope(await _reply(site)))


async def test_a_message_on_the_wire_is_recorded_then_acknowledged(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    client = _FakeClient()
    acked: list[Any] = []
    client.ack = lambda mid, qos: acked.append(mid) or 0  # type: ignore[attr-defined]
    client.manual_ack_set = lambda on: None  # type: ignore[attr-defined]
    subscriber = MqttEvidenceInboundSubscriber(
        broker_url="mqtt://localhost:1883",
        router=_router(store, site),
        device_id=DEVICE,
        client_factory=lambda **_: client,
        name="lan-reply",
        client_id_prefix="ori-lan-reply",
        family=LAN_REPLY,
    )
    shutdown = asyncio.Event()
    task = asyncio.create_task(subscriber.serve_until(shutdown))
    try:
        await wait_until(lambda: subscriber.connected, what="the relay to come up")
        assert client.subscriptions == [(f"ori/{DEVICE}/lan/reply", 1)]
        message = SimpleNamespace(payload=_envelope(await _reply(site)), mid=7, qos=1)
        assert client.on_message is not None
        await asyncio.to_thread(client.on_message, client, None, message)
        surfaced: list[Any] = []

        async def heard() -> bool:
            found = await store.consume_lan_reply(PROPOSAL, site.registry)
            if found is not None:
                surfaced.append(found)
            return bool(surfaced)

        await wait_until(heard, what="the relayed reply to be recorded")
        assert surfaced[0].answer == "yes"
        # Released at the broker only once the reply is recorded.
        await wait_until(lambda: acked == [7], what="the broker acknowledgement")
    finally:
        shutdown.set()
        await asyncio.wait_for(task, timeout=2)


# -- the proposal projection ------------------------------------------------


async def _open_now(
    site: Site, proposal_id: str = PROPOSAL, zone_id: str = "zone-1"
) -> None:
    created = now_ms()
    assert (
        await site.store.create_tier_c_proposal(
            registry=site.registry,
            proposal_id=proposal_id,
            device_id=DEVICE,
            action="open_protected_circuit",
            zone_id=zone_id,
            outcome="open",
            safe_default_action="notify_operator",
            binding_digest="sha256:" + "0" * 64,
            authority_json=AUTHORITY,
            created_at_ms=created,
            expires_at_ms=created + 600_000,
        )
        == "committed"
    )


class _Wire:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.session: object | None = object()
        self.up = True

    async def publish(self, topic: str, payload: bytes) -> bool:
        assert topic == f"ori/{DEVICE}/lan/proposal"
        if not self.up:
            return False
        self.sent.append(json.loads(payload))
        return True


def _projector(store: StateStore, site: Site, wire: _Wire) -> LanProposalProjector:
    return LanProposalProjector(
        device_id=DEVICE,
        store=store,
        message_auth=_auth(),
        registry=lambda: site.registry,
        publish=wire.publish,
        session=lambda: wire.session,
    )


async def test_an_open_proposal_is_shown_once_and_withdrawn_when_closed(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site)
    wire = _Wire()
    projector = _projector(store, site, wire)
    await projector.project_once()
    await projector.project_once()
    assert [m["operation"] for m in wire.sent] == ["upsert"]
    shown = wire.sent[0]
    verified = _auth().authenticate(
        shown,
        message_type="lan_proposal",
        expected_device_id=DEVICE,
        expected_request_id=PROPOSAL,
    )
    assert verified.payload["site_id"] == "site-1"
    assert verified.payload["summary"] == "Open protected circuit on zone zone-1"
    assert verified.payload["authority_snapshot_digest"].startswith("sha256:")
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    surfaced = await store.consume_lan_reply(PROPOSAL, site.registry)
    assert surfaced is not None
    assert await _admit(site, surfaced.key) == "committed"
    await projector.project_once()
    assert [m["operation"] for m in wire.sent] == ["upsert", "close"]


async def test_a_new_session_shows_every_open_proposal_again(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site)
    wire = _Wire()
    projector = _projector(store, site, wire)
    await projector.project_once()
    wire.session = object()
    await projector.project_once()
    assert [m["operation"] for m in wire.sent] == ["upsert", "upsert"]


async def test_a_withdrawal_that_did_not_send_is_sent_again(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site)
    wire = _Wire()
    projector = _projector(store, site, wire)
    await projector.project_once()

    def expire() -> None:
        conn = store._conn
        assert conn is not None
        conn.execute("UPDATE tier_c_proposals SET expires_at_ms = 1")
        conn.commit()

    await store._run_write(expire)
    wire.up = False
    await projector.project_once()
    wire.up = True
    await projector.project_once()
    assert [m["operation"] for m in wire.sent] == ["upsert", "close"]


async def test_nothing_is_shown_while_down_or_without_a_verified_site(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site)
    wire = _Wire()
    wire.session = None
    projector = _projector(store, site, wire)
    await projector.project_once()
    wire.session = object()
    monkeypatch.setattr(
        site.registry, "context", SimpleNamespace(verified_site_id=None)
    )
    await projector.project_once()
    assert wire.sent == []


def test_a_summary_names_the_action_and_its_zone_whole_or_not_at_all() -> None:
    assert summary_for("open_protected_circuit", "main") == (
        "Open protected circuit on zone main"
    )
    assert summary_for("trip_relay", "a\nb") == "Trip relay on zone a\\nb"
    fits = "z" * (256 - len("Trip relay on zone "))
    assert summary_for("trip_relay", fits) == f"Trip relay on zone {fits}"
    # Bytes, not characters; and nothing that names only half of it.
    for action, zone in (
        ("trip_relay", fits + "z"),
        ("trip_relay", "\u00e9" * 120),
        ("", "main"),
        ("trip_relay", " "),
    ):
        assert summary_for(action, zone) is None


async def test_a_proposal_whose_zone_does_not_fit_is_not_shown(
    store: StateStore, caplog: pytest.LogCaptureFixture
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site, zone_id="z" * 300)
    wire = _Wire()
    projector = _projector(store, site, wire)
    await projector.project_once()
    await projector.project_once()
    assert wire.sent == []
    assert caplog.text.count("is not shown") == 1


# -- wiring ---------------------------------------------------------------


def _service(store: StateStore, site: Site) -> Any:
    from ori.security.approvers.service import RegistryService

    return RegistryService(store, site.registry)


@pytest.mark.parametrize(
    "config",
    [
        _Cfg(enabled=False),
        _Cfg(auth={"enabled": False}),
    ],
)
async def test_no_relay_is_built_without_a_gateway_and_its_secret(
    store: StateStore, config: Any
) -> None:
    site = Site(store)
    service = _service(store, site)
    assert build_lan_reply_relay(cast(Any, config), store, service) is None
    assert service.lan_replies is False


async def test_the_relay_turns_its_switch_on_once_built(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = Site(store)
    service = _service(store, site)
    monkeypatch.setenv("ORI_TEST_LAN_SECRET", SECRET)
    config = _Cfg(auth={"enabled": True, "shared_secret_env": "ORI_TEST_LAN_SECRET"})
    built = build_lan_reply_relay(cast(Any, config), store, service)
    assert built is not None
    subscriber, projector, disclosure = built
    assert subscriber.topic == f"ori/{_CFG_DEVICE}/lan/reply"
    assert projector.topic == f"ori/{_CFG_DEVICE}/lan/proposal"
    assert disclosure.ingress.family == "ori/{device_id}/lan/disclosure/request"
    assert service.lan_replies is True
    assert build_lan_reply_relay(cast(Any, config), store, None) is None


async def test_an_upsert_that_failed_on_a_new_session_is_sent_again(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site)
    wire = _Wire()
    projector = _projector(store, site, wire)
    await projector.project_once()
    wire.session = object()
    wire.up = False
    await projector.project_once()
    wire.up = True
    await projector.project_once()
    await projector.project_once()
    assert [m["operation"] for m in wire.sent] == ["upsert", "upsert"]


async def test_a_listener_opened_before_the_relay_hears_it_once_it_runs(
    store: StateStore,
) -> None:
    site, _ = await _seeded(store)
    service = _service(store, site)
    await store.record_lan_reply(await _reply(site), _spki(), site.registry)
    source = lan_reply_source(lambda: service)
    # No SMS approver and no relay yet: nothing could be heard, so no wait.
    alone = next_approver_reply(
        store,
        (),
        0,
        5.0,
        PROPOSAL,
        lan_registry=source,
        reply_code=CODE,
        ingresses=NO_INGRESS,
    )
    assert await asyncio.wait_for(alone, timeout=DEADLINE_S) is None
    listening = asyncio.create_task(
        next_approver_reply(
            store,
            ("+2348000000000",),
            0,
            5.0,
            PROPOSAL,
            lan_registry=source,
            reply_code=CODE,
            ingresses=NO_INGRESS,
        )
    )
    await asyncio.sleep(0.3)
    assert not listening.done()
    service.lan_replies = True
    heard = await asyncio.wait_for(listening, timeout=2)
    assert heard is not None and heard.body == f"YES-{PROPOSAL}"


async def test_only_the_proposal_that_failed_is_sent_again(
    store: StateStore,
) -> None:
    site = Site(store)
    await site.seeded()
    await _open_now(site)
    await _open_now(site, OTHER)
    wire = _Wire()
    projector = _projector(store, site, wire)
    await projector.project_once()
    sent_first = len(wire.sent)
    wire.session = object()
    failing = {PROPOSAL}

    async def publish(topic: str, payload: bytes) -> bool:
        message = json.loads(payload)
        if message["proposal_id"] in failing:
            return False
        wire.sent.append(message)
        return True

    projector._publish = publish
    for _ in range(3):
        await projector.project_once()
    resent = [m["proposal_id"] for m in wire.sent[sent_first:]]
    assert resent == [OTHER]
    failing.clear()
    await projector.project_once()
    await projector.project_once()
    assert [m["proposal_id"] for m in wire.sent[sent_first:]] == [OTHER, PROPOSAL]
