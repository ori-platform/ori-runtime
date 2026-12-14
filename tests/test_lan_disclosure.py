# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The LAN disclosure check (gateway-api/v2 *LAN Tier C Reply Relay*), through
the real responder, store and approver registry.

The runtime-side cases of lan-app-api's admission corpus are driven here:
every `runtime_request_cases` entry and each `disclosure_cases` entry the
runtime decides. The gateway's timing and response-matching cases are the
gateway's.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.gateway.lan_disclosure import (
    DISCLOSURE_IN_FLIGHT_BOUND,
    LanDisclosureResponder,
    MqttLanDisclosureServer,
)
from ori.gateway.payload_bounds import (
    IN_FLIGHT_EXCEEDED,
    LAN_DISCLOSURE_REQUEST,
    PAYLOAD_MAXIMA,
)
from ori.security.approvers.forms import SPKI_PREFIX, b64, signed_preimage
from ori.security.approvers.registry import REVOKE_DOMAIN
from ori.security.gateway_messages import GatewayMessageAuthenticator
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.test_approver_registry_engine import ANCHOR_SEED, Site, _lan, _private, _raw
from tests.test_lan_reply_admission import OTHER, PROPOSAL, _epoch, store
from tests.test_lan_reply_relay import DEVICE, SECRET, _auth, _open_now
from tests.waiting import wait_until

__all__ = ["store"]

SITE = "site-1"
CORPUS = Path("tests/vectors/lan_app_api_admission/admission.json")


def _digest(key: str = "owner") -> str:
    spki = SPKI_PREFIX + _raw(_private(key))
    return "sha256:" + hashlib.sha256(spki).hexdigest()


def _request(**over: Any) -> dict[str, Any]:
    return {
        "v": 1,
        "message_type": "lan_disclosure_request",
        "device_id": DEVICE,
        "site_id": SITE,
        "proposal_ids": [PROPOSAL],
        "app_spki_sha256": _digest(),
        "request_id": "disclosure-1",
    } | over


def _signed(
    request: dict[str, Any] | None = None,
    *,
    secret: str = SECRET,
    at: int | None = None,
    device: str | None = None,
) -> bytes:
    body = request if request is not None else _request()
    signer = _auth(secret)
    if device is not None:
        # Signed for another device, then readdressed: the topic check and the
        # signature are each the only check that fails.
        signed = signer.sign(
            body | {"device_id": device},
            message_type="lan_disclosure_request",
            signed_at_ms=at,
        )
        signed["device_id"] = body["device_id"]
    else:
        signed = signer.sign(
            body, message_type="lan_disclosure_request", signed_at_ms=at
        )
    return json.dumps(signed).encode()


def _responder(
    store: StateStore,
    site: Site | None,
    auth: GatewayMessageAuthenticator | None = None,
) -> LanDisclosureResponder:
    return LanDisclosureResponder(
        device_id=DEVICE,
        store=store,
        message_auth=auth or _auth(),
        registry=lambda: None if site is None else site.registry,
    )


async def _answer(
    responder: LanDisclosureResponder, payload: bytes
) -> tuple[str, dict[str, Any]] | None:
    answered = await responder.answer(payload)
    if answered is None:
        return None
    topic, body = answered
    response = json.loads(body)
    # Every answer, a deny included, verifies under the runtime's envelope.
    _auth().verify(
        response,
        message_type="lan_disclosure_response",
        expected_device_id=DEVICE,
        expected_request_id=response["request_id"],
    )
    return topic, response


async def _site(store: StateStore) -> tuple[Site, str]:
    site = Site(store)
    owner = await site.seeded()
    await _open_now(site)
    return site, owner


async def _enrol(site: Site, owner: str, key: str) -> None:
    challenge = await site.issue(
        "enrol", {"approver_id": None, "channel": "lan_ed25519", "value": _lan(key)}
    )
    (candidate,) = challenge["candidates"]
    await site.op(
        "enrol",
        {
            "challenge_id": challenge["challenge_id"],
            "candidate": candidate,
            "authorization": site.authorization(challenge, owner, "owner"),
            "possession": site.possession(challenge, key),
        },
    )


async def _revoke(site: Site, credential: str) -> None:
    signer = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED)
    document = {
        "v": 1,
        "device_id": DEVICE,
        "site_id": SITE,
        "identity_epoch": await _epoch(site),
        "revision": 1,
        "targets": [f"credential:{credential}"],
        "signing_key": "ed25519:" + b64(_raw(signer)),
    }
    document["signature"] = b64(
        signer.sign(signed_preimage(REVOKE_DOMAIN, {**document, "signature": ""}))
    )
    await site.op("revoke", {"document": document})


async def _write(store: StateStore, sql: str, params: tuple[Any, ...]) -> None:
    def run() -> None:
        conn = store._conn
        assert conn is not None
        conn.execute(sql, params)
        conn.commit()

    await store._run_write(run)


def _cases(name: str) -> dict[str, dict[str, Any]]:
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    return {case["name"]: case for case in corpus[name]}


# -- the corpus's runtime request cases ---------------------------------------


def _request_case(name: str) -> bytes:
    at = now_ms()
    if name == "verified_request":
        return _signed(at=at)
    if name == "topic_mismatch_valid_signature":
        return _signed(_request(device_id="edge-2"), at=at)
    if name == "valid_topic_bad_signature":
        return _signed(secret="another-secret-0123456789abcdef0123", at=at)
    if name == "stale_request":
        return _signed(at=at - 3_600_000)
    if name == "oversized_request":
        return b" " * (PAYLOAD_MAXIMA[LAN_DISCLOSURE_REQUEST] + 1)
    if name == "malformed_request":
        return _signed(_request(proposal_ids=[OTHER, PROPOSAL]), at=at)
    raise AssertionError(f"no construction for {name}")


@pytest.mark.parametrize(
    "name", sorted(_cases("runtime_request_cases")), ids=lambda name: name
)
async def test_every_runtime_request_case(store: StateStore, name: str) -> None:
    case = _cases("runtime_request_cases")[name]
    site, _ = await _site(store)
    responder = _responder(store, site)
    if name == "verification_fault":
        auth = _auth()

        async def fault(*_: Any, **__: Any) -> Any:
            raise RuntimeError("the replay store cannot be read")

        auth.verify_async = fault  # type: ignore[method-assign]
        responder = _responder(store, site, auth)
        payload = _signed()
    elif name == "replayed_request":
        payload = _signed()
        assert await _answer(responder, payload) is not None
    elif name == "oversized_request":
        # Refused by size before anything reads it: the route's bound.
        server = _server(responder)
        server._loop = asyncio.get_running_loop()
        client = _Client()
        server._on_message(client, None, SimpleNamespace(payload=_request_case(name)))
        assert server.ingress.refusals()["payload_too_large"] == 1
        assert client.published == []
        assert case["expect"] == "drop_no_answer"
        return
    else:
        payload = _request_case(name)
    answered = await _answer(responder, payload)
    if case["expect"] == "answer":
        assert answered is not None
    else:
        assert case["expect"] == "drop_no_answer"
        assert answered is None


def test_every_request_case_has_a_construction() -> None:
    named = set(_cases("runtime_request_cases"))
    assert named == {
        "verified_request",
        "topic_mismatch_valid_signature",
        "valid_topic_bad_signature",
        "verification_fault",
        "stale_request",
        "replayed_request",
        "oversized_request",
        "malformed_request",
    }


# -- the corpus's disclosure cases the runtime decides -------------------------


async def _decided(store: StateStore, name: str) -> list[str]:
    site, owner = await _site(store)
    if name == "registry_unavailable":
        return await _allowed(_responder(store, None))
    if name == "revoked_key":
        await _revoke(site, owner)
    elif name == "new_key_old_proposal":
        # Enrolled after the proposal opened: past its cutoff.
        await _enrol(site, owner, "late")
        return await _allowed(
            _responder(store, site), _request(app_spki_sha256=_digest("late"))
        )
    elif name == "closed_proposal":
        await _write(
            store,
            "UPDATE tier_c_proposals SET decision_state = 'rejected'"
            " WHERE proposal_id = ?",
            (PROPOSAL,),
        )
    return await _allowed(_responder(store, site))


async def _allowed(
    responder: LanDisclosureResponder, request: dict[str, Any] | None = None
) -> list[str]:
    answered = await _answer(responder, _signed(request))
    assert answered is not None
    _, response = answered
    allowed = response["allowed_proposal_ids"]
    # The epoch is given exactly when something is allowed.
    assert (response["identity_epoch"] is None) == (not allowed)
    return list(allowed)


_RUNTIME_DISCLOSURE = (
    "active_key_open_proposal",
    "registry_unavailable",
    "revoked_key",
    "new_key_old_proposal",
    "closed_proposal",
)


@pytest.mark.parametrize("name", _RUNTIME_DISCLOSURE)
async def test_every_disclosure_case_the_runtime_decides(
    store: StateStore, name: str
) -> None:
    case = _cases("disclosure_cases")[name]
    allowed = await _decided(store, name)
    assert allowed == ([PROPOSAL] if case["expect"] == "allow" else [])


def test_the_other_disclosure_cases_are_the_gateways() -> None:
    """They model the gateway's wait and its matching of responses."""
    others = set(_cases("disclosure_cases")) - set(_RUNTIME_DISCLOSURE)
    for name in others:
        assert set(_cases("disclosure_cases")[name]["context"]) == {"response_events"}


# -- the answer itself ---------------------------------------------------------


async def test_an_allowed_answer_echoes_the_request_and_names_the_epoch(
    store: StateStore,
) -> None:
    site, _ = await _site(store)
    answered = await _answer(_responder(store, site), _signed())
    assert answered is not None
    topic, response = answered
    assert topic == f"ori/{DEVICE}/lan/disclosure/response/disclosure-1"
    assert {k: v for k, v in response.items() if k != "auth"} == {
        "v": 1,
        "message_type": "lan_disclosure_response",
        "device_id": DEVICE,
        "site_id": SITE,
        "proposal_ids": [PROPOSAL],
        "app_spki_sha256": _digest(),
        "request_id": "disclosure-1",
        "allowed_proposal_ids": [PROPOSAL],
        "identity_epoch": await _epoch(site),
    }


async def test_only_the_open_requested_ids_are_allowed(store: StateStore) -> None:
    site, _ = await _site(store)
    # OTHER is not open; a third ID was never projected to this runtime.
    request = _request(proposal_ids=sorted([PROPOSAL, OTHER, "ZZZZ9999"]))
    assert await _allowed(_responder(store, site), request) == [PROPOSAL]
    assert await _allowed(_responder(store, site), _request(proposal_ids=[OTHER])) == []


@pytest.mark.parametrize(
    "over",
    [
        {"app_spki_sha256": _digest("stranger")},
        {"site_id": "site-2"},
        {"proposal_ids": []},
    ],
    ids=["unknown_key", "another_site", "no_ids"],
)
async def test_a_deny_is_answered_with_nothing_allowed(
    store: StateStore, over: dict[str, Any]
) -> None:
    site, _ = await _site(store)
    assert await _allowed(_responder(store, site), _request(**over)) == []


async def test_an_expired_proposal_is_not_disclosed(store: StateStore) -> None:
    site, _ = await _site(store)
    await _write(
        store,
        "UPDATE tier_c_proposals SET expires_at_ms = ? WHERE proposal_id = ?",
        (now_ms() - 1, PROPOSAL),
    )
    assert await _allowed(_responder(store, site)) == []


async def test_a_registry_read_fault_allows_nothing(store: StateStore) -> None:
    site, _ = await _site(store)

    class _Broken:
        async def lan_disclosure(self, *_: Any, **__: Any) -> Any:
            raise OSError("disk")

    responder = LanDisclosureResponder(
        device_id=DEVICE,
        store=_Broken(),
        message_auth=_auth(),
        registry=lambda: site.registry,
    )
    assert await _allowed(responder) == []


@pytest.mark.parametrize(
    "over",
    [
        {"v": True},
        {"v": 2},
        {"message_type": "lan_customer_reply"},
        {"site_id": ""},
        {"app_spki_sha256": "sha256:" + "A" * 64},
        {"app_spki_sha256": _digest()[len("sha256:") :]},
        {"proposal_ids": [PROPOSAL, PROPOSAL]},
        {"proposal_ids": ["ab12cd34"]},
        {"proposal_ids": [f"A{i:07d}" for i in range(101)]},
        {"proposal_ids": PROPOSAL},
        {"request_id": "has space"},
        {"extra": 1},
    ],
    ids=[
        "bool_v",
        "v2",
        "wrong_type",
        "empty_site",
        "upper_digest",
        "bare_digest",
        "duplicate_id",
        "lower_id",
        "too_many",
        "not_a_list",
        "bad_request_id",
        "extra_member",
    ],
)
async def test_a_malformed_request_is_dropped(
    store: StateStore, over: dict[str, Any]
) -> None:
    site, _ = await _site(store)
    assert await _answer(_responder(store, site), _signed(_request(**over))) is None


async def test_a_request_signed_for_another_device_is_dropped(
    store: StateStore,
) -> None:
    site, _ = await _site(store)
    payload = _signed(device="edge-2")
    assert await _answer(_responder(store, site), payload) is None


async def test_an_unverified_request_reads_nothing(store: StateStore) -> None:
    class _Watched:
        read = False

        async def lan_disclosure(self, *_: Any, **__: Any) -> Any:
            self.read = True
            return [], None

    watched = _Watched()
    responder = LanDisclosureResponder(
        device_id=DEVICE,
        store=watched,
        message_auth=_auth(),
        registry=lambda: cast(Any, object()),
    )
    bad = _signed(secret="another-secret-0123456789abcdef0123")
    assert await responder.answer(bad) is None
    assert watched.read is False


# -- the route -----------------------------------------------------------------


class _Client:
    def __init__(self) -> None:
        self.published: list[tuple[str, bytes, int]] = []

    def publish(self, topic: str, payload: bytes, qos: int = 0) -> Any:
        self.published.append((topic, payload, qos))
        return SimpleNamespace(rc=0)


def _server(responder: LanDisclosureResponder) -> MqttLanDisclosureServer:
    return MqttLanDisclosureServer(
        broker_url="mqtt://localhost:1883",
        responder=responder,
        client_factory=lambda **_: _Client(),
    )


async def test_the_route_answers_on_the_request_topic_at_qos_1(
    store: StateStore,
) -> None:
    site, _ = await _site(store)
    server = _server(_responder(store, site))
    server._loop = asyncio.get_running_loop()
    server._jobs.open()
    client = _Client()
    try:
        server._on_message(client, None, SimpleNamespace(payload=_signed()))
        await wait_until(lambda: client.published, what="the disclosure answer")
    finally:
        await server._jobs.close()
    ((topic, body, qos),) = client.published
    assert topic == f"ori/{DEVICE}/lan/disclosure/response/disclosure-1"
    assert qos == 1
    assert json.loads(body)["allowed_proposal_ids"] == [PROPOSAL]


async def test_a_request_past_the_rate_is_dropped_not_queued(
    store: StateStore,
) -> None:
    site, _ = await _site(store)
    server = _server(_responder(store, site))
    server._loop = asyncio.get_running_loop()
    burst = int(server.ingress._burst)
    for _ in range(burst):
        assert server.ingress.admit(b"{}") is None
    server._jobs.open()
    client = _Client()
    try:
        server._on_message(client, None, SimpleNamespace(payload=_signed()))
        assert server._jobs.taken == 0
    finally:
        await server._jobs.close()
    assert client.published == []
    assert server.ingress.refusals()["rate_exceeded"] == 1


_HOSTILE = [
    b"",
    b"null",
    b"[]",
    b'"text"',
    b"{",
    b"\xff\xfe{}",
    b'{"v":1}\x00',
    b"[" * 5000 + b"]" * 5000,
    b'{"v":1,"v":1}',
    json.dumps(_request()).encode(),  # no auth at all
    json.dumps(_request() | {"auth": "x"}).encode(),
    json.dumps(_request() | {"auth": {"scheme": "hmac-sha256"}}).encode(),
    json.dumps(_request(proposal_ids=None) | {"auth": {}}).encode(),
    json.dumps(_request(site_id=["site-1"]) | {"auth": {}}).encode(),
]


@pytest.mark.parametrize("payload", _HOSTILE, ids=range(len(_HOSTILE)))
async def test_a_hostile_payload_is_dropped_and_reads_nothing(
    store: StateStore, payload: bytes
) -> None:
    class _Watched:
        read = False

        async def lan_disclosure(self, *_: Any, **__: Any) -> Any:
            self.read = True
            return [], None

    watched = _Watched()
    responder = LanDisclosureResponder(
        device_id=DEVICE,
        store=watched,
        message_auth=_auth(),
        registry=lambda: cast(Any, object()),
    )
    assert await responder.answer(payload) is None
    assert watched.read is False


async def test_a_response_past_its_topics_maximum_is_not_sent(
    store: StateStore,
) -> None:
    """Every member a response carries is echoed or bounded, so only a request
    at its own maximum can need one past the response's."""
    site, _ = await _site(store)
    ids = [f"A{i:07d}" for i in range(100)]

    def compact(site_id: str) -> bytes:
        signed = _auth().sign(
            _request(proposal_ids=ids, site_id=site_id),
            message_type="lan_disclosure_request",
        )
        return json.dumps(signed, separators=(",", ":")).encode()

    room = PAYLOAD_MAXIMA[LAN_DISCLOSURE_REQUEST] - len(compact("s"))
    payload = compact("s" * (room + 1))
    assert len(payload) == PAYLOAD_MAXIMA[LAN_DISCLOSURE_REQUEST]
    assert await _answer(_responder(store, site), payload) is None
    # The site's own request is answered: the drop is the size alone.
    assert await _answer(_responder(store, site), compact(SITE)) is not None


async def test_a_response_that_cannot_be_signed_is_not_sent(store: StateStore) -> None:
    site, _ = await _site(store)
    auth = _auth()

    def unsigned(*_: Any, **__: Any) -> Any:
        raise RuntimeError("no signing time to give")

    auth.sign = unsigned  # type: ignore[method-assign]
    assert await _responder(store, site, auth).answer(_signed()) is None


async def test_a_proposal_from_an_earlier_epoch_is_not_disclosed(
    store: StateStore,
) -> None:
    site, _ = await _site(store)
    await _write(
        store,
        "UPDATE tier_c_proposals SET cutoff_identity_epoch = ? WHERE proposal_id = ?",
        (b64(b"\x01" * 16), PROPOSAL),
    )
    assert await _allowed(_responder(store, site)) == []


async def test_a_proposal_at_its_expiry_instant_is_not_disclosed(
    store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, _ = await _site(store)
    expires = await store._run_read(
        lambda conn: conn.execute(
            "SELECT expires_at_ms FROM tier_c_proposals WHERE proposal_id = ?",
            (PROPOSAL,),
        ).fetchone()[0]
    )
    monkeypatch.setattr("ori.gateway.lan_disclosure.now_ms", lambda: int(expires))
    assert await _allowed(_responder(store, site)) == []
    monkeypatch.setattr("ori.gateway.lan_disclosure.now_ms", lambda: int(expires) - 1)
    assert await _allowed(_responder(store, site)) == [PROPOSAL]


async def test_the_route_subscribes_at_qos_1(monkeypatch: pytest.MonkeyPatch) -> None:
    bound: dict[str, Any] = {}

    class _Session:
        def bind(self, client: Any, **kwargs: Any) -> None:
            bound.update(kwargs)

    async def started(*_: Any) -> None:
        return None

    monkeypatch.setattr("ori.gateway.request_server.start_mqtt_client", started)
    server = _server(_responder(cast(Any, None), None))
    await server._connect(cast(Any, _Session()))
    assert bound["subscribe"] == (f"ori/{DEVICE}/lan/disclosure/request", 1)


async def test_a_request_past_the_in_flight_bound_is_dropped(
    store: StateStore,
) -> None:
    held = asyncio.Event()

    class _Held(LanDisclosureResponder):
        async def answer(self, payload: bytes) -> tuple[str, bytes] | None:
            await held.wait()
            return None

    server = _server(
        _Held(
            device_id=DEVICE, store=store, message_auth=_auth(), registry=lambda: None
        )
    )
    server._loop = asyncio.get_running_loop()
    server._jobs.open()
    try:
        for _ in range(DISCLOSURE_IN_FLIGHT_BOUND + 1):
            server._on_message(_Client(), None, SimpleNamespace(payload=b"{}"))
        assert server._jobs.taken == DISCLOSURE_IN_FLIGHT_BOUND
        assert server.ingress.refusals()[IN_FLIGHT_EXCEEDED] == 1
    finally:
        held.set()
        await server._jobs.close()
