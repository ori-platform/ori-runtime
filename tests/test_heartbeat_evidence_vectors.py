# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""gateway-api/v2 heartbeat-evidence-v2 vectors, through the real publisher.

The runtime produces the node heartbeat's evidence block, so these hold the
producer side: a snapshot carrying each case's block is published through
`MqttRuntimeNodeHeartbeatPublisher`, and the bytes it hands the broker are
judged against the case. An admitted block goes out unchanged; a refused one
never reaches the wire.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import ori.gateway.node_heartbeat as node_heartbeat_module
from ori.gateway.node_heartbeat import MqttRuntimeNodeHeartbeatPublisher
from ori.security.evidence.first_party import ACTION_EVENT_TYPE

VECTORS = (
    Path(__file__).parent / "vectors" / "gateway_api" / "heartbeat-evidence-v2.json"
)
CORPUS = json.loads(VECTORS.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CORPUS["cases"]
ADMITTED = [case for case in CASES if case["admitted"]]
REFUSED = [case for case in CASES if not case["admitted"]]
BY_NAME = {case["name"]: case for case in CASES}
NOW_MS = 1_000_000

#: Refused cases whose value the publisher reads from the health snapshot as
#: "nothing yet" rather than as a wire value, each with the admitted case it
#: publishes instead. The snapshot holds None until a chain head or a signing
#: vocabulary exists; the wire never carries null, only the empty string.
NONE_IS_EMPTY: dict[str, str] = {
    "chain_head_null": "chain_head_empty",
    "event_type_null": "event_type_empty",
}


class _FakeClient:
    def __init__(self) -> None:
        self.published: list[bytes] = []

    def publish(self, topic, payload, qos=0, retain=False):
        self.published.append(payload)
        return SimpleNamespace(rc=0)


async def _published(evidence: dict[str, Any]) -> dict[str, Any]:
    """The heartbeat the publisher sends for a snapshot carrying *evidence*."""

    async def _snapshot() -> dict[str, Any]:
        return {
            "critical": False,
            "active_triggers": [],
            "evidence": {"enabled": True, **evidence},
        }

    client = _FakeClient()
    publisher = MqttRuntimeNodeHeartbeatPublisher(
        broker_url="mqtt://localhost",
        device_id="dev-01",
        health_snapshot_provider=_snapshot,
        client_factory=lambda **_: client,
    )
    await publisher._publish_once(client)
    assert len(client.published) == 1
    return json.loads(client.published[0])


@pytest.fixture(autouse=True)
def _fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(node_heartbeat_module, "now_ms", lambda: NOW_MS)


def test_the_corpus_is_the_shape_these_tests_read() -> None:
    """A reshaped corpus fails here, not as a vacuous pass below."""
    assert CORPUS["contract"] == "gateway-api/v2.md"
    assert BY_NAME["base"]["admitted"] is True
    assert ADMITTED and REFUSED
    assert len(BY_NAME) == len(CASES), "case names are not unique"
    members = set(BY_NAME["base"]["evidence"])
    for case in CASES:
        assert set(case["evidence"]) == members, case["name"]
    for refused, instead in NONE_IS_EMPTY.items():
        assert BY_NAME[refused]["admitted"] is False, refused
        assert BY_NAME[instead]["admitted"] is True, instead
        assert BY_NAME[refused]["member"] == BY_NAME[instead]["member"], refused


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ADMITTED, ids=lambda case: case["name"])
async def test_every_admitted_block_is_published_unchanged(
    case: dict[str, Any],
) -> None:
    heartbeat = await _published(case["evidence"])

    assert heartbeat["status"] == "healthy"
    assert heartbeat["evidence"] == case["evidence"]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", REFUSED, ids=lambda case: case["name"])
async def test_no_refused_block_reaches_the_wire(case: dict[str, Any]) -> None:
    heartbeat = await _published(case["evidence"])

    assert heartbeat.get("evidence") != case["evidence"]
    if case["name"] in NONE_IS_EMPTY:
        assert heartbeat["status"] == "healthy"
        assert heartbeat["evidence"] == BY_NAME[NONE_IS_EMPTY[case["name"]]]["evidence"]
        return
    # The whole mapped heartbeat is replaced by the degraded one, so a block a
    # gateway would refuse never costs the node its heartbeat.
    assert heartbeat == {
        "device_id": "dev-01",
        "status": "degraded",
        "last_seen_ms": NOW_MS,
        "gateway_seen_ms": 0,
        "active_triggers": [],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("action_event_type", [ACTION_EVENT_TYPE, "", None])
@pytest.mark.parametrize(
    "chain_head_hash",
    [hashlib.sha256(b"a chain row").hexdigest(), None],
    ids=["sha256-head", "no-head"],
)
async def test_every_block_the_runtime_builds_is_published(
    action_event_type: str | None, chain_head_hash: str | None
) -> None:
    """Each value the runtime's own sources put in the snapshot goes out as built.

    The attestor names `ACTION_EVENT_TYPE` while signing is available and the
    health path names '' otherwise; a chain head is a sha256 hex digest or None
    before the chain has one. The two tests above hold the publisher to the
    corpus on every case, so a block it publishes is one the corpus admits.
    """
    heartbeat = await _published(
        {
            "chain_head_hash": chain_head_hash,
            "attestation_gap_count": 0,
            "available": True,
            "action_event_type": action_event_type,
        }
    )

    assert heartbeat["status"] == "healthy"
    assert heartbeat["evidence"] == {
        "chain_head_hash": chain_head_hash or "",
        "attestation_gap_count": 0,
        "available": True,
        "action_event_type": action_event_type or "",
    }
