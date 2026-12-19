# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""device-policy/v4's corpus, decided by the runtime's real verifier entry points.

Every case goes through `decide_device_policy`. Each case that reaches the
runtime another way than from storage also goes through the direct fetch and
APPLY_POLICY by reference, and each stored case through the load at start,
each against a real store holding the case's version floor. Only the transport,
the clock and the anchor's environment are replaced: the corpus keys are
published test material, which anchor admission refuses by design.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.policy.device_policy_v4 import (
    FloorUnavailable,
    PolicyRefusedError,
    Recipient,
    VersionFloor,
    decide_device_policy,
)
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.runtime import OriRuntime
from ori.security.remote_commands.commands import RemoteCommand
from ori.security.remote_commands.policy import STATUS_EXECUTED, STATUS_FAILED
from ori.security.signature_suite import Policy
from ori.state.store import StateStore

CORPUS = json.loads(
    (
        Path(__file__).parent
        / "vectors"
        / "device_policy"
        / "signature-set-vectors-v4.json"
    ).read_text(encoding="utf-8")
)
CASES = CORPUS["cases"]
REFERENCE_URL = "https://policy.example.com/by-reference.json"


def _ids(cases: list[dict[str, Any]]) -> list[str]:
    return [case["name"] for case in cases]


def _anchor(case: dict[str, Any]) -> dict[str, bytes]:
    keys = CORPUS["anchor_configurations"][case["anchors"]]["commercial"]["keys"]
    return {name: base64.b64decode(text) for name, text in keys.items()}


def _policy(case: dict[str, Any]) -> Policy:
    p = case["policy"]
    return Policy(p["generation"], frozenset(p["accepted"]), frozenset(p["required"]))


def _recipient(case: dict[str, Any]) -> Recipient:
    return Recipient(
        site_id=case["device"]["site_id"] or "", device_id=case["device"]["id"]
    )


def _floor(case: dict[str, Any]) -> VersionFloor:
    floor = case["version_floor"]
    return FloorUnavailable.UNAVAILABLE if isinstance(floor, str) else floor


def _verdict(refusal: PolicyRefusedError | None) -> dict[str, str]:
    if refusal is None:
        return {"result": "accepted"}
    return {"result": "refused", "stage": refusal.stage, "reason": refusal.code}


def test_the_corpus_is_the_one_the_contract_describes() -> None:
    assert len(CASES) == 74
    assert CORPUS["verification_order"] == [
        "form",
        "signature_set",
        "signature",
        "recipient",
        "version",
    ]
    assert sum(1 for c in CASES if c["name"].startswith("version_")) == 11
    assert all(c["expected"]["result"] in ("accepted", "refused") for c in CASES)


@pytest.mark.parametrize("case", CASES, ids=_ids(CASES))
def test_the_verifier_decides_each_case_at_its_step(case: dict[str, Any]) -> None:
    refusal: PolicyRefusedError | None = None
    try:
        decide_device_policy(
            case["payload"],
            anchor=_anchor(case),
            policy=_policy(case),
            recipient=_recipient(case),
            floor=_floor(case),
            freshness=None,
        )
    except PolicyRefusedError as exc:
        refusal = exc
    assert _verdict(refusal) == case["expected"]


# ---- the runtime's paths, against a real store --------------------------------


async def _seed_floor(store: StateStore, case: dict[str, Any], version: int) -> None:
    recipient = _recipient(case)
    await store.record_device_policy(
        site_id=recipient.site_id,
        device_id=recipient.device_id,
        policy_version=version,
        tier="seed",
        relay_b_enabled=False,
        relay_c_enabled=False,
        cloud_llm_enabled=False,
        valid_until=0,
        issued_at=0,
        signature="",
        raw_payload="{}",
    )


async def _corrupt_floor(store: StateStore, case: dict[str, Any]) -> None:
    recipient = _recipient(case)

    def write(conn_owner: object) -> None:
        conn = store._conn
        assert conn is not None
        conn.execute("PRAGMA ignore_check_constraints = 1")
        conn.execute(
            "INSERT INTO device_policy_cache (site_id, device_id, policy_version,"
            " tier, relay_b_enabled, relay_c_enabled, cloud_llm_enabled,"
            " valid_until, issued_at, signature, raw_payload, cached_at)"
            " VALUES (?, ?, 'seven', 'x', 0, 0, 0, 0, 0, '', '{}', 0)",
            (recipient.site_id, recipient.device_id),
        )
        conn.commit()
        conn.execute("PRAGMA ignore_check_constraints = 0")

    await store._run_write(write, None)


async def _runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: dict[str, Any], body: bytes
) -> OriRuntime:
    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json_bytes", lambda _cfg: body
    )
    monkeypatch.setattr(
        "ori.policy.remote_fetch.policy_anchor", lambda _cfg: _anchor(case)
    )
    monkeypatch.setattr("ori.policy.remote_fetch.DEVICE_POLICY_POLICY", _policy(case))
    payload = case["payload"]
    now = payload.get("timestamp") if isinstance(payload, dict) else None
    now = now if isinstance(now, int) and not isinstance(now, bool) else 1_800_000_000
    monkeypatch.setattr(
        "ori.policy.remote_fetch.time", SimpleNamespace(time=lambda: now)
    )
    rt: Any = OriRuntime(config_path="ori.yaml")
    rt._state_store = StateStore(db_path=str(tmp_path / "vectors.db"))
    await rt._state_store.open()
    rt._config = SimpleNamespace(
        device=SimpleNamespace(
            id=case["device"]["id"], site_id=case["device"]["site_id"] or ""
        ),
        device_policy={
            "enabled": True,
            "url": "https://policy.example.com/current.json",
            "auth_token": "token",
            "public_key_b64": "set-by-the-anchor-stub",
            "max_clock_skew_s": 300,
        },
    )
    rt._dispatcher = ActionDispatcher(config={"device_policy_enabled": True})
    floor = case["version_floor"]
    if floor == "corrupt":
        await _corrupt_floor(rt._state_store, case)
    elif isinstance(floor, int):
        await _seed_floor(rt._state_store, case, floor)
    elif floor == "unreadable":

        async def unreadable(*_args: object) -> int | None:
            raise sqlite3.OperationalError("disk I/O error")

        monkeypatch.setattr(rt._state_store, "get_device_policy_floor", unreadable)
    return rt


async def _refusals(runtime: OriRuntime) -> list[dict[str, Any]]:
    rt: Any = runtime
    rows = await rt._state_store._run_read(
        lambda conn: conn.execute(
            "SELECT reason FROM override_log WHERE override_type = 'policy_rejection'"
        ).fetchall()
    )
    return [json.loads(row["reason"]) for row in rows]


async def _assert_outcome(
    runtime: OriRuntime, case: dict[str, Any], applied: bool
) -> None:
    rt: Any = runtime
    refusals = await _refusals(rt)
    if case["expected"]["result"] == "accepted":
        assert applied and refusals == []
        assert (
            rt._dispatcher.current_policy_version() == case["payload"]["policy_version"]
        )
        return
    assert not applied
    assert rt._dispatcher.current_policy_version() is None
    assert [r["code"] for r in refusals] == [case["expected"]["reason"]]


_CARRIED = [c for c in CASES if not c["stored"]]
_STORED = [c for c in CASES if c["stored"]]


@pytest.mark.parametrize("case", _CARRIED, ids=_ids(_CARRIED))
async def test_the_direct_fetch_decides_each_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    rt: Any = await _runtime(
        tmp_path, monkeypatch, case, json.dumps(case["payload"]).encode()
    )
    try:
        applied = await rt._refresh_remote_device_policy_once(
            config=rt._config, dispatcher=rt._dispatcher, suppress_transient_audit=False
        )
        await _assert_outcome(rt, case, applied)
    finally:
        await rt._state_store.close()


@pytest.mark.parametrize("case", _CARRIED, ids=_ids(_CARRIED))
async def test_apply_policy_by_reference_decides_each_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    body = json.dumps(case["payload"]).encode()
    rt: Any = await _runtime(tmp_path, monkeypatch, case, body)
    command = RemoteCommand(
        command_id=f"apply-{case['name']}",
        channel="sms",
        device_id=case["device"]["id"],
        issued_at_ms=1_780_000_000_000,
        command="APPLY_POLICY",
        args={"url": REFERENCE_URL, "sha256": hashlib.sha256(body).hexdigest()},
        signature="hmac-sha256:test",
    )
    try:
        result = await rt._handle_remote_command(command)
        assert result.status in (STATUS_EXECUTED, STATUS_FAILED)
        await _assert_outcome(rt, case, result.status == STATUS_EXECUTED)
    finally:
        await rt._state_store.close()


@pytest.mark.parametrize("case", _STORED, ids=_ids(_STORED))
async def test_the_load_at_start_decides_each_stored_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    """The case's payload is the stored row of the configured pair, its version
    column at the floor when the case's floor is above the payload's version."""
    payload = case["payload"]
    rt: Any = await _runtime(
        tmp_path, monkeypatch, {**case, "version_floor": None}, b""
    )
    floor = case["version_floor"]
    recipient = _recipient(case)
    try:
        await rt._state_store.record_device_policy(
            site_id=recipient.site_id,
            device_id=recipient.device_id,
            policy_version=max(payload["policy_version"], floor or 0),
            tier=payload["tier"],
            relay_b_enabled=payload["relay_b_enabled"],
            relay_c_enabled=payload["relay_c_enabled"],
            cloud_llm_enabled=payload["cloud_llm_enabled"],
            valid_until=payload["valid_until"],
            issued_at=payload["issued_at"],
            signature=",".join(payload["signatures"]),
            raw_payload=json.dumps(payload),
        )
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        await _assert_outcome(
            rt, case, rt._dispatcher.current_policy_version() is not None
        )
    finally:
        await rt._state_store.close()
