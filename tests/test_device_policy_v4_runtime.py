# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""device-policy/v4 through the runtime's real paths: hostile payloads, the
recipient check with a policy in force, and the version floor across failed
re-verification, restarts, reprovisioning and store faults.

Policies are signed with a real key and decided by the real fetch path; only
the transport is replaced.
"""

from __future__ import annotations

import base64
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.network.events import ActionTier
from ori.policy.device_policy_v4 import PolicyRefusedError
from ori.policy.remote_fetch import fetch_remote_device_policy_bundle
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.runtime import OriRuntime
from ori.runtime._device_policy import policy_recipient
from ori.skills.signing import canonical_signed_payload
from ori.state.store import StateStore
from tests.device_policy_signing import SITE_ID, policy_payload, public_b64

DEVICE = "dev-a"
KEY = Ed25519PrivateKey.generate()


class _Served:
    """The body the policy endpoint returns next."""

    def __init__(self) -> None:
        self.body = b""

    def __call__(self, _cfg: object) -> bytes:
        return self.body


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> _Served:
    endpoint = _Served()
    monkeypatch.setattr("ori.policy.remote_fetch._http_get_json_bytes", endpoint)
    return endpoint


def _config(
    device: str = DEVICE, site: str = SITE_ID, key: str = ""
) -> SimpleNamespace:
    return SimpleNamespace(
        device=SimpleNamespace(id=device, site_id=site),
        device_policy={
            "enabled": True,
            "url": "https://policy.example.com/current.json",
            "auth_token": "token",
            "public_key_b64": key or public_b64(KEY),
            "max_clock_skew_s": 300,
        },
    )


async def _runtime(db: Path, config: SimpleNamespace | None = None) -> OriRuntime:
    rt: Any = OriRuntime(config_path="ori.yaml")
    rt._state_store = StateStore(db_path=str(db))
    await rt._state_store.open()
    rt._config = config or _config()
    rt._dispatcher = ActionDispatcher(
        config={"device_policy_enabled": True, "relay_enabled": True}
    )
    return rt


def _serve(served: _Served, payload: dict[str, Any] | bytes) -> None:
    served.body = (
        payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    )


async def _fetch(runtime: OriRuntime) -> bool:
    rt: Any = runtime
    return bool(
        await rt._refresh_remote_device_policy_once(
            config=rt._config, dispatcher=rt._dispatcher, suppress_transient_audit=False
        )
    )


async def _codes(runtime: OriRuntime) -> list[str]:
    rt: Any = runtime
    rows = await rt._state_store._run_read(
        lambda conn: conn.execute(
            "SELECT reason FROM override_log WHERE override_type = 'policy_rejection'"
            " ORDER BY id"
        ).fetchall()
    )
    return [json.loads(row["reason"])["code"] for row in rows]


def _v(
    version: int, *, device: str = DEVICE, site: str = SITE_ID, **kw: object
) -> dict:
    return policy_payload(
        KEY, device_id=device, site_id=site, policy_version=version, **kw
    )


async def _applied(
    runtime: OriRuntime,
    served: _Served,
    version: int,
    **kw: str,
) -> None:
    rt: Any = runtime
    _serve(served, _v(version, **kw))
    assert await _fetch(rt) is True
    assert rt._dispatcher.current_policy_version() == version


# ---- hostile payloads, with a policy in force ------------------------------------


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (lambda: _v(6, device="dev-b"), "wrong_recipient"),
        (lambda: _v(6, site="site-other"), "wrong_recipient"),
        (lambda: _v(6, device="DEV-A"), "wrong_recipient"),
        (lambda: {k: v for k, v in _v(6).items() if k != "device_id"}, "malformed"),
        (lambda: {**_v(6), "device_id": DEVICE + "x"}, "bad_signature"),
        (lambda: {**_v(6), "extra": 1}, "bad_signature"),
        (lambda: {**_v(6), "signature": "ed25519:AAAA"}, "malformed"),
        (lambda: {**_v(6), "signatures": []}, "malformed_signature_set"),
        (
            lambda: {**_v(6), "signatures": [*_v(6)["signatures"]] * 2},
            "malformed_signature_set",
        ),
        (
            lambda: {**_v(6), "signatures": ["ml-dsa-44:AAAA"]},
            "unknown_algorithm",
        ),
        (lambda: {**_v(6), "policy_version": 6.0}, "malformed"),
        (lambda: {**_v(6), "relay_b_enabled": 1}, "malformed"),
    ],
)
async def test_a_refused_payload_leaves_the_policy_in_force_and_the_floor(
    tmp_path: Path, served: _Served, payload: Callable[[], dict[str, object]], code: str
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        await _applied(rt, served, 5)
        _serve(served, payload())
        assert await _fetch(rt) is False
        assert rt._dispatcher.current_policy_version() == 5
        assert await _codes(rt) == [code]
        assert await rt._state_store.get_device_policy_floor(SITE_ID, DEVICE) == 5
    finally:
        await rt._state_store.close()


async def test_an_extra_member_signed_with_the_rest_is_accepted(
    tmp_path: Path, served: _Served
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        await _applied(rt, served, 5, entitlement_status="active")
    finally:
        await rt._state_store.close()


async def test_a_duplicate_member_is_malformed(tmp_path: Path, served: _Served) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        body = json.dumps(_v(5))
        _serve(served, (body[:-1] + ', "policy_version": 99}').encode())
        assert await _fetch(rt) is False
        assert await _codes(rt) == ["malformed"]
    finally:
        await rt._state_store.close()


async def test_a_v3_payload_is_refused_on_every_path(
    tmp_path: Path, served: _Served
) -> None:
    v3 = {k: v for k, v in _v(5).items() if k != "signatures"}
    v3["signature"] = "ed25519:" + base64.b64encode(
        KEY.sign(canonical_signed_payload(v3))
    ).decode("ascii")
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        _serve(served, v3)
        assert await _fetch(rt) is False
        await rt._state_store.record_device_policy(
            site_id=SITE_ID,
            device_id=DEVICE,
            policy_version=5,
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=v3["valid_until"],
            issued_at=v3["issued_at"],
            signature=v3["signature"],
            raw_payload=json.dumps(v3),
        )
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() is None
        assert await _codes(rt) == ["malformed", "malformed"]
    finally:
        await rt._state_store.close()


async def test_a_runtime_with_no_site_refuses_every_payload(
    tmp_path: Path, served: _Served
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db", _config(site=""))
    try:
        for site in ("", SITE_ID):
            _serve(served, _v(5, site=site))
            assert await _fetch(rt) is False
        assert await _codes(rt) == ["wrong_recipient", "wrong_recipient"]
    finally:
        await rt._state_store.close()


# ---- the floor -------------------------------------------------------------------


@pytest.mark.parametrize(("version", "applied"), [(6, False), (7, True), (8, True)])
async def test_below_equal_and_above_the_floor(
    tmp_path: Path, served: _Served, version: int, applied: bool
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        await _applied(rt, served, 7)
        _serve(served, _v(version))
        assert await _fetch(rt) is applied
        assert await _codes(rt) == ([] if applied else ["below_floor"])
        assert rt._dispatcher.current_policy_version() == max(version, 7)
    finally:
        await rt._state_store.close()


async def test_the_floor_survives_a_restart(tmp_path: Path, served: _Served) -> None:
    db = tmp_path / "p.db"
    rt: Any = await _runtime(db)
    try:
        await _applied(rt, served, 7)
    finally:
        await rt._state_store.close()
    rt = await _runtime(db)
    try:
        _serve(served, _v(6))
        assert await _fetch(rt) is False
        assert await _codes(rt) == ["below_floor"]
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() == 7
    finally:
        await rt._state_store.close()


async def test_the_floor_survives_a_stored_policy_that_no_longer_verifies(
    tmp_path: Path, served: _Served
) -> None:
    db = tmp_path / "p.db"
    rt: Any = await _runtime(db)
    try:
        await _applied(rt, served, 7)
    finally:
        await rt._state_store.close()
    rotated = Ed25519PrivateKey.generate()
    rt = await _runtime(db, _config(key=public_b64(rotated)))
    try:
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() is None
        assert not rt._dispatcher.permits_tier_b_c_action(
            "trip_relay", ActionTier.SOFT_PHYSICAL
        )
        assert rt._dispatcher.permits_tier_b_c_action(
            "trip_relay", ActionTier.SAFETY_CRITICAL
        )
        assert await rt._state_store.get_device_policy_floor(SITE_ID, DEVICE) == 7
        _serve(served, policy_payload(rotated, device_id=DEVICE, policy_version=6))
        assert await _fetch(rt) is False
        _serve(served, policy_payload(rotated, device_id=DEVICE, policy_version=7))
        assert await _fetch(rt) is True
        assert await _codes(rt) == ["bad_signature", "below_floor"]
    finally:
        await rt._state_store.close()


async def test_moving_a_to_b_to_a_finds_as_floor(
    tmp_path: Path, served: _Served
) -> None:
    db = tmp_path / "p.db"
    rt: Any = await _runtime(db)
    try:
        await _applied(rt, served, 7)
    finally:
        await rt._state_store.close()
    rt = await _runtime(db, _config(device="dev-b"))
    try:
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() is None
        await _applied(rt, served, 1, device="dev-b")
    finally:
        await rt._state_store.close()
    rt = await _runtime(db)
    try:
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() == 7
        _serve(served, _v(6))
        assert await _fetch(rt) is False
        assert await _codes(rt) == ["below_floor"]
        assert await rt._state_store.get_device_policy_floor(SITE_ID, "dev-b") == 1
    finally:
        await rt._state_store.close()


async def test_a_failed_write_keeps_the_prior_policy_and_records_the_refusal(
    tmp_path: Path, served: _Served, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        await _applied(rt, served, 5)

        async def fails(**_kwargs: object) -> None:
            raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(rt._state_store, "record_device_policy", fails)
        _serve(served, _v(6, relay_c_enabled=False))
        assert await _fetch(rt) is False
        assert rt._dispatcher.current_policy_version() == 5
        assert rt._dispatcher._policy.relay_c_enabled is True
        assert await _codes(rt) == ["cache_write_failed"]
    finally:
        await rt._state_store.close()


async def _unreadable(*_pair: str) -> int | None:
    raise sqlite3.DatabaseError("database disk image is malformed")


async def test_an_unreadable_floor_mid_run_keeps_the_policy_in_force(
    tmp_path: Path, served: _Served, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    try:
        await _applied(rt, served, 5)
        monkeypatch.setattr(rt._state_store, "get_device_policy_floor", _unreadable)
        _serve(served, _v(6))
        assert await _fetch(rt) is False
        assert rt._dispatcher.current_policy_version() == 5
        assert await _codes(rt) == ["floor_unavailable"]
        monkeypatch.undo()
        monkeypatch.setattr("ori.policy.remote_fetch._http_get_json_bytes", served)
        assert await _fetch(rt) is True
        assert rt._dispatcher.current_policy_version() == 6
    finally:
        await rt._state_store.close()


async def test_an_unreadable_floor_at_start_holds_no_policy(
    tmp_path: Path, served: _Served, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "p.db"
    rt: Any = await _runtime(db)
    try:
        await _applied(rt, served, 5)
    finally:
        await rt._state_store.close()
    rt = await _runtime(db)
    try:
        monkeypatch.setattr(rt._state_store, "get_device_policy_floor", _unreadable)
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() is None
        assert await _codes(rt) == ["floor_unavailable"]
    finally:
        await rt._state_store.close()


async def test_an_unexpected_error_in_the_stored_load_holds_no_policy_and_starts(
    tmp_path: Path, served: _Served, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "p.db"
    rt: Any = await _runtime(db)
    try:
        await _applied(rt, served, 5)
    finally:
        await rt._state_store.close()

    def backend_fault(*_args: object) -> bool:
        raise RuntimeError("no such algorithm in this backend")

    monkeypatch.setattr("ori.policy.device_policy_v4.component_verifies", backend_fault)
    rt = await _runtime(db)
    try:
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() is None
        assert await _codes(rt) == ["unexpected_error"]
    finally:
        await rt._state_store.close()


async def test_applying_with_no_store_commits_no_floor_and_admits_nothing(
    tmp_path: Path, served: _Served
) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    store = rt._state_store
    try:
        _serve(served, _v(4))
        fetched = await fetch_remote_device_policy_bundle(
            rt._config.device_policy, recipient=policy_recipient(rt._config), floor=None
        )
        rt._state_store = None
        with pytest.raises(PolicyRefusedError) as exc:
            await rt._apply_fetched_remote_device_policy(
                config=rt._config, fetched=fetched, dispatcher=rt._dispatcher
            )
        assert exc.value.code == "cache_write_failed"
        assert rt._dispatcher.current_policy_version() is None
    finally:
        await store.close()


async def test_without_a_store_nothing_is_admitted(
    served: _Served, caplog: pytest.LogCaptureFixture
) -> None:
    rt: Any = OriRuntime(config_path="ori.yaml")
    rt._state_store = None
    rt._config = _config()
    rt._dispatcher = ActionDispatcher(config={"device_policy_enabled": True})
    _serve(served, _v(5))
    assert await _fetch(rt) is False
    assert rt._dispatcher.current_policy_version() is None
    assert "rejected code=floor_unavailable" in caplog.text


async def test_a_stored_policy_loaded_while_a_fetch_applies_never_replaces_it(
    tmp_path: Path, served: _Served, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The load reads the floor, a fetch commits and applies 7, then the load
    goes on with 5: the version in force refuses it."""
    import asyncio

    db = tmp_path / "p.db"
    rt: Any = await _runtime(db)
    try:
        await _applied(rt, served, 5)
    finally:
        await rt._state_store.close()
    rt = await _runtime(db)
    store = rt._state_store
    real_floor = store.get_device_policy_floor
    loading = asyncio.Event()
    release = asyncio.Event()

    async def held_floor(*pair: str) -> int | None:
        floor = await real_floor(*pair)
        if not loading.is_set():
            loading.set()
            await release.wait()
        return floor

    monkeypatch.setattr(store, "get_device_policy_floor", held_floor)
    try:
        load = asyncio.create_task(
            rt._load_cached_device_policy(rt._config, rt._dispatcher)
        )
        await asyncio.wait_for(loading.wait(), 10)
        await _applied(rt, served, 7)
        release.set()
        await load
        assert rt._dispatcher.current_policy_version() == 7
        assert await _codes(rt) == ["below_floor"]
    finally:
        await store.close()


async def test_a_stored_policy_is_not_held_to_the_skew_window(tmp_path: Path) -> None:
    rt: Any = await _runtime(tmp_path / "p.db")
    old = _v(5, timestamp=1_700_000_000, issued_at=1_700_000_000)
    try:
        await rt._state_store.record_device_policy(
            site_id=SITE_ID,
            device_id=DEVICE,
            policy_version=5,
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=old["valid_until"],
            issued_at=old["issued_at"],
            signature=",".join(old["signatures"]),
            raw_payload=json.dumps(old),
        )
        await rt._load_cached_device_policy(rt._config, rt._dispatcher)
        assert rt._dispatcher.current_policy_version() == 5
        assert await _codes(rt) == []
    finally:
        await rt._state_store.close()
