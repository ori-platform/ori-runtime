# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A host configured with a DevicePolicy source and holding no verified policy
behaves as under an expired lease: Tier A and D permitted, Tier B and C relay
actions refused.

It holds none when it never fetched one, when its cached policy fails
verification, and when the cache cannot be read. A host with no policy source
is self-hosted, and stays unrestricted.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from ori.config import ConfigValidationError
from ori.config._device_policy import parse_device_policy
from ori.network.events import ActionTier
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.runtime import OriRuntime
from ori.state.store import StateStore
from tests.test_runtime import _stop_and_join, minimal_config  # noqa: F401
from tests.waiting import wait_until

KEY_B64 = base64.b64encode(bytes(32)).decode("ascii")
TIERS = (
    ActionTier.INFORMATIONAL,
    ActionTier.SOFT_PHYSICAL,
    ActionTier.HARD_PHYSICAL,
    ActionTier.SAFETY_CRITICAL,
)


def _held(*, valid_for_s: int = 600) -> DevicePolicy:
    return DevicePolicy(
        tier="cloud",
        relay_b_enabled=True,
        relay_c_enabled=True,
        cloud_llm_enabled=True,
        valid_until=int(time.time()) + valid_for_s,
        policy_version=3,
        issued_at=int(time.time()) - 10,
        signature="ed25519:test",
    )


def _dispatcher(*, source: bool) -> ActionDispatcher:
    return ActionDispatcher(
        config={"relay_enabled": True, "device_policy_enabled": source}
    )


def _permitted(dispatcher: ActionDispatcher) -> dict[str, bool]:
    return {
        tier: dispatcher.permits_tier_b_c_action("trip_relay", tier) for tier in TIERS
    }


EXPIRED_LEASE = {"A": True, "B": False, "C": False, "D": True}
ALL = {"A": True, "B": True, "C": True, "D": True}


def test_none_held_allows_what_an_expired_lease_allows() -> None:
    expired = _held(valid_for_s=-10)
    none_held = DevicePolicy.none_held()
    # Each restriction holds on its own, not only behind the other.
    assert none_held.is_expired is True
    assert not (none_held.relay_b_enabled or none_held.relay_c_enabled)
    for tier in TIERS:
        assert none_held.permits_action(tier) is expired.permits_action(tier)
    assert none_held.permits_alert_class("anything") is True
    assert none_held.permits_external_alert(
        channel="sms", action_tier="A", current_month_count=10_000
    )


def test_a_configured_host_holds_none_until_a_policy_verifies() -> None:
    dispatcher = _dispatcher(source=True)
    assert dispatcher.current_policy_version() is None
    assert dispatcher.get_policy_state_snapshot()["available"] is False
    assert _permitted(dispatcher) == EXPIRED_LEASE

    dispatcher.update_policy(_held())
    assert _permitted(dispatcher) == ALL

    # Losing the policy returns to none held, never to unrestricted.
    dispatcher.update_policy(None)
    assert dispatcher.current_policy_version() is None
    assert _permitted(dispatcher) == EXPIRED_LEASE


def test_a_host_with_no_source_is_self_hosted_and_unrestricted() -> None:
    for dispatcher in (_dispatcher(source=False), ActionDispatcher(config={})):
        dispatcher._relay_b_c_enabled = True
        assert dispatcher.get_policy_state_snapshot()["tier"] == "self_hosted"
        assert _permitted(dispatcher) == ALL
        dispatcher.update_policy(None)
        assert _permitted(dispatcher) == ALL


@pytest.mark.parametrize(("source", "shown"), [(True, "restricted"), (False, "normal")])
def test_the_status_indicator_shows_the_policy_from_construction(
    source: bool, shown: str
) -> None:
    """Startup lights the indicator normal before the dispatcher exists; the
    dispatcher corrects it as it is built, with no policy update."""
    calls: list[tuple[str, str]] = []
    indicator = SimpleNamespace(
        set_policy_state=lambda state: calls.append(("policy", state))
    )
    ActionDispatcher(
        config={"device_policy_enabled": source}, status_indicator=indicator
    )
    assert calls == [("policy", shown)]


@pytest.mark.parametrize("section", ["yes", ["enabled"], 7])
def test_a_device_policy_section_that_is_no_mapping_is_refused(section: Any) -> None:
    with pytest.raises(ConfigValidationError):
        parse_device_policy(section)


def test_a_device_policy_section_with_invalid_types_is_refused() -> None:
    with pytest.raises(ConfigValidationError):
        parse_device_policy({"enabled": True, "request_timeout_ms": "soon"})


def test_an_absent_device_policy_section_is_no_source() -> None:
    assert parse_device_policy(None)["enabled"] is False


def _policy_config(path: Path) -> None:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["device_policy"] = {
        "enabled": True,
        # Nothing listens on port 1, so the startup fetch fails at once.
        "url": "https://127.0.0.1:1/policy",
        "auth_token": "token",
        "public_key_b64": KEY_B64,
        "request_timeout_ms": 500,
    }
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")


@pytest.mark.asyncio
@pytest.mark.parametrize("source", [True, False])
async def test_a_started_runtime_whose_fetch_failed_holds_none(
    minimal_config: Path,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
    source: bool,
) -> None:
    """Through startup: the dispatcher is built knowing whether a source is
    configured, and a failed first fetch leaves a configured host holding none."""
    if source:
        _policy_config(minimal_config)
    runtime = OriRuntime(config_path=str(minimal_config))
    caplog.set_level(logging.WARNING, logger="ori.runtime")
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: runtime._event_bus is not None or start_task.done(),
            what="startup to pass the dispatcher stage",
        )
        assert not start_task.done(), start_task
        dispatcher = runtime._dispatcher
        assert dispatcher is not None
        policy = dispatcher._active_policy()
        if source:
            assert dispatcher.current_policy_version() is None
            assert not policy.permits_action(ActionTier.SOFT_PHYSICAL)
            assert not policy.permits_action(ActionTier.HARD_PHYSICAL)
            # The fetch is a background task: wait for its outcome.
            await wait_until(
                lambda: "no verified DevicePolicy is held" in caplog.text,
                what="the failed startup fetch to be reported",
            )
            assert dispatcher.current_policy_version() is None
        else:
            assert policy.tier == "self_hosted"
            assert policy.permits_action(ActionTier.HARD_PHYSICAL)
            assert "no verified DevicePolicy is held" not in caplog.text
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_cached_policy_that_fails_verification_leaves_none_held(
    tmp_path: Path,
) -> None:
    runtime = OriRuntime(config_path="ori.yaml")
    runtime._state_store = StateStore(str(tmp_path / "policy.db"))
    await runtime._state_store.open()
    dispatcher = _dispatcher(source=True)
    try:
        await runtime._state_store.record_device_policy(
            site_id="site-01",
            device_id="dev-01",
            policy_version=9,
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=int(time.time()) + 600,
            issued_at=int(time.time()),
            signature="ed25519:" + base64.b64encode(bytes(64)).decode("ascii"),
            raw_payload='{"tier":"cloud","signature":"ed25519:AAAA"}',
        )
        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-01", site_id="site-01"),
            device_policy={"enabled": True, "public_key_b64": KEY_B64},
        )
        await runtime._load_cached_device_policy(cfg, dispatcher)
    finally:
        await runtime._state_store.close()
    assert dispatcher.current_policy_version() is None
    assert _permitted(dispatcher) == EXPIRED_LEASE


@pytest.mark.asyncio
async def test_a_cache_that_cannot_be_read_leaves_none_held(tmp_path: Path) -> None:
    runtime = OriRuntime(config_path="ori.yaml")
    store = StateStore(str(tmp_path / "policy.db"))
    await store.open()

    async def unreadable(*_pair: str) -> Any:
        raise RuntimeError("simulated: the cache cannot be read")

    store.get_latest_device_policy_cache = unreadable  # type: ignore[method-assign]
    runtime._state_store = store
    dispatcher = _dispatcher(source=True)
    try:
        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-01", site_id="site-01"),
            device_policy={"enabled": True, "public_key_b64": KEY_B64},
        )
        await runtime._load_cached_device_policy(cfg, dispatcher)
    finally:
        await store.close()
    assert dispatcher.current_policy_version() is None
    assert _permitted(dispatcher) == EXPIRED_LEASE
