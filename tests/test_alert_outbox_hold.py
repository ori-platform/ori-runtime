# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The alert-outbox ages that decide a condition never fall below the hold.

runtime-health/v4 (*Ages that decide a condition*): each of the three members is
the greatest, over its unresolved alerts, of the wall interval and how long this
process has held the alert on a monotonic clock, held from when this process
queued it or from its start for one found already queued.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ori.runtime._alert_outbox_health import (
    TIER_D_AGE_BOUND_MS,
    alert_outbox_block,
    alert_outbox_conditions,
)
from ori.state import _alerts, _core
from ori.state.store import StateStore

pytestmark = pytest.mark.asyncio

QUEUED_WALL = 10_000_000_000
CONFIGURED = {"tier_d_critical_warning_threshold": 3}


class _Clocks:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.wall = QUEUED_WALL
        self.mono = 1_000
        monkeypatch.setattr(_alerts, "now_ms", lambda: self.wall)
        monkeypatch.setattr(_alerts, "monotonic_ms", lambda: self.mono)
        monkeypatch.setattr(_core, "monotonic_ms", lambda: self.mono)


async def _store(path: Path) -> StateStore:
    store = StateStore(str(path))
    await store.open()
    return store


async def _queue(store: StateStore, alert_id: str, kind: str = "tier_d") -> bool:
    return await store.enqueue_alert(
        alert_id=alert_id,
        channel="sms",
        recipient="+2340000000000",
        message="m",
        action_tier="A",
        trigger_name="t",
        original_ts=1,
        notice_kind=kind,
    )


async def _block(store: StateStore, clocks: _Clocks) -> dict[str, Any]:
    return alert_outbox_block(
        await store.get_alert_outbox_summary(),
        state="available",
        now=clocks.wall,
        configured=CONFIGURED,
    )


async def test_a_step_back_never_lowers_a_tier_d_age_below_its_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "a1")
        clocks.mono += TIER_D_AGE_BOUND_MS
        clocks.wall = QUEUED_WALL - 86_400_000  # a day back
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] == TIER_D_AGE_BOUND_MS
    assert "tier_d_alert_delivery_unconfirmed" in alert_outbox_conditions(block)


async def test_below_the_bound_the_condition_does_not_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "a1")
        clocks.mono += TIER_D_AGE_BOUND_MS - 1
        clocks.wall = QUEUED_WALL - 86_400_000
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] == TIER_D_AGE_BOUND_MS - 1
    assert alert_outbox_conditions(block) == []


async def test_the_wall_interval_counts_when_it_is_the_greater(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "a1")
        clocks.mono += 10
        clocks.wall = QUEUED_WALL + TIER_D_AGE_BOUND_MS
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] == TIER_D_AGE_BOUND_MS


async def test_an_alert_found_queued_is_held_from_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    earlier = await _store(tmp_path / "s.db")
    try:
        assert await _queue(earlier, "a1")
    finally:
        await earlier.close()
    clocks.mono = 50_000  # a new process's clock
    store = await _store(tmp_path / "s.db")
    try:
        clocks.mono += 1_234
        clocks.wall = QUEUED_WALL - 86_400_000
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] == 1_234


async def test_each_member_covers_its_own_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "d", "tier_d")
        clocks.mono += 100
        assert await _queue(store, "p", "protection_degraded")
        clocks.mono += 100
        assert await _queue(store, "o", "optional")
        clocks.mono += 3_600_000
        clocks.wall = QUEUED_WALL - 86_400_000
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] == 3_600_200
    assert block["protection_degraded_oldest_age_ms"] == 3_600_100
    # Every alert but a Tier D notification, the optional notice included.
    assert block["oldest_non_tier_d_age_ms"] == 3_600_100
    assert "alert_delivery_overdue" in alert_outbox_conditions(block)


async def test_a_duplicate_keeps_the_first_hold_and_a_resolved_alert_is_forgotten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "a1")
        clocks.mono += 500
        assert not await _queue(store, "a1")
        clocks.wall = QUEUED_WALL - 86_400_000
        assert (await _block(store, clocks))["tier_d_oldest_age_ms"] == 500
        await store.mark_alert_accepted(
            "a1",
            accepted_channel="sms",
            provider_message_id="m1",
            provider_status="Success",
            accepted_at_ms=clocks.wall,
        )
        block = await _block(store, clocks)
        held = dict(store._alert_held_since)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] is None
    assert held == {}


async def test_a_failed_enqueue_leaves_no_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        with pytest.raises(Exception):  # noqa: B017 - any store failure
            await store.enqueue_alert(
                alert_id="a1",
                channel="sms",
                recipient="+2340000000000",
                message="m",
                action_tier="A",
                trigger_name="t",
                original_ts=1,
                notice_kind=object(),  # type: ignore[arg-type]
            )
        held = dict(store._alert_held_since)
    finally:
        await store.close()
    assert held == {}


async def test_an_optional_notice_alone_ages_the_non_tier_d_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "o", "optional")
        clocks.mono += 3_600_000
        clocks.wall = QUEUED_WALL - 86_400_000
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["oldest_non_tier_d_age_ms"] == 3_600_000
    assert alert_outbox_conditions(block) == ["alert_delivery_overdue"]


async def test_a_duplicate_never_moves_a_hold_even_while_a_summary_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    seen: list[int | None] = []
    try:
        assert await _queue(store, "a1")
        clocks.mono += 600_000
        real = store._conn
        assert real is not None

        class _Reading:
            """The writer connection, reading the holds as the insert runs."""

            def __getattr__(self, name: str) -> Any:
                return getattr(real, name)

            def execute(self, sql: str, *args: Any) -> Any:
                if "INSERT INTO alert_outbox" in sql:
                    seen.append(store._alert_holds_sync(real)["tier_d_held_ms"])
                return real.execute(sql, *args)

        store._conn = _Reading()  # type: ignore[assignment]
        try:
            assert not await _queue(store, "a1")
        finally:
            store._conn = real
    finally:
        await store.close()
    assert seen == [600_000]


async def test_a_duplicate_of_an_alert_found_queued_keeps_the_start_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    earlier = await _store(tmp_path / "s.db")
    try:
        assert await _queue(earlier, "a1")
    finally:
        await earlier.close()
    clocks.mono = 50_000
    store = await _store(tmp_path / "s.db")
    try:
        clocks.mono += 700
        assert not await _queue(store, "a1")
        clocks.mono += 300
        clocks.wall = QUEUED_WALL - 86_400_000
        block = await _block(store, clocks)
    finally:
        await store.close()
    assert block["tier_d_oldest_age_ms"] == 1_000


async def test_pruning_forgets_only_resolved_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "a1")
        clocks.mono += 500
        assert await _queue(store, "a2")
        await store.mark_alert_accepted(
            "a1",
            accepted_channel="sms",
            provider_message_id="m1",
            provider_status="Success",
            accepted_at_ms=clocks.wall,
        )
        await _block(store, clocks)  # prunes a1
        clocks.mono += 100
        clocks.wall = QUEUED_WALL - 86_400_000
        block = await _block(store, clocks)
        held = dict(store._alert_held_since)
    finally:
        await store.close()
    # a2 keeps its own hold, not the store's start.
    assert block["tier_d_oldest_age_ms"] == 100
    assert set(held) == {"a2"}


async def test_an_accepted_alert_retried_ages_no_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "a1")
        await store.mark_alert_accepted(
            "a1",
            accepted_channel="sms",
            provider_message_id="m1",
            provider_status="Success",
            accepted_at_ms=clocks.wall,
        )
        await store.mark_alert_attempt_failed("a1")
        clocks.mono += TIER_D_AGE_BOUND_MS
        summary = await store.get_alert_outbox_summary()
    finally:
        await store.close()
    assert summary["tier_d_held_ms"] is None
    assert summary["non_tier_d_held_ms"] is None


async def test_a_row_with_no_notice_kind_ages_the_non_tier_d_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    try:
        assert await _queue(store, "legacy", "optional")

        def legacy() -> None:
            assert store._conn is not None
            store._conn.execute(
                "UPDATE alert_outbox SET notice_kind = NULL WHERE alert_id = 'legacy'"
            )
            store._conn.commit()

        await store._run_write(legacy)
        clocks.mono += 1_000
        summary = await store.get_alert_outbox_summary()
    finally:
        await store.close()
    assert summary["non_tier_d_held_ms"] == 1_000


async def test_a_new_alert_is_held_before_any_read_can_see_its_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clocks = _Clocks(monkeypatch)
    store = await _store(tmp_path / "s.db")
    seen: list[int | None] = []
    try:
        clocks.mono += 900_000  # long after the store opened
        real = store._conn
        assert real is not None

        class _Reading:
            """The writer connection, reading the holds just after the insert."""

            def __getattr__(self, name: str) -> Any:
                return getattr(real, name)

            def execute(self, sql: str, *args: Any) -> Any:
                result = real.execute(sql, *args)
                if "INSERT INTO alert_outbox" in sql:
                    seen.append(store._alert_holds_sync(real)["tier_d_held_ms"])
                return result

        store._conn = _Reading()  # type: ignore[assignment]
        try:
            assert await _queue(store, "a1")
        finally:
            store._conn = real
    finally:
        await store.close()
    # Held from its own queueing, never from the store's start.
    assert seen == [0]
