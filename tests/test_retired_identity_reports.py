# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A replacement identity reports nothing its predecessor recorded.

alert-delivery/v1 *Key changes*: changing `device_id` drops every record still
in the report queue, signed or not, and counts each. Each test runs a site's
notices as one identity over the real store, signer and publishers, replaces it
through `ori config-set retire-identity` and the runtime's own configuration
stage, and reads what the next identity gives the broker client.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest

from ori import cli
from ori.config import ConfigValidationError
from ori.config_set import start as start_module
from ori.config_set.location import record_directory
from ori.config_set.record import Missing, Unlatched, read_record, retired_name
from ori.gateway.alert_delivery_publisher import AlertDeliveryPublisher
from ori.runtime import OriRuntime
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor
from ori.state import _app_notices as app_notice_store
from ori.state.store import StateStore
from tests.config_set.test_runtime_start import _document
from tests.package_layout import patch_runtime
from tests.test_alert_delivery_reports import _WhatsAppProvider
from tests.test_app_notices import Client, Rig, rows
from tests.waiting import wait_until

RETIRED = "site-a-01"
REPLACEMENT = "site-a-02"


class _StoreReachedError(Exception):
    """The configuration stage passed and the start reached the store."""


@pytest.fixture(autouse=True)
def _stop_at_the_store(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _stop(self: OriRuntime, context: object) -> None:
        raise _StoreReachedError

    monkeypatch.setattr(OriRuntime, "_stage_store", _stop)


@pytest.fixture
def config(tmp_path: Path) -> Path:
    return _document(tmp_path / "site" / "ori.yaml", RETIRED)


def _store_path(config: Path) -> Path:
    return config.parent / "ori_state.db"


async def _start(config: Path, device_id: str) -> None:
    """Run the start as *device_id* up to the stage that opens the store."""
    _document(config, device_id)
    with pytest.raises(_StoreReachedError):
        await OriRuntime(config_path=str(config)).start()


async def _refused(config: Path, device_id: str) -> str:
    _document(config, device_id)
    with pytest.raises(ConfigValidationError) as refused:
        await OriRuntime(config_path=str(config)).start()
    return str(refused.value)


async def _retire() -> int:
    return await asyncio.to_thread(cli.main, ["config-set", "retire-identity"])


@contextlib.asynccontextmanager
async def _running(
    config: Path, device_id: str, *, key: str = "kept", version: int = 1
) -> AsyncGenerator[Rig, None]:
    """*device_id*'s notice path, signer and publishers over the site's store.

    *key* names its evidence key file; the evidence store is its own.
    """
    attestor = FirstPartyEvidenceAttestor(
        db_path=str(config.parent / f"{device_id}.db"),
        key_path=str(config.parent / f"{key}.key"),
        device_secret="install-secret-for-replacement-tests",
        device_id=device_id,
    )
    assert await attestor.start()
    store = StateStore(str(_store_path(config)))
    await store.open()
    rig = Rig(store, device_id)
    rig.signer = attestor  # type: ignore[assignment]
    rig.seal = attestor.sign_app_notice_record  # type: ignore[method-assign]
    rig.sign_at(version)
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch_runtime(patch, "now_ms", lambda: rig.time.ms)
            yield rig
    finally:
        await rig.reporter.drain(5.0)
        await store.close()
        attestor.close()


async def _published(rig: Rig) -> list[dict[str, Any]]:
    """Everything both publishers give the broker over several passes."""
    client = Client()
    reports = AlertDeliveryPublisher(
        broker_url="mqtt://127.0.0.1:1883",
        device_id=rig.device_id,
        store=rig.store,
        signing=rig.signing,
        message_auth=rig.auth,
        client_factory=lambda **_: None,
        monotonic=lambda: rig.time.mono,
        now=lambda: rig.time.ms,
    )
    before = len(rig.client.published)
    for _ in range(4):
        rig.time.advance(120)
        await reports.publish_due(client)
        await rig.publisher.record_silence()
        await rig.publish()
    sent = client.published + rig.client.published[before:]
    assert {topic.split("/")[1] for topic, *_ in sent} <= {rig.device_id}
    return [json.loads(body) for _, body, _, _ in sent]


async def _attempt(rig: Rig, name: str, *, key: bool = True, end: bool = True) -> None:
    """One attempt of *name*, as the notice path records one."""
    await rig.store.record_alert_attempt(
        delivery_attempt_id=name * 16,
        alert_id=name,
        report_alert_id=name * 16,
        notice="optional",
        alert_class=None,
        channel="sms",
        attempted_at_ms=rig.clock.issue(),
        key_identity=rig.signing.key_identity() if key else None,
    )
    if end:
        await rig.store.record_alert_observation(
            name * 16,
            outcome="accepted",
            detail=None,
            provider_message_id=f"id-{name}",
        )


async def _leave_every_kind(rig: Rig) -> None:
    """Reports and notices in each state a stop can leave them in."""
    rig.runtime._app_notices = None
    # Signed and queued: a submission and a tally's snapshot.
    await _attempt(rig, "a")
    for _ in range(3):
        rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    await rig.reporter.drain(5.0)
    assert await rig.signing.sign_pending() == 2
    # Queued unsigned: an accepted notice's, and those of one no provider took.
    await _attempt(rig, "b")
    await rig.notify(alert_sender=rig.sender(_WhatsAppProvider("x"), sms="y"))
    # Unqueued, with a key and from before one loaded; and a call never answered.
    await _attempt(rig, "c")
    await _attempt(rig, "d", key=False)
    await _attempt(rig, "e", key=False, end=False)
    # A withheld notice no snapshot carries.
    rig.reporter.withheld(channel="sms", alert_class=None, reason="capped")
    # Two open app notices: one published, one not.
    await rig.raise_notice()
    assert await rig.publish() == 1
    await rig.raise_notice()


async def _counters(config: Path) -> dict[str, int]:
    store = StateStore(str(_store_path(config)), read_only=True)
    await store.open()
    try:
        return await store.alert_report_counters()
    finally:
        await store.close()


#: What `_leave_every_kind` leaves unreported: a, b, c, d, and the outbox
#: notice's two attempts; and every withheld notice.
LEFT = {"unreported_observations": 6, "unreported_withholdings": 4}


@pytest.mark.parametrize("key", ["kept", "new"])
@pytest.mark.parametrize("version", [1, 3])
async def test_a_replacement_publishes_nothing_the_retired_identity_left(
    config: Path, key: str, version: int
) -> None:
    await _start(config, RETIRED)
    async with _running(config, RETIRED, version=version) as rig:
        await _leave_every_kind(rig)
    # At v 3 both open app attempts are reported, so their ends are counted.
    left = {**LEFT, "unreported_observations": 6 + (2 if version == 3 else 0)}

    assert await _retire() == cli.EXIT_OK
    await _start(config, REPLACEMENT)
    assert await _counters(config) == left

    async with _running(config, REPLACEMENT, key=key, version=version) as rig:
        rig.time.advance(60)
        # What a start derives: the attempt whose call was never answered.
        assert await rig.store.observe_unobserved_attempts(rig.clock.issue()) == 1
        # A provider's late word on a notice the retired identity sent.
        assert await rig.store.record_alert_provider_failure(
            alert_id="a", channel="sms", provider_message_id="id-a"
        )
        assert await _published(rig) == []
        left["unreported_observations"] += 2
        assert await rig.store.alert_report_counters() == left

        # Its own reports go out, as its own.
        await _attempt(rig, "f")
        rig.runtime._app_notices = None
        await rig.raise_notice()
        reports, notice = [], []
        for payload in await _published(rig):
            (notice if "record_b64" in payload else reports).append(payload)
        assert {p["device_id"] for p in reports + notice} == {REPLACEMENT}
        assert {p["delivery_attempt_id"] for p in reports} >= {"f" * 16}
        assert notice


async def test_a_pending_notice_is_still_sent_and_its_later_attempts_are_counted(
    config: Path,
) -> None:
    await _start(config, RETIRED)
    async with _running(config, RETIRED) as rig:
        rig.runtime._app_notices = None
        for kind in ("optional", "tier_d", "protection_degraded"):
            await rig.notify(
                trigger_name=kind,
                notice_kind=kind,
                alert_sender=rig.sender(_WhatsAppProvider("x"), sms="y"),
            )
    assert await _retire() == cli.EXIT_OK
    await _start(config, REPLACEMENT)
    async with _running(config, REPLACEMENT) as rig:
        before = await rig.store.alert_report_counters()
        assert before == {"unreported_observations": 6}
        provider = _WhatsAppProvider()
        pending = await rig.store.get_retryable_alerts()
        assert [row["notice_kind"] for row in pending] == [
            "optional",
            "tier_d",
            "protection_degraded",
        ]
        rig.runtime._alert_outbox_retry_interval_s = 0.01
        loop = asyncio.create_task(
            rig.runtime._alert_delivery_loop(rig.sender(provider))
        )
        await wait_until(lambda: provider.calls >= 3, what="the retries")
        rig.runtime._shutdown_event.set()
        await loop
        await rig.reporter.drain(5.0)
        assert provider.calls == 3
        assert await rig.store.get_retryable_alerts() == []
        assert await _published(rig) == []
        assert await rig.store.alert_report_counters() == {
            **before,
            "unreported_attempts": 3,
        }


async def test_the_same_identity_still_reports_what_it_recorded_before_its_key(
    config: Path,
) -> None:
    await _start(config, RETIRED)
    async with _running(config, RETIRED) as rig:
        await _attempt(rig, "a", key=False)
    await _start(config, RETIRED)
    async with _running(config, RETIRED) as rig:
        (report,) = {p["delivery_attempt_id"] for p in await _published(rig)}
        assert report == "a" * 16
        assert await rig.store.alert_report_counters() == {}


async def test_a_restart_of_the_replacement_drops_nothing(config: Path) -> None:
    """The replacement's own queue outlives its restarts, and goes when it is
    replaced in turn."""
    await _start(config, RETIRED)
    assert await _retire() == cli.EXIT_OK
    await _start(config, REPLACEMENT)
    async with _running(config, REPLACEMENT) as rig:
        await _attempt(rig, "a", key=False)
    await _start(config, REPLACEMENT)
    async with _running(config, REPLACEMENT) as rig:
        assert await rig.signing.sign_pending() == 1
    assert await _counters(config) == {}
    assert await _retire() == cli.EXIT_OK
    await _start(config, "site-a-03")
    async with _running(config, "site-a-03") as rig:
        assert await _published(rig) == []
    assert await _counters(config) == {"unreported_observations": 1}


async def test_the_drop_is_synced_before_the_new_record_is_committed(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    levels: list[int] = []
    drop = StateStore._drop_retired_sync

    def _seen(self: StateStore) -> None:
        assert self._conn is not None
        levels.append(self._conn.execute("PRAGMA synchronous").fetchone()[0])
        drop(self)

    opened = StateStore.open

    async def _open(self: StateStore) -> None:
        await opened(self)
        if self._conn is not None:
            self._conn.execute("PRAGMA synchronous = NORMAL")

    await _start(config, RETIRED)
    async with _running(config, RETIRED) as rig:
        await _attempt(rig, "a", key=False)
    assert await _retire() == cli.EXIT_OK
    monkeypatch.setattr(StateStore, "open", _open)
    monkeypatch.setattr(StateStore, "_drop_retired_sync", _seen)
    await _start(config, REPLACEMENT)
    assert levels == [2]


# ─── stops and refusals ──────────────────────────────────────────────────────


async def _queued(config: Path) -> tuple[int, int, int]:
    """Reports queued, observations unqueued and handovers open."""
    store = StateStore(str(_store_path(config)), read_only=True)
    await store.open()
    try:
        (row,) = await rows(
            store,
            "SELECT (SELECT COUNT(*) FROM alert_report_queue) AS a,"
            " (SELECT COUNT(*) FROM alert_observations WHERE queued = 0) AS b,"
            " (SELECT COUNT(*) FROM app_notices WHERE ended = 0) AS c",
        )
    finally:
        await store.close()
    return row["a"], row["b"], row["c"]


async def _left_by_the_retired(config: Path) -> tuple[int, int, int]:
    await _start(config, RETIRED)
    async with _running(config, RETIRED) as rig:
        await _leave_every_kind(rig)
    held = await _queued(config)
    assert all(held)
    return held


async def test_a_stop_between_the_drop_and_the_new_record_is_completed(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _left_by_the_retired(config)
    assert await _retire() == cli.EXIT_OK

    def _stopped(*_: object) -> None:
        raise OSError("stopped")

    with monkeypatch.context() as patch:
        patch.setattr(start_module, "commit_record", _stopped)
        assert "stopped" in await _refused(config, REPLACEMENT)
    assert isinstance(read_record(record_directory()), Missing)
    assert await _queued(config) == (0, 0, 0)
    # The retired identity cannot come back to the store in between.
    assert "retired" in await _refused(config, RETIRED)
    await _start(config, REPLACEMENT)
    assert await _counters(config) == LEFT


async def test_a_stop_inside_the_drop_leaves_every_report_for_the_next_start(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = await _left_by_the_retired(config)
    assert await _retire() == cli.EXIT_OK
    real = app_notice_store.AppNoticeStore._drop_reports_sync

    def _stopped(self: StateStore, *, signed: bool) -> None:
        real(self, signed=signed)
        raise sqlite3.OperationalError("disk I/O error")

    with monkeypatch.context() as patch:
        patch.setattr(StateStore, "_drop_reports_sync", _stopped)
        assert "disk I/O error" in await _refused(config, REPLACEMENT)
    assert isinstance(read_record(record_directory()), Missing)
    assert await _queued(config) == held
    assert await _counters(config) == {}
    await _start(config, REPLACEMENT)
    assert await _queued(config) == (0, 0, 0)
    assert await _counters(config) == LEFT


async def test_a_retire_stopped_after_its_link_and_run_again_drops_once(
    config: Path,
) -> None:
    await _left_by_the_retired(config)
    records = record_directory()
    (records / retired_name(RETIRED)).hardlink_to(records / "record.json")
    assert await _retire() == cli.EXIT_OK
    assert await _retire() == cli.EXIT_FAILED
    await _start(config, REPLACEMENT)
    assert await _counters(config) == LEFT


async def test_a_store_another_process_holds_refuses_the_new_identity(
    config: Path,
) -> None:
    held = await _left_by_the_retired(config)
    assert await _retire() == cli.EXIT_OK
    other = sqlite3.connect(_store_path(config))
    try:
        other.execute("BEGIN IMMEDIATE")
        assert "locked" in await _refused(config, REPLACEMENT)
    finally:
        other.close()
    assert isinstance(read_record(record_directory()), Missing)
    assert await _queued(config) == held
    await _start(config, REPLACEMENT)
    assert await _counters(config) == LEFT


async def test_a_damaged_store_refuses_the_new_identity(config: Path) -> None:
    await _start(config, RETIRED)
    assert await _retire() == cli.EXIT_OK
    damaged = b"not a database" * 100
    _store_path(config).write_bytes(damaged)
    assert "not a database" in await _refused(config, REPLACEMENT)
    assert isinstance(read_record(record_directory()), Missing)
    assert _store_path(config).read_bytes() == damaged


@pytest.mark.parametrize("content", [None, b""])
async def test_an_absent_store_is_left_for_the_reset_check(
    config: Path, content: bytes | None
) -> None:
    await _start(config, RETIRED)
    assert await _retire() == cli.EXIT_OK
    if content is not None:
        _store_path(config).write_bytes(content)
    await _start(config, REPLACEMENT)
    assert _store_path(config).exists() is (content is not None)
    assert not content and (content is None or _store_path(config).stat().st_size == 0)


async def test_a_store_from_before_reports_existed_starts(config: Path) -> None:
    await _start(config, RETIRED)
    async with _running(config, RETIRED) as rig:
        await rig.notify()
    conn = sqlite3.connect(_store_path(config))
    for table in (
        "alert_attempts",
        "alert_observations",
        "alert_withheld_tallies",
        "alert_report_queue",
        "app_notices",
    ):
        conn.execute(f"DROP TABLE {table}")
    conn.execute("ALTER TABLE alert_outbox DROP COLUMN report_alert_id")
    conn.commit()
    conn.close()
    assert await _retire() == cli.EXIT_OK
    await _start(config, REPLACEMENT)
    recorded = read_record(record_directory())
    assert isinstance(recorded, Unlatched) and recorded.device_id == REPLACEMENT


async def test_a_reset_store_keeps_what_was_signed(config: Path) -> None:
    """The reset's drop is the narrower one: only what was never signed."""
    async with _running(config, RETIRED) as rig:
        await _attempt(rig, "a")
        assert await rig.signing.sign_pending() == 1
        await _attempt(rig, "b")

        def mark() -> None:
            conn = rig.store._conn
            assert conn is not None
            conn.execute("INSERT INTO alert_report_reset (id) VALUES (1)")
            conn.commit()

        await rig.store._run_write(mark)
        assert await rig.store.refuse_after_reset()
        (kept,) = await rig.store.signed_alert_reports(8)
        assert json.loads(bytes(kept["record"]))["delivery_attempt_id"] == "a" * 16
        assert await rig.store.alert_report_counters() == {"unreported_observations": 1}
