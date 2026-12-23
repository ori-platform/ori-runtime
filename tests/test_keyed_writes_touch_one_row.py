# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A keyed write changes the row its key names and no other.

Each test writes under one key with a second row present, and checks the
second row afterwards, so a statement whose key matched every row would fail.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ori.security.approvers.forms import PhoneIngress
from ori.state.store import StateStore, TripJournal

DEVICE = "energy-monitor-ikeja-01"
EPOCH_A, EPOCH_B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
REF_A, REF_A2, REF_B = ("sha256:" + c * 64 for c in "123")


@pytest.fixture
async def store(tmp_path: Path) -> Any:
    s = StateStore(str(tmp_path / "s.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def _reference_rows(store: StateStore) -> dict[str, tuple[str, int]]:
    assert store._conn is not None
    return {
        str(epoch): (str(reference), int(replacements))
        for epoch, reference, replacements in store._conn.execute(
            "SELECT anchor_epoch_id, commissioning_reference, replacements"
            " FROM evidence_commissioning_reference"
        )
    }


async def test_a_forced_reference_replacement_leaves_another_epoch_alone(
    store: StateStore,
) -> None:
    for epoch, reference in ((EPOCH_A, REF_A), (EPOCH_B, REF_B)):
        outcome = await store.record_evidence_commissioning_reference(
            device_id=DEVICE,
            anchor_epoch_id=epoch,
            commissioning_reference=reference,
            force=False,
            recorded_at_ms=1_787_000_000_000,
        )
        assert outcome == {"ok": True, "replaced": False}

    outcome = await store.record_evidence_commissioning_reference(
        device_id=DEVICE,
        anchor_epoch_id=EPOCH_A,
        commissioning_reference=REF_A2,
        force=True,
        recorded_at_ms=1_787_000_000_500,
    )

    assert outcome == {"ok": True, "replaced": True}
    assert _reference_rows(store) == {
        EPOCH_A: (REF_A2, 1),
        EPOCH_B: (REF_B, 0),
    }


async def test_marking_one_safe_default_intent_leaves_anothers_outcome(
    store: StateStore,
) -> None:
    for proposal_id in ("AB12CD34", "EF56GH78"):
        assert await store.create_tier_c_safe_default_intent(
            proposal_id, "log_to_dashboard"
        )

    before = {
        i["proposal_id"]: i for i in await store.get_tier_c_safe_default_intents()
    }

    await store.mark_tier_c_safe_default_intent("AB12CD34", "executed")

    after = {i["proposal_id"]: i for i in await store.get_tier_c_safe_default_intents()}
    assert after["AB12CD34"]["outcome"] == "executed"
    assert after["EF56GH78"] == before["EF56GH78"]


def _rows(store: StateStore, sql: str) -> list[tuple[Any, ...]]:
    assert store._conn is not None
    return [tuple(row) for row in store._conn.execute(sql)]


async def test_a_delivery_status_for_one_alert_leaves_another_accepted_alert(
    store: StateStore,
) -> None:
    for alert_id in ("a1", "a2"):
        assert await store.enqueue_alert(
            alert_id=alert_id,
            channel="sms",
            recipient="+2340000000000",
            message="msg",
            action_tier="A",
            trigger_name="high_draw",
            original_ts=1234,
            notice_kind="optional",
        )
        await store.mark_alert_accepted(
            alert_id,
            accepted_channel="sms",
            provider_message_id=f"pm-{alert_id}",
            provider_status="queued",
            accepted_at_ms=2000,
        )
    other = "SELECT * FROM alert_outbox WHERE alert_id = 'a2'"
    before = _rows(store, other)

    await store.record_alert_delivery_status(
        "a1",
        provider_status="delivered",
        observed_at_ms=3000,
        delivered_at_ms=3000,
        terminal_failure=False,
    )

    assert _rows(store, other) == before


async def test_a_notice_stage_for_one_sensor_leaves_another(store: StateStore) -> None:
    for sensor in ("s1", "s2"):
        await store.set_measurement_degraded(sensor, notified=True)
    before = (await store.get_measurement_notice_schedule())["s2"]

    await store.set_measurement_notice_stage("s1", 2)

    schedule = await store.get_measurement_notice_schedule()
    assert schedule["s1"][1] == 2
    assert schedule["s2"] == before


async def test_a_causal_lookup_counts_a_hit_on_its_own_pattern_only(
    store: StateStore,
) -> None:
    for pattern in ("p1", "p2"):
        await store.store_causal_memory(pattern, f"resolution-{pattern}", 0.9)
    other = "SELECT * FROM causal_memory WHERE pattern_key = 'p2'"
    before = _rows(store, other)

    assert await store.lookup_causal_memory("p1") == "resolution-p1"

    assert _rows(store, other) == before


async def test_the_unread_cap_on_one_channel_keeps_another_channels_message(
    store: StateStore,
) -> None:
    sender = "+2340000000001"
    await store.store_incoming_message(
        "whatsapp", sender, "W", received_at_ms=1, ingress=PhoneIngress.MODEM
    )
    await store.store_incoming_message(
        "sms", sender, "S1", received_at_ms=2, ingress=PhoneIngress.MODEM
    )
    await store.store_incoming_message(
        "sms",
        sender,
        "S2",
        received_at_ms=3,
        keep_unconsumed=1,
        ingress=PhoneIngress.MODEM,
    )

    kept = _rows(
        store, "SELECT channel, message FROM inbound_messages ORDER BY received_at"
    )
    assert kept == [("whatsapp", "W"), ("sms", "S2")]


@pytest.mark.parametrize(
    "other",
    [("zone-b", "profile-a"), ("zone-a", "profile-b")],
    ids=["zone", "profile"],
)
async def test_resolving_one_pairs_intents_leaves_another_pairs(
    store: StateStore, other: tuple[str, str]
) -> None:
    journal = TripJournal(store)
    for zone, profile in (("zone-a", "profile-a"), other):
        await journal.append_intent(
            zone,
            profile,
            attempt_id=f"{zone}-{profile}",
            binding_seq=1,
            outcome="open_protected_circuit",
            created_at_ms=1,
        )
    await journal.append_record(
        "zone-a",
        "profile-a",
        command_status="command_issued",
        binding_seq=1,
        created_at_ms=2,
    )

    await journal.mark_resolved("zone-a", "profile-a")

    resolved = dict(
        _rows(
            store,
            "SELECT zone_id || '/' || profile_id, resolved FROM safety_trip_journal"
            " WHERE entry_kind = 'intent'",
        )
    )
    assert resolved == {"zone-a/profile-a": 1, "/".join(other): 0}
