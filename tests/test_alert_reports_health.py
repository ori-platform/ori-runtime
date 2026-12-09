# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-health/v4 `alert_reports`: alert-delivery/v1's losses, counted.

Losses are produced through the real reporter and store, and read from the real
`_build_health_snapshot`. The member set is taken from the vendored v4 vectors.
"""

import json
import pathlib
import time
from typing import Any

from ori.runtime import OriRuntime
from ori.state import _alert_reports
from tests.test_alert_delivery_reports import (
    _observed,
    _Rig,
    _WhatsAppProvider,
)
from tests.test_alert_delivery_reports import (
    rig as rig,  # noqa: F401  (the fixture)
)

_VECTORS = json.loads(
    (
        pathlib.Path(__file__).resolve().parent
        / "vectors"
        / "runtime_health"
        / "health-vectors-v4.json"
    ).read_text()
)


def _v4_members() -> set[str]:
    def find(node: Any) -> dict[str, Any] | None:
        if isinstance(node, dict):
            if isinstance(node.get("alert_reports"), dict):
                return node["alert_reports"]
            values = list(node.values())
        elif isinstance(node, list):
            values = node
        else:
            return None
        for value in values:
            found = find(value)
            if found is not None:
                return found
        return None

    block = find(_VECTORS)
    assert block is not None and block["state"] == "available"
    return set(block)


async def _block(runtime: Any) -> dict[str, Any]:
    return (await runtime._build_health_snapshot())["alert_reports"]


def _zeros() -> dict[str, int]:
    return dict.fromkeys(_v4_members() - {"state", "report_key_loaded"}, 0)


async def test_an_untouched_store_reports_every_v4_member_at_zero(rig: _Rig) -> None:
    rig.runtime._evidence_attestor = rig.signer  # type: ignore[assignment]
    # The test signer carries only the report-key methods, so the block is read
    # on its own rather than through a whole snapshot.
    block = await rig.runtime._alert_reports_health()
    assert set(block) == _v4_members()
    assert block == {"state": "available", "report_key_loaded": True, **_zeros()}


async def test_report_key_loaded_follows_the_evidence_key(rig: _Rig) -> None:
    assert (await _block(rig.runtime))["report_key_loaded"] is False  # no evidence
    rig.runtime._evidence_attestor = rig.signer  # type: ignore[assignment]
    rig.signer.loaded = False
    assert (await rig.runtime._alert_reports_health())["report_key_loaded"] is False
    rig.signer.loaded = True
    assert (await rig.runtime._alert_reports_health())["report_key_loaded"] is True


async def test_an_unreported_attempt_is_counted(rig: _Rig) -> None:
    async def broken(**_kwargs: Any) -> int:
        raise OSError("disk full")

    rig.store.record_alert_attempt = broken  # type: ignore[method-assign]
    assert await rig.notify(rig.sender(_WhatsAppProvider())) is True
    assert (await _block(rig.runtime))["unreported_attempts"] == 1


async def test_a_loss_held_only_in_memory_is_reported_with_the_rest(rig: _Rig) -> None:
    async def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("disk full")

    rig.store.record_alert_attempt = broken  # type: ignore[method-assign]
    rig.store.count_unreported = broken  # type: ignore[method-assign]
    assert await rig.notify(rig.sender(_WhatsAppProvider())) is True
    assert rig.reporter.unreported_in_memory == {_alert_reports.UNREPORTED_ATTEMPTS: 1}
    assert (await _block(rig.runtime))["unreported_attempts"] == 1


async def test_full_queue_drops_are_counted_by_notice_kind(
    rig: _Rig, monkeypatch
) -> None:
    monkeypatch.setattr(_alert_reports, "QUEUE_LIMIT", _alert_reports.TALLY_RESERVE + 1)
    await _observed(rig.store, "optional", 2)
    await _observed(rig.store, "tier_d", 2)
    await _observed(rig.store, "protection_degraded", 1)
    await rig.reporter.start()
    block = await _block(rig.runtime)
    assert block["dropped_optional_observations"] == 2
    assert block["dropped_tier_d_observations"] == 2
    assert block["dropped_protection_degraded_observations"] == 0


# Written from alert-delivery/v1's counter names and runtime-health/v4's table,
# not read from the code under test.
_COUNTER_MEMBER = {
    "unreported_attempts": "unreported_attempts",
    "unreported_observations": "unreported_observations",
    "unreported_withholdings": "unreported_withholdings",
    "dropped_observations:optional": "dropped_optional_observations",
    "dropped_observations:tier_d": "dropped_tier_d_observations",
    "dropped_observations:protection_degraded": "dropped_protection_degraded_observations",
    "class_overflow:disabled": "disabled_overflow",
    "class_overflow:capped": "capped_overflow",
    "refused:not_canonical": "refused_not_canonical",
    "refused:malformed": "refused_malformed",
    "refused:device_mismatch": "refused_device_mismatch",
}


async def test_each_counter_reaches_its_member(rig: _Rig) -> None:
    assert set(_COUNTER_MEMBER.values()) == _v4_members() - {
        "state",
        "report_key_loaded",
    }
    for offset, name in enumerate(_COUNTER_MEMBER, start=1):
        await rig.store.count_unreported(name, offset)
    await rig.store.count_unreported("refused:queue_full", 99)  # retryable: no member
    block = await _block(rig.runtime)
    for offset, member in enumerate(_COUNTER_MEMBER.values(), start=1):
        assert block[member] == offset, member


async def test_a_class_past_the_months_names_is_counted_as_overflow(rig: _Rig) -> None:
    # The limit is per month and channel, so each reason gets its own channel.
    for reason, channel in (("disabled", "sms"), ("capped", "whatsapp")):
        for n in range(_alert_reports.CLASS_NAMES_PER_MONTH + 1):
            await rig.store.count_withheld_notice(
                key_identity="k",
                channel=channel,
                alert_class=f"{reason}-class-{n}",
                reason=reason,
                month="2026-12",
            )
    await rig.store.count_withheld_notice(
        key_identity="k",
        channel="sms",
        alert_class="disabled-class-extra",
        reason="disabled",
        month="2026-12",
    )
    block = await _block(rig.runtime)
    assert (block["disabled_overflow"], block["capped_overflow"]) == (2, 1)


async def test_unreadable_counts_report_no_count(rig: _Rig) -> None:
    async def broken() -> dict[str, int]:
        raise OSError("locked")

    rig.store.alert_report_counters = broken  # type: ignore[method-assign]
    assert await _block(rig.runtime) == {
        "state": "unavailable",
        "report_key_loaded": False,
    }


async def test_an_unopened_store_is_starting() -> None:
    runtime: Any = OriRuntime(config_path="ori.yaml")
    assert await _block(runtime) == {"state": "starting", "report_key_loaded": False}


async def test_no_count_changes_status(rig: _Rig) -> None:
    before = await rig.runtime._build_health_snapshot()
    for name in _alert_reports.HEALTH_COUNT_MEMBERS:
        await rig.store.count_unreported(name, 5)
    after = await rig.runtime._build_health_snapshot()
    for member in ("status", "critical", "degradation_reasons"):
        assert after.get(member) == before.get(member)


async def test_losses_held_in_memory_wait_out_an_unreadable_store(rig: _Rig) -> None:
    rig.reporter.unreported_in_memory[_alert_reports.UNREPORTED_OBSERVATIONS] = 2
    readable = rig.store.alert_report_counters

    async def broken() -> dict[str, int]:
        raise OSError("locked")

    rig.store.alert_report_counters = broken  # type: ignore[method-assign]
    assert "unreported_observations" not in await _block(rig.runtime)
    rig.store.alert_report_counters = readable  # type: ignore[method-assign]
    assert (await _block(rig.runtime))["unreported_observations"] == 2


async def test_a_store_never_set_past_the_startup_deadline_is_unavailable() -> None:
    runtime: Any = OriRuntime(config_path="ori.yaml")
    runtime._process_started_monotonic = time.monotonic() - 86_400
    assert await _block(runtime) == {"state": "unavailable", "report_key_loaded": False}


def test_the_publisher_is_not_started_before_a_receiver_takes_v1() -> None:
    """alert-delivery/v1 Rollout: a gateway, then a receiver, before any runtime
    publishes. Health's half is met; no receiver has adopted v1."""
    source = pathlib.Path(__file__).resolve().parents[1] / "ori" / "runtime"
    callers = [
        path.name
        for path in source.glob("*.py")
        if "build_alert_delivery_publisher(" in path.read_text()
        and path.name != "_gateway_wiring.py"
    ]
    assert callers == []
