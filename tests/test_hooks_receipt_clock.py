# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A producer's clock decides no bundled trigger and is not shown as the runtime's.

The shipped skills are loaded through the real loader, registered on a real
event bus and dispatched by the real coordinator over a real store. Each
reading is received on the runtime's clock, and its own clock is set ten hours
either side of that receipt: what reaches the Tier C trigger, and the time its
message shows, are the same as with no skew.
"""

from __future__ import annotations

import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from ori.network.event_bus import EventBus
from ori.network.events import OriEvent, ReasoningResult, SensorReading
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.dispatch_coordinator import DispatchCoordinator
from ori.reasoning.elevator import IntelligenceElevator, SkillContext
from ori.skills.hooks_api import HookContext
from ori.skills.loader import SkillLoader
from ori.state.store import StateStore
from tests.waiting import drained

_SKILLS = Path(__file__).resolve().parent.parent / "skills"
_HOURS = 3_600_000
SKEWS = [0, 10 * _HOURS, -10 * _HOURS]
_HHMM = re.compile(r"\b\d{2}:\d{2}\b")


def _utc(hour: int, minute: int = 0) -> int:
    return int(
        datetime(2026, 3, 11, hour, minute, tzinfo=timezone.utc).timestamp() * 1000
    )


@dataclass
class _Site:
    store: StateStore
    bus: EventBus
    coordinator: DispatchCoordinator
    dispatcher: ActionDispatcher
    clock: list[int]
    #: (trigger, action, operator message) for every act the dispatcher ran.
    acts: list[tuple[str, str, str]] = field(default_factory=list)

    async def receive(
        self,
        sensor_id: str,
        sensor_type: str,
        value: float,
        *,
        received_at_ms: int,
        skew_ms: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Admit and publish a reading as the runtime does, at *received_at_ms*."""
        self.clock[0] = received_at_ms
        reading = SensorReading(
            sensor_id=sensor_id,
            sensor_type=sensor_type,
            value=value,
            unit="x",
            timestamp=received_at_ms + skew_ms,
            quality=1.0,
            metadata={"source": "mqtt", **(metadata or {})},
            producer_time="reported",
        )
        event = OriEvent.from_reading(reading, "site-01")
        event.received_at_ms = received_at_ms
        self.store.admit_history(event)
        # The runtime does not await this row; landing it first keeps the
        # hooks' store calls clear of its write lock, which is not this test's subject.
        await self.store.history_admission.drain(5.0)
        await self.bus.publish(event)
        await self.coordinator.drain(timeout=5.0)

    def fired(self, trigger: str) -> list[str]:
        return [message for name, _action, message in self.acts if name == trigger]


@asynccontextmanager
async def _site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skill_name: str
) -> AsyncGenerator[_Site, None]:
    clock = [_utc(0)]
    # The store's receipts and history windows run on the same clock as the
    # events' receipts, so the test owns the runtime's clock outright.
    monkeypatch.setattr("ori.state._history.now_ms", lambda: clock[0])
    monkeypatch.setattr("ori.network.events.now_ms", lambda: clock[0])
    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    dispatcher = ActionDispatcher(
        state_store=store, config={"operator_contact": "+234800000000"}
    )
    coordinator = DispatchCoordinator(
        elevator=IntelligenceElevator(), dispatcher=dispatcher, state_store=store
    )
    bus = EventBus()
    site = _Site(store, bus, coordinator, dispatcher, clock)

    async def record(action: str, ctx: SkillContext, *_a: object, **_k: object) -> bool:
        context = ctx.event.context if isinstance(ctx.event.context, dict) else {}
        site.acts.append(
            (str(ctx.trigger_name), action, str(context.get("operator_message", "")))
        )
        return True

    for action in ("alert_whatsapp", "log_to_dashboard"):
        dispatcher.register_executor(action, record)
    loader = SkillLoader(coordinator=coordinator)
    (skill,) = [s for s in loader.load_all(str(_SKILLS)) if s.name == skill_name]
    loader.register(skill, bus)
    try:
        yield site
    finally:
        await coordinator.drain(timeout=5.0)
        await drained(dispatcher)
        await store.close()


@pytest.mark.parametrize("skew_ms", SKEWS)
async def test_business_hours_are_judged_on_the_runtime_clock_at_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skew_ms: int
) -> None:
    """09:50 in Lagos by receipt asks the operator; the node's clock does not decide it.

    Ten hours ahead the node's clock says 19:50, after closing, and ten hours
    behind it says 23:50, inside the Tier B off-hours window.
    """
    async with _site(tmp_path, monkeypatch, "retail-occupancy-optimizer") as site:
        for minute in (0, 10, 20, 30):
            await site.receive(
                "site-power",
                "total_power_watts",
                2000.0,
                received_at_ms=_utc(7, minute),
            )
        await site.receive(
            "door", "occupancy_count", 0.0, received_at_ms=_utc(8, 0), skew_ms=skew_ms
        )
        await site.receive(
            "site-power",
            "total_power_watts",
            3600.0,
            received_at_ms=_utc(8, 50),
            skew_ms=skew_ms,
        )

    assert {name for name, _a, _m in site.acts} == {"empty_business_hours_high_power"}
    messages = site.fired("empty_business_hours_high_power")
    assert len(messages) == 2
    for message in messages:
        # One clock, the receipt's, in the skill's zone (UTC+1).
        assert _HHMM.findall(message) == ["09:50"], message


async def _foothold(site: _Site, *, skew_ms: int, surge_after_ms: int) -> None:
    """Warm up, spike a listener on a skewed clock, then surge connections."""
    start = _utc(10)
    for poll in range(6):
        await site.receive(
            "listeners",
            "net_listening_sockets",
            1.0,
            received_at_ms=start + poll * 1000,
        )
        await site.receive(
            "conns",
            "net_established_connections",
            10.0,
            received_at_ms=start + poll * 1000 + 500,
        )
    spike_at = start + 60_000
    await site.receive(
        "listeners",
        "net_listening_sockets",
        2.0,
        received_at_ms=spike_at,
        skew_ms=skew_ms,
    )
    await site.receive(
        "conns",
        "net_established_connections",
        60.0,
        received_at_ms=spike_at + surge_after_ms,
    )


@pytest.mark.parametrize("skew_ms", SKEWS)
async def test_a_spike_correlates_by_receipt_not_by_the_hosts_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skew_ms: int
) -> None:
    """A surge a minute after the spike reaches Tier C however the spike was dated."""
    async with _site(tmp_path, monkeypatch, "pc-network-threat-monitor") as site:
        await _foothold(site, skew_ms=skew_ms, surge_after_ms=60_000)
    assert len(site.fired("probable_c2_or_shell_foothold")) == 2


@pytest.mark.parametrize("skew_ms", SKEWS)
async def test_a_spike_outside_the_window_by_receipt_never_reaches_tier_c(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skew_ms: int
) -> None:
    """Eleven minutes after the spike is past the ten-minute window, whatever its date."""
    async with _site(tmp_path, monkeypatch, "pc-network-threat-monitor") as site:
        await _foothold(site, skew_ms=skew_ms, surge_after_ms=11 * 60_000)
    assert site.fired("probable_c2_or_shell_foothold") == []


def _post_reasoning_text(skill_name: str, trigger: str, *, skew_ms: int) -> str:
    skill = SkillLoader().load_one(_SKILLS / skill_name)
    # A zone the test states, never the host's: Lagos is UTC+1 all year.
    skill.config["timezone"] = "Africa/Lagos"
    received = _utc(8, 50)
    reading = SensorReading(
        sensor_id="s",
        sensor_type="x",
        value=1.0,
        unit="x",
        timestamp=received + skew_ms,
        quality=1.0,
        producer_time="reported",
    )
    event = OriEvent.from_reading(reading, "site-01")
    event.received_at_ms = received
    ctx = HookContext.build(event, None, skill.name, skill_config=skill.config)
    ctx.trigger_name = trigger
    result = ReasoningResult(
        text="Something changed.",
        tier="rule",
        reasoning_source="rule",
        model="",
        tokens_used=0,
        latency_ms=0,
    )
    return skill.hooks.post_reasoning(result, ctx).text


@pytest.mark.parametrize("skew_ms", SKEWS)
@pytest.mark.parametrize(
    ("skill_name", "trigger"),
    [
        ("battery-lifecycle-observer", "battery_deep_discharge_risk"),
        ("solar-performance-monitor", "solar_underperforming_daytime"),
        ("retail-occupancy-optimizer", "empty_business_hours_high_power"),
        ("prosumer-energy-advisor", "export_cap_approaching"),
        ("energy-anomaly-detector", "sustained_overdraw"),
    ],
)
def test_a_composed_message_shows_the_receipt_and_no_other_clock(
    skill_name: str, trigger: str, skew_ms: int
) -> None:
    """The time a bundled message shows is the receipt the alert template shows."""
    text = _post_reasoning_text(skill_name, trigger, skew_ms=skew_ms)
    assert _HHMM.findall(text) == ["09:50"], text


def test_a_skill_with_no_zone_shows_the_receipt_in_the_runtimes_zone() -> None:
    """energy-anomaly declares no zone; it takes the device zone, as the others do."""
    skill = SkillLoader().load_one(_SKILLS / "energy-anomaly-detector")
    assert not skill.config.get("timezone")
    received = _utc(8, 50)
    reading = SensorReading(
        sensor_id="s",
        sensor_type="current_clamp",
        value=1.0,
        unit="ampere",
        timestamp=received + 10 * _HOURS,
        quality=1.0,
        producer_time="reported",
    )
    event = OriEvent.from_reading(reading, "site-01")
    event.received_at_ms = received
    event.context = {"device_timezone": "Asia/Tokyo"}  # UTC+9, never the host's
    ctx = HookContext.build(event, None, skill.name, skill_config=skill.config)
    ctx.trigger_name = "sustained_overdraw"
    result = ReasoningResult(
        text="Something changed.",
        tier="rule",
        reasoning_source="rule",
        model="",
        tokens_used=0,
        latency_ms=0,
    )
    assert _HHMM.findall(skill.hooks.post_reasoning(result, ctx).text) == ["17:50"]


_CLAIMS = re.compile(
    r"\breply\b|\bapprov|\byes\b|\bshed\b|\breduced\b|\bswitched\b|\bturned off\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize(
    "trigger", ["empty_business_hours_high_power", "empty_off_hours_load_shed", ""]
)
def test_retail_messages_carry_no_approval_prompt_and_claim_no_act(
    trigger: str,
) -> None:
    """Both triggers' defaults are Tier A: there is no proposal and no act to report."""
    text = _post_reasoning_text(
        "retail-occupancy-optimizer", trigger or "other", skew_ms=0
    )
    assert not _CLAIMS.search(text), text
    skill = SkillLoader().load_one(_SKILLS / "retail-occupancy-optimizer")
    for name, prompt in skill.prompts.items():
        lowered = prompt.lower()
        assert "approval" not in lowered, name
        assert "were reduced" not in lowered and "and shed" not in lowered, name
