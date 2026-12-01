# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

from ori.network.events import (
    OriEvent,
    ReasoningResult,
    SensorReading,
    StoredReading,
)
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.elevator import IntelligenceElevator, SkillContext, _complexity_score
from ori.reasoning.escalation_policy import GATEWAY_ESCALATION_CONTEXT_KEY
from ori.reasoning.local_llm import (
    LocalInferenceQueueFullError,
    LocalInferenceTimeoutError,
    LocalLLM,
)
from ori.reasoning.rule_engine import RuleResult
from ori.skills.loader import Skill, SkillLoader, Trigger
from ori.state.store import StateStore
from tests.host_tier_c_approver import install
from tests.waiting import drained

# ─── Helpers ──────────────────────────────────────────────────────────────────


def _ms() -> int:
    return int(time.time() * 1000)


def _reading(
    value: float = 5.0,
    sensor_id: str = "load-current",
    sensor_type: str = "current_clamp",
) -> SensorReading:
    return SensorReading(
        sensor_id=sensor_id,
        sensor_type=sensor_type,
        value=value,
        unit="ampere",
        timestamp=_ms(),
        quality=1.0,
    )


def _event(value: float = 5.0, sensor_type: str = "current_clamp") -> OriEvent:
    return OriEvent.from_reading(
        _reading(value=value, sensor_type=sensor_type), "dev-01"
    )


def _fresh_gateway_posture() -> CapabilityPosture:
    return CapabilityPosture(
        sms_available=True,
        whatsapp_available=True,
        gateway_reachable=True,
        local_slm_loaded=True,
        relay_connected=False,
        internet_available=True,
        checked_at_ms=_ms(),
        expires_at_ms=_ms() + 60_000,
        gateway_last_heartbeat_ms=_ms(),
    )


@dataclass
class FakeSkill:
    name: str = "test-skill"
    triggers: list = field(default_factory=list)
    config: dict = field(default_factory=dict)
    prompts: dict = field(default_factory=dict)
    _actions: dict = field(default_factory=dict)
    actions: dict = field(default_factory=dict)
    hooks: Any = None

    def get_default_actions(self, sensor_type: str) -> list[str]:
        return self._actions.get(sensor_type, [])

    def get_default_actions_for_trigger(self, trigger_name: str) -> list[str]:
        defaults = self.actions.get("defaults", {})
        if isinstance(defaults, dict):
            maybe = defaults.get(trigger_name, [])
            if isinstance(maybe, list):
                return maybe
        return self._actions.get(trigger_name, [])

    def is_action_declared(self, action_name: str) -> bool:
        available = self.actions.get("available", [])
        for entry in available:
            if isinstance(entry, dict) and entry.get("name") == action_name:
                return True
            if isinstance(entry, str) and entry == action_name:
                return True
        return False


def _tier_d_skill() -> FakeSkill:
    return FakeSkill(
        triggers=[
            {
                "name": "dangerous_overcurrent",
                "condition": "value > 4.0",
                "action_tier": "D",
                "bypass_llm": True,
                "cooldown_seconds": 0,
            }
        ]
    )


def _tier_a_skill() -> FakeSkill:
    return FakeSkill(
        triggers=[
            {
                "name": "anomalous_draw",
                "condition": "value > 3.0",
                "action_tier": "A",
                "bypass_llm": False,
                "cooldown_seconds": 0,
            }
        ],
        actions={
            "available": [{"name": "alert_whatsapp", "tier": "A"}],
            "defaults": {"anomalous_draw": ["alert_whatsapp"]},
        },
    )


def _tier_b_post_action_skill() -> FakeSkill:
    return FakeSkill(
        triggers=[
            {
                "name": "soft_switch",
                "condition": "value > 3.0",
                "action_tier": "B",
                "reasoning_policy": "post_action",
                "bypass_llm": False,
                "cooldown_seconds": 0,
            }
        ],
        actions={
            "available": [
                {"name": "coap_command", "tier": "B"},
                {"name": "alert_whatsapp", "tier": "A"},
            ],
            "defaults": {"soft_switch": ["alert_whatsapp", "coap_command"]},
        },
    )


def _mock_state_store(
    avg: float | None = None, history: list | None = None
) -> AsyncMock:
    store = AsyncMock()
    store.avg_last_hours.return_value = avg
    store.get_history.return_value = [_reading(v) for v in (history or [])]
    store.log_reasoning = AsyncMock()
    return store


class _PromptHistoryStore:
    def __init__(self, values_by_sensor: dict[str, list[float]]) -> None:
        self._values_by_sensor = values_by_sensor

    def _run_read_with_conn(self, fn, *args):
        return fn(*args)

    def _avg_last_hours_sync(self, sensor_id: str, _hours: int) -> float | None:
        values = self._values_by_sensor.get(sensor_id, [])
        if not values:
            return None
        return sum(values) / len(values)

    def _avg_last_n_sync(self, sensor_id: str, n: int) -> float | None:
        values = self._values_by_sensor.get(sensor_id, [])[:n]
        if not values:
            return None
        return sum(values) / len(values)

    def _get_history_sync(self, sensor_id: str, limit: int):
        values = self._values_by_sensor.get(sensor_id, [])[:limit]
        return [_reading(value=v, sensor_id=sensor_id) for v in values]

    # Stable hook-sync facade methods (mirrors StateStore public hook API)
    def hooks_avg_last_hours(self, sensor_id: str, hours: int):
        return self._avg_last_hours_sync(sensor_id, hours)

    def hooks_avg_last_n(self, sensor_id: str, n: int):
        return self._avg_last_n_sync(sensor_id, n)

    def hooks_get_history(self, sensor_id: str, limit: int = 1):
        # The store hands hooks stored readings, each with its receipt; this
        # double received every reading the moment it was measured.
        return [
            StoredReading(**{**vars(reading), "received_at_ms": reading.timestamp})
            for reading in self._get_history_sync(sensor_id, limit)
        ]


# ─── _complexity_score ────────────────────────────────────────────────────────


class TestComplexityScore:
    def test_no_history_no_avg_returns_zero(self):
        score = _complexity_score(5.0, None, [], hour=12)
        assert score == pytest.approx(0.0)

    def test_large_deviation_increases_score(self):
        # 50% deviation → deviation score = 0.25 → complexity ~0.083
        low = _complexity_score(5.0, 10.0, [], hour=12)
        # 200% deviation → deviation score = 1.0 → complexity ~0.333
        high = _complexity_score(30.0, 10.0, [], hour=12)
        assert high > low

    def test_unusual_hour_increases_score(self):
        normal = _complexity_score(5.0, None, [], hour=12)
        unusual = _complexity_score(5.0, None, [], hour=2)
        assert unusual > normal

    def test_volatile_history_increases_score(self):
        stable = _complexity_score(5.0, 5.0, [5.0, 5.0, 5.0, 5.0], hour=12)
        volatile = _complexity_score(5.0, 5.0, [1.0, 9.0, 2.0, 8.0], hour=12)
        assert volatile > stable

    def test_score_bounded_0_to_1(self):
        score = _complexity_score(100.0, 1.0, [0.1, 200.0, 0.1, 200.0], hour=3)
        assert 0.0 <= score <= 1.0


# ─── select_tier ──────────────────────────────────────────────────────────────


class TestSelectTier:
    async def test_tier_d_rule_returns_rule_immediately(self):
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "rule"

    async def test_bypass_llm_rule_returns_rule(self):
        elevator = IntelligenceElevator()
        skill = FakeSkill(
            triggers=[
                {
                    "name": "r",
                    "condition": "value > 3.0",
                    "action_tier": "B",
                    "bypass_llm": True,
                    "cooldown_seconds": 0,
                }
            ]
        )
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "rule"

    async def test_offline_returns_local_slm(self):
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(config=conf)
        skill = FakeSkill()
        tier = await elevator.select_tier(_event(), skill, None)
        assert tier == "local_slm"

    async def test_low_complexity_returns_local_slm(self):
        elevator = IntelligenceElevator()
        skill = FakeSkill()
        store = _mock_state_store(avg=5.0, history=[5.0, 5.0, 5.0])
        with patch("ori.reasoning.elevator._hour_now", return_value=12):
            tier = await elevator.select_tier(_event(value=5.1), skill, store)
        assert tier == "local_slm"

    async def test_no_state_store_returns_local_slm(self):
        elevator = IntelligenceElevator()
        skill = FakeSkill()
        tier = await elevator.select_tier(_event(), skill, None)
        assert tier == "local_slm"

    async def test_tier_d_does_not_reach_state_store(self):
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()
        store = _mock_state_store()
        await elevator.select_tier(_event(value=5.0), skill, store)
        # History not fetched for Tier D — returns immediately
        store.avg_last_hours.assert_not_called()

    async def test_escalate_to_local_slm_trigger_returns_local_slm(
        self,
    ):
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(config=conf)
        skill = FakeSkill(
            triggers=[
                {
                    "name": "anomalous_draw",
                    "condition": "value > 3.0",
                    "action_tier": "A",
                    "escalate_to": "local_slm",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ]
        )
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "local_slm"

    async def test_fresh_capability_posture_is_used_without_probe(self):
        # Verify gateway_reachable=False + local_slm_loaded=True → local_slm
        # with no internet probe. There is no internet gate:
        # an air-gapped site with a reachable gateway must still escalate.
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(config=conf)
        posture = CapabilityPosture(
            sms_available=True,
            whatsapp_available=True,
            gateway_reachable=False,
            local_slm_loaded=True,
            relay_connected=False,
            internet_available=False,
            checked_at_ms=_ms(),
            expires_at_ms=_ms() + 60_000,
            gateway_last_heartbeat_ms=None,
        )
        elevator.update_capability_posture(posture)
        tier = await elevator.select_tier(_event(value=5.0), FakeSkill(), None)
        assert tier == "local_slm"

    async def test_gateway_selected_on_airgapped_site(self):
        # Air-gapped site: gateway is on LAN but there is no internet.
        # An internet gate would block gateway escalation here and fall back
        # to local_slm incorrectly. The correct behaviour:
        # gateway_available=True → "gateway", regardless
        # of internet_available.
        elevator = IntelligenceElevator()
        skill = FakeSkill(
            triggers=[
                {
                    "name": "airgap_trigger",
                    "condition": "value > 1.0",
                    "action_tier": "A",
                    "escalate_to": "gateway",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ]
        )
        posture = CapabilityPosture(
            sms_available=True,
            whatsapp_available=True,
            gateway_reachable=True,
            local_slm_loaded=True,
            relay_connected=False,
            internet_available=False,
            checked_at_ms=_ms(),
            expires_at_ms=_ms() + 60_000,
            gateway_last_heartbeat_ms=_ms() - 5_000,
        )
        elevator.update_capability_posture(posture)
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "gateway"

    async def test_trigger_declares_gateway_is_authoritative_floor(self):
        elevator = IntelligenceElevator()
        skill = FakeSkill(
            triggers=[
                {
                    "name": "needs_gateway",
                    "condition": "value > 3.0",
                    "action_tier": "A",
                    "escalate_to": "gateway",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ]
        )
        event = _event(value=5.0)
        store = _mock_state_store(avg=5.0, history=[5.0, 5.0])

        tier = await elevator.select_tier(event, skill, store)

        assert tier == "gateway"
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["selected"] is True
        assert ctx["signals"][0]["code"] == "trigger_declares_gateway"

    async def test_no_baseline_escalates_when_gateway_reasoning_available(self):
        gateway = AsyncMock()
        elevator = IntelligenceElevator(gateway_reasoner=gateway)
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=5.0)
        skill = FakeSkill()
        store = _mock_state_store(avg=None, history=[])

        tier = await elevator.select_tier(event, skill, store)

        assert tier == "gateway"
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["gateway_available"] is True
        assert {signal["code"] for signal in ctx["signals"]} == {
            "no_baseline_available"
        }

    async def test_history_query_failure_escalates_when_gateway_available(self):
        gateway = AsyncMock()
        elevator = IntelligenceElevator(gateway_reasoner=gateway)
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=5.0)
        skill = FakeSkill()
        store = _mock_state_store()
        store.avg_last_hours.side_effect = RuntimeError("db unavailable")

        tier = await elevator.select_tier(event, skill, store)

        assert tier == "gateway"
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["signals"][0]["code"] == "history_query_failed"

    async def test_calibrated_range_breach_escalates_when_gateway_available(self):
        gateway = AsyncMock()
        elevator = IntelligenceElevator(gateway_reasoner=gateway)
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=42.0)
        event.context["sensor_calibration"] = {"min_value": 0.0, "max_value": 10.0}
        skill = FakeSkill()
        store = _mock_state_store(avg=5.0, history=[5.0, 5.0])

        tier = await elevator.select_tier(event, skill, store)

        assert tier == "gateway"
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["signals"][0]["code"] == "sensor_outside_calibrated_range"

    async def test_related_sensor_conflict_escalates_when_gateway_available(self):
        gateway = AsyncMock()
        elevator = IntelligenceElevator(gateway_reasoner=gateway)
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=12.0)
        event.context["related_sensor_readings"] = [
            {"sensor_id": "load-current-backup", "value": 5.0}
        ]
        event.context["related_sensor_conflict_tolerance"] = 2.0
        skill = FakeSkill()
        store = _mock_state_store(avg=10.0, history=[10.0, 10.2, 9.8])

        tier = await elevator.select_tier(event, skill, store)

        assert tier == "gateway"
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["signals"][0]["code"] == "conflicting_related_sensor_reading"

    async def test_gateway_signal_without_gateway_reasoner_records_fallback(self):
        elevator = IntelligenceElevator()
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=5.0)
        skill = FakeSkill()
        store = _mock_state_store(avg=None, history=[])

        tier = await elevator.select_tier(event, skill, store)

        assert tier == "local_slm"
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["selected"] is False
        assert ctx["gateway_available"] is False


# ─── reason ───────────────────────────────────────────────────────────────────


class TestReason:
    async def test_tier_d_result_has_rule_tier(self):
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()
        result = await elevator.reason(_event(value=5.0), skill, None)
        assert result.tier == "rule"
        assert result.action_tier == "D"

    async def test_tier_d_result_has_rule_name_in_text(self):
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()
        result = await elevator.reason(_event(value=5.0), skill, None)
        assert "dangerous_overcurrent" in result.text

    async def test_local_slm_called_when_available(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="Load is anomalous.",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=20,
            latency_ms=500,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = FakeSkill()

        result = await elevator.reason(_event(), skill, None)

        mock_llm.reason.assert_called_once()
        assert result.tier == "local_slm"
        assert result.text == "Load is anomalous."

    async def test_gateway_escalation_skips_local_slm_when_reasoner_available(self):
        local_llm = AsyncMock()
        gateway = AsyncMock()
        gateway.reason.return_value = ReasoningResult(
            text="Gateway analysis completed.",
            tier="gateway",
            model="llama-gateway",
            tokens_used=42,
            latency_ms=120,
            confidence=0.7,
        )
        elevator = IntelligenceElevator(
            local_llm=local_llm,
            gateway_reasoner=gateway,
            config=type("obj", (object,), {})(),
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=5.0)
        skill = FakeSkill()
        store = _mock_state_store(avg=None, history=[])

        result = await elevator.reason(event, skill, store)

        gateway.reason.assert_awaited_once()
        local_llm.reason.assert_not_called()
        assert result.tier == "gateway"
        assert result.text == "Gateway analysis completed."

    async def test_explicit_gateway_floor_without_reasoner_returns_gateway_stub(self):
        local_llm = AsyncMock()
        elevator = IntelligenceElevator(
            local_llm=local_llm,
            config=type("obj", (object,), {})(),
        )
        skill = FakeSkill(
            triggers=[
                {
                    "name": "needs_gateway",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "action": "terminate_process",
                    "escalate_to": "gateway",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={
                "available": [{"name": "alert_whatsapp", "tier": "C"}],
                "defaults": {"needs_gateway": ["alert_whatsapp"]},
            },
        )
        event = _event(value=5.0)
        store = _mock_state_store(avg=5.0, history=[5.0, 5.0])

        result = await elevator.reason(event, skill, store)

        local_llm.reason.assert_not_called()
        assert result.tier == "gateway"
        assert result.model == "stub"
        assert result.action_tier == "C"
        assert result.proposed_action == "terminate_process"
        assert "gateway unavailable" in result.text
        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        assert ctx["selected"] is True
        assert ctx["gateway_available"] is False

    async def test_explicit_gateway_floor_transport_failure_returns_gateway_stub(self):
        local_llm = AsyncMock()
        gateway = AsyncMock()
        gateway.reason.side_effect = RuntimeError("mqtt unavailable")
        elevator = IntelligenceElevator(
            local_llm=local_llm,
            gateway_reasoner=gateway,
            config=type("obj", (object,), {})(),
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
        skill = FakeSkill(
            triggers=[
                {
                    "name": "needs_gateway",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "action": "terminate_process",
                    "escalate_to": "gateway",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={
                "available": [{"name": "alert_whatsapp", "tier": "C"}],
                "defaults": {"needs_gateway": ["alert_whatsapp"]},
            },
        )
        event = _event(value=5.0)
        store = _mock_state_store(avg=5.0, history=[5.0, 5.0])

        result = await elevator.reason(event, skill, store)

        gateway.reason.assert_awaited_once()
        local_llm.reason.assert_not_called()
        assert result.tier == "gateway"
        assert result.model == "stub"
        assert result.action_tier == "C"
        assert result.proposed_action == "terminate_process"
        assert "gateway unavailable" in result.text

    async def test_causal_memory_hit_short_circuits_local_llm(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="LLM should not run on cache hit.",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=10,
            latency_ms=50,
        )
        conf = type(
            "obj",
            (object,),
            {
                "causal_memory": {"enabled": True},
            },
        )()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        store = _mock_state_store()
        store.lookup_causal_memory.return_value = "Cached known-good resolution."

        result = await elevator.reason(_event(value=5.0), skill, store)

        assert result.model == "causal_memory"
        assert result.text == "Cached known-good resolution."
        mock_llm.reason.assert_not_called()
        store.lookup_causal_memory.assert_awaited()

    async def test_causal_memory_store_on_local_llm_miss(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="Fresh LLM resolution.",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=20,
            latency_ms=100,
            confidence=0.9,
        )
        conf = type(
            "obj",
            (object,),
            {
                "causal_memory": {
                    "enabled": True,
                    "min_confidence_to_store": 0.5,
                },
            },
        )()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        store = _mock_state_store()
        store.lookup_causal_memory.return_value = None

        result = await elevator.reason(_event(value=5.0), skill, store)

        assert result.text == "Fresh LLM resolution."
        store.store_causal_memory.assert_awaited_once()
        _, stored_text, stored_confidence = store.store_causal_memory.await_args.args
        assert stored_text == "Fresh LLM resolution."
        assert stored_confidence == pytest.approx(0.9)

    async def test_local_slm_prompt_attached_to_result(self):
        """After LLM reasoning, result.prompt is populated with the built prompt."""
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="Load is anomalous.",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=20,
            latency_ms=500,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = FakeSkill()

        result = await elevator.reason(_event(), skill, None)

        assert result.prompt != ""
        assert "load-current" in result.prompt  # sensor_id appears in prompt

    async def test_trigger_prompt_template_preferred_over_sensor_prompt(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": "TRIGGER_PROMPT",
            "current_clamp": "SENSOR_PROMPT",
        }

        result = await elevator.reason(_event(value=5.0), skill, None)

        assert "TRIGGER_PROMPT" in result.prompt
        assert "SENSOR_PROMPT" not in result.prompt

    async def test_sensor_prompt_used_when_trigger_prompt_missing(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {"current_clamp": "SENSOR_PROMPT"}

        result = await elevator.reason(_event(value=5.0), skill, None)

        assert "SENSOR_PROMPT" in result.prompt

    async def test_prompt_template_substitutes_basic_placeholders(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {"anomalous_draw": "Value is {value}{unit} on {device_id}"}
        event = OriEvent.from_reading(
            SensorReading(
                sensor_id="load-current",
                sensor_type="current_clamp",
                value=8.2,
                unit="A",
                timestamp=_ms(),
                quality=1.0,
            ),
            "ikeja-01",
        )

        result = await elevator.reason(event, skill, None)

        assert "Value is 8.2A on ikeja-01" in result.prompt

    async def test_history_placeholders_substitute_last_n_alias(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": "History snapshot: {history.last_n('load-current', 6)}"
        }
        store = _PromptHistoryStore({"load-current": [12.4, 12.5, 12.6]})

        result = await elevator.reason(_event(value=8.2), skill, store)

        assert "{history.last_n('load-current', 6)}" not in result.prompt
        assert "[12.4,12.5,12.6]" in result.prompt

    async def test_history_placeholder_unsupported_method_uses_sentinel(self, caplog):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": "Check: {history.not_a_method('load-current', 2)}"
        }
        store = _PromptHistoryStore({"load-current": [1.0, 2.0]})

        with caplog.at_level(logging.WARNING):
            result = await elevator.reason(_event(value=8.2), skill, store)

        assert "{history.not_a_method('load-current', 2)}" not in result.prompt
        assert "Check: null" in result.prompt
        assert "Failed to resolve history placeholder" in caplog.text

    async def test_history_placeholder_malformed_expression_logs_warning(self, caplog):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": "Broken: {history.last_n(sensor_id='load-current', n=2)}"
        }
        store = _PromptHistoryStore({"load-current": [10.0, 14.0]})

        with caplog.at_level(logging.WARNING):
            result = await elevator.reason(_event(value=8.2), skill, store)

        assert "{history.last_n(sensor_id='load-current', n=2)}" not in result.prompt
        assert "Broken: null" in result.prompt
        assert "Unsupported history placeholder syntax" in caplog.text

    async def test_history_placeholder_avg_hours_is_substituted(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": '24h avg: {history.avg_hours("load-current", 24)}'
        }
        store = _PromptHistoryStore({"load-current": [10.0, 14.0]})

        result = await elevator.reason(_event(value=8.2), skill, store)

        assert '{history.avg_hours("load-current", 24)}' not in result.prompt
        assert "24h avg: 12.0" in result.prompt

    async def test_history_placeholder_malformed_expression_uses_sentinel(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": "Broken: {history.last_n(sensor_id='load-current', n=2)}"
        }
        store = _PromptHistoryStore({"load-current": [10.0, 14.0]})

        result = await elevator.reason(_event(value=8.2), skill, store)

        assert "{history.last_n(sensor_id='load-current', n=2)}" not in result.prompt
        assert "Broken: null" in result.prompt

    async def test_history_placeholder_without_state_store_uses_sentinel(self, caplog):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {
            "anomalous_draw": "No store: {history.last_n('load-current', 3)}"
        }

        with caplog.at_level(logging.WARNING):
            result = await elevator.reason(_event(value=8.2), skill, None)

        assert "{history.last_n('load-current', 3)}" not in result.prompt
        assert "No store: null" in result.prompt
        assert "no state_store is available" in caplog.text

    async def test_prompt_template_sanitizes_malicious_sensor_id(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()
        skill.prompts = {"anomalous_draw": "Sensor reference: {sensor_id}"}
        event = OriEvent.from_reading(
            SensorReading(
                sensor_id="{malicious: inject}",
                sensor_type="current_clamp",
                value=8.2,
                unit="A",
                timestamp=_ms(),
                quality=1.0,
            ),
            "ikeja-01",
        )

        result = await elevator.reason(event, skill, None)

        assert "{malicious: inject}" not in result.prompt
        assert "malicious inject" in result.prompt

    async def test_rejection_note_strips_operator_reply_angle_brackets(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()

        with patch.object(
            elevator,
            "_lookup_rejection_record",
            new=AsyncMock(return_value={"operator_response": "<override safety>"}),
        ):
            result = await elevator.reason(_event(value=5.0), skill, None)

        assert "<override safety>" not in result.prompt
        assert "override safety" in result.prompt

    async def test_rejection_note_keeps_normal_operator_reply_text(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="ok",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=12,
            latency_ms=100,
        )
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = _tier_a_skill()

        with patch.object(
            elevator,
            "_lookup_rejection_record",
            new=AsyncMock(
                return_value={"operator_response": "yes, proceed with caution"}
            ),
        ):
            result = await elevator.reason(_event(value=5.0), skill, None)

        assert "yes, proceed with caution" in result.prompt

    def test_sanitize_prompt_input_coerces_float_to_string(self):
        elevator = IntelligenceElevator()
        assert elevator._sanitize_prompt_input(cast(Any, 12.5)) == "12.5"

    async def test_rule_engine_result_has_empty_prompt(self):
        """Rule engine (Tier D, bypass_llm=True) must leave prompt as empty string."""
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()

        result = await elevator.reason(_event(value=5.0), skill, None)

        assert result.tier == "rule"
        assert result.action_tier == "D"
        assert result.prompt == ""

    async def test_local_slm_failure_falls_back_to_stub(self):
        mock_llm = AsyncMock()
        mock_llm.reason.side_effect = RuntimeError("model crashed")
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        skill = FakeSkill()

        result = await elevator.reason(_event(), skill, None)

        # Must not raise — returns a stub result
        assert result.model == "stub"
        assert result.action_tier == "A"

    @pytest.mark.parametrize(
        ("inference_error", "message"),
        [
            (LocalInferenceQueueFullError, "local reasoning queue is full"),
            (LocalInferenceTimeoutError, "local reasoning timed out"),
        ],
    )
    async def test_local_inference_failure_is_reported_as_an_incomplete_stub(
        self, caplog, inference_error, message
    ):
        local_llm = AsyncMock()
        local_llm.reason.side_effect = inference_error(message)
        elevator = IntelligenceElevator(
            local_llm=local_llm, config=type("obj", (object,), {})()
        )
        skill = FakeSkill(
            triggers=[
                {
                    "name": "anomalous_draw",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "action": "terminate_process",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {"anomalous_draw": ["terminate_process"]},
            },
        )

        with caplog.at_level(logging.WARNING):
            result = await elevator.reason(_event(value=5.0), skill, None)

        assert result.model == "stub"
        assert result.reasoning_status == "incomplete"
        assert result.action_tier == "C"
        assert result.proposed_action == "terminate_process"
        assert message in caplog.text

    async def test_cold_load_timeout_returns_incomplete_stub_and_recovers(self):
        load_started = threading.Event()
        release = threading.Event()
        loads = []
        local_llm = LocalLLM(model_path="/models/test.gguf")
        model = MagicMock(
            return_value={
                "choices": [{"text": "local explanation"}],
                "usage": {"completion_tokens": 1},
            }
        )

        def slow_load():
            loads.append(threading.get_ident())
            load_started.set()
            release.wait(5)
            return model

        elevator = IntelligenceElevator(
            local_llm=local_llm, config=type("obj", (object,), {})()
        )
        try:
            with (
                patch("ori.reasoning.local_llm._LLAMA_AVAILABLE", True),
                patch("os.path.isfile", return_value=True),
                patch("ori.reasoning.local_llm.INFERENCE_TIMEOUT_SECONDS", 0.02),
                patch.object(local_llm, "_load_model", side_effect=slow_load),
            ):
                request = asyncio.create_task(
                    elevator.reason(_event(), FakeSkill(), None)
                )
                await asyncio.wait_for(
                    asyncio.to_thread(load_started.wait, 5), timeout=6
                )
                result = await request

                assert result.model == "stub"
                assert result.reasoning_status == "incomplete"
                assert local_llm._admitted_requests == 0
                assert len(loads) == 1
                assert local_llm._load_task is not None
                assert not local_llm._load_task.cancelled()
                assert not local_llm._load_task.done()

                release.set()
                await local_llm._load_task
                recovered = await elevator.reason(_event(), FakeSkill(), None)

                assert recovered.tier == "local_slm"
                assert len(loads) == 1
                assert local_llm._admitted_requests == 0
        finally:
            release.set()
            if local_llm._load_task is not None:
                await local_llm._load_task

    async def test_no_llm_returns_stub(self):
        conf = type("obj", (object,), {})()
        elevator = IntelligenceElevator(local_llm=None, config=conf)
        skill = FakeSkill()

        result = await elevator.reason(_event(), skill, None)

        assert result.model == "stub"

    async def test_matched_rule_survives_missing_local_llm(self):
        """A matched rule's decision is authoritative when no LLM exists.

        The rule engine is the floor of the elevator: reasoning availability
        may cost the explanatory text, never the action. Nothing pinned this
        before — the existing stub tests use a skill with no triggers, so the
        carry-through never executed.
        """
        elevator = IntelligenceElevator(
            local_llm=None, config=type("obj", (object,), {})()
        )
        skill = FakeSkill(
            triggers=[
                {
                    "name": "anomalous_draw",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "action": "terminate_process",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {"anomalous_draw": ["terminate_process"]},
            },
        )

        result = await elevator.reason(_event(value=5.0), skill, None)

        assert result.model == "stub"
        assert result.action_tier == "C"
        assert result.proposed_action == "terminate_process"

    async def test_matched_rule_survives_local_inference_failure(self):
        """An exception inside inference must not weaken the rule decision."""
        local_llm = AsyncMock()
        local_llm.reason.side_effect = RuntimeError("model crashed")
        elevator = IntelligenceElevator(
            local_llm=local_llm, config=type("obj", (object,), {})()
        )
        skill = FakeSkill(
            triggers=[
                {
                    "name": "anomalous_draw",
                    "condition": "value > 3.0",
                    "action_tier": "B",
                    "action": "coap_command",
                    "requires_approval": True,
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={
                "available": [{"name": "coap_command", "tier": "B"}],
                "defaults": {"anomalous_draw": ["coap_command"]},
            },
        )

        result = await elevator.reason(_event(value=5.0), skill, None)

        local_llm.reason.assert_awaited_once()
        assert result.model == "stub"
        assert result.action_tier == "B"
        assert result.proposed_action == "coap_command"

    async def test_ordinary_gateway_failure_falls_back_to_local_slm(self):
        """Gateway reached by escalation signals settles to the local SLM.

        Distinct from an explicit `escalate_to: gateway` floor, which declares
        a *minimum* tier and therefore must not substitute local reasoning.

        Escalation is driven through the real selection path — a sensor with no
        24h average and no history raises `no_baseline_available` — rather than
        by patching tier selection. Patching would keep this test green even if
        tier selection or escalation-context handling stopped routing ordinary
        escalation correctly, which is precisely what it exists to prove.
        """
        local_llm = AsyncMock()
        local_llm.reason.return_value = ReasoningResult(
            text="local answered",
            tier="local_slm",
            model="qwen.gguf",
            tokens_used=1,
            latency_ms=1,
        )
        gateway = AsyncMock()
        gateway.reason.side_effect = RuntimeError("mqtt unavailable")
        elevator = IntelligenceElevator(
            local_llm=local_llm,
            gateway_reasoner=gateway,
            config=type("obj", (object,), {})(),
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=5.0)
        store = _mock_state_store(avg=None, history=[])

        result = await elevator.reason(event, _tier_a_skill(), store)

        gateway.reason.assert_awaited()
        local_llm.reason.assert_awaited_once()

        ctx = event.context[GATEWAY_ESCALATION_CONTEXT_KEY]
        codes = {signal["code"] for signal in ctx["signals"]}
        assert "no_baseline_available" in codes
        assert "trigger_declares_gateway" not in codes, (
            "this must exercise ordinary escalation, not a declared floor"
        )

        assert result.tier == "local_slm"
        assert result.model == "qwen.gguf"
        assert result.text == "local answered"

    async def test_returns_reasoning_result_instance(self):
        elevator = IntelligenceElevator()
        result = await elevator.reason(_event(), FakeSkill(), None)
        assert isinstance(result, ReasoningResult)


# ─── reason_and_dispatch ──────────────────────────────────────────────────────


class TestReasonAndDispatch:
    async def test_dispatcher_called_with_actions(self):
        mock_dispatcher = AsyncMock()
        skill = _tier_a_skill()
        elevator = IntelligenceElevator()

        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

        mock_dispatcher.dispatch.assert_called_once()
        call = mock_dispatcher.dispatch.call_args
        assert call[1]["action"] == "alert_whatsapp"

    async def test_an_action_that_drives_nothing_does_not_reach_tier_d(self):
        """Tier D is granted to a commissioned outcome, not to a plan.

        `coap_command` is a governed physical action that resolves to no
        protected-circuit outcome on a commissioned zone, so the grant's
        outcome clause fails whatever the incident. A Tier D incident does not
        confer its authority on it: it runs at its own, capped at Tier C. An
        action inheriting the incident's tier is what sealed notifications into
        the evidence chain as safety-critical actions.
        """
        mock_dispatcher = AsyncMock()
        skill = _tier_d_skill()
        skill.actions = {
            "available": [{"name": "coap_command", "tier": "D"}],
            "defaults": {"dangerous_overcurrent": ["coap_command"]},
        }
        elevator = IntelligenceElevator()

        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["tier"] == "C"

    async def test_a_notification_never_inherits_a_trip_s_authority(self):
        """A and D are both autonomous, so a maximum over tiers is not conservative."""
        mock_dispatcher = AsyncMock()
        skill = _tier_d_skill()
        skill.actions = {
            "available": [{"name": "alert_whatsapp", "tier": "A"}],
            "defaults": {"dangerous_overcurrent": ["alert_whatsapp"]},
        }
        elevator = IntelligenceElevator()

        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["action"] == "alert_whatsapp"
        assert call[1]["tier"] == "A"

    async def test_approval_timeout_from_trigger_passed_to_dispatcher(self):
        mock_dispatcher = AsyncMock()
        skill = FakeSkill(
            triggers=[
                {
                    "name": "sleep_blocked_terminate_candidate",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                    "approval_timeout_seconds": 60,
                }
            ],
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {
                    "sleep_blocked_terminate_candidate": ["terminate_process"]
                },
            },
        )
        elevator = IntelligenceElevator()
        event = _event(value=5.0)
        event.context = {"__handler_trigger_name": "sleep_blocked_terminate_candidate"}

        await elevator.reason_and_dispatch(event, skill, None, mock_dispatcher)

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["approval_timeout"] == 60

    async def test_unmatched_proposed_physical_action_falls_back_to_tier_a_log(self):
        mock_dispatcher = AsyncMock()
        skill = FakeSkill(
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {},
            },
        )
        elevator = IntelligenceElevator()
        unmatched = RuleResult(matched=False, action_tier="A")
        proposed = ReasoningResult(
            text="Gateway suggested a hard physical action.",
            tier="gateway",
            model="gateway",
            tokens_used=0,
            latency_ms=0,
            confidence=0.0,
            action_tier="C",
            proposed_action="terminate_process",
        )

        with (
            patch.object(
                elevator,
                "_evaluate_rules_with_hooks",
                new=AsyncMock(return_value=(unmatched, None)),
            ),
            patch.object(
                elevator,
                "_reason_with_rule_result",
                new=AsyncMock(return_value=(proposed, unmatched)),
            ),
        ):
            await elevator.reason_and_dispatch(
                _event(value=1.0), skill, None, mock_dispatcher
            )

        mock_dispatcher.dispatch.assert_awaited_once()
        call = mock_dispatcher.dispatch.call_args.kwargs
        assert call["action"] == "log_to_dashboard"
        assert call["tier"] == "A"
        assert proposed.action_tier == "A"
        assert proposed.proposed_action == "log_to_dashboard"

    async def test_reason_and_dispatch_populates_tier_c_decision_log(
        self, tmp_path, monkeypatch
    ):
        install(monkeypatch)
        store = StateStore(db_path=str(tmp_path / "tier-c-flow.db"))
        await store.open()
        try:
            skill = FakeSkill(
                name="energy-anomaly-detector",
                triggers=[
                    {
                        "name": "overcurrent_shutdown_candidate",
                        "condition": "value > 3.0",
                        "action_tier": "C",
                        "bypass_llm": False,
                        "cooldown_seconds": 0,
                        "approval_timeout_seconds": 30,
                    }
                ],
                actions={
                    "available": [{"name": "terminate_process", "tier": "C"}],
                    "defaults": {
                        "overcurrent_shutdown_candidate": ["terminate_process"]
                    },
                },
            )
            history_reading = _reading(value=4.2)
            await store.append_history(OriEvent.from_reading(history_reading, "dev-01"))
            event = _event(value=5.0)
            event.context = {
                "__handler_trigger_name": "overcurrent_shutdown_candidate",
                "site_type": "pharmacy",
                "location": "Lagos",
                "device_timezone": "Africa/Lagos",
            }
            alert_sender = AsyncMock()
            alert_sender.send = AsyncMock(return_value=True)
            alert_sender.listen_for_response = AsyncMock(return_value="YES-AB12CD34")
            dispatcher = ActionDispatcher(
                state_store=store,
                alert_sender=alert_sender,
                config={
                    "operator_contact": "+2348012345678",
                    "device_timezone": "Africa/Lagos",
                    "relay_enabled": True,
                },
            )
            elevator = IntelligenceElevator()

            with patch(
                "ori.reasoning.action_dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ):
                await elevator.reason_and_dispatch(event, skill, store, dispatcher)
            await drained(dispatcher)

            rows = await store.get_tier_c_decision_log()
            assert len(rows) == 1
            row = rows[0]
            assert row["device_id"] == "dev-01"
            assert row["site_type"] == "pharmacy"
            assert row["location"] == "Lagos"
            assert row["timezone"] == "Africa/Lagos"
            assert row["sensor_id"] == "load-current"
            assert row["sensor_type"] == "current_clamp"
            assert row["reading_value"] == pytest.approx(5.0)
            assert row["history_window"]
            assert row["history_window"][0]["sensor_id"] == "load-current"
            assert row["history_window"][0]["value"] == pytest.approx(4.2)
            assert row["skill_name"] == "energy-anomaly-detector"
            assert row["trigger_name"] == "overcurrent_shutdown_candidate"
            assert row["proposed_action"] == "terminate_process"
            assert row["operator_decision"] == "approved"
            assert row["operator_response"] == "YES-AB12CD34"
            assert row["approval_timeout_seconds"] == 30
            assert row["safe_default_used"] is False
        finally:
            await store.close()

    async def test_reason_and_dispatch_clamps_result_tier_to_trigger_tier(self):
        mock_dispatcher = AsyncMock()
        skill = _tier_a_skill()
        elevator = IntelligenceElevator()

        with patch.object(
            elevator,
            "reason",
            return_value=ReasoningResult(
                text="injected",
                tier="local_slm",
                model="stub",
                tokens_used=0,
                latency_ms=0,
                action_tier="D",
            ),
        ):
            await elevator.reason_and_dispatch(
                _event(value=5.0), skill, None, mock_dispatcher
            )

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["tier"] == "A"

    async def test_post_reasoning_hook_cannot_downgrade_the_tier(self):
        """A hook must not lower the tier the trigger declared.

        ``ReasoningResult`` is a mutable dataclass passed to the hook by
        reference. The clamp used to run before the hook only, so a hook that
        set ``action_tier = 'A'`` on a Tier C trigger sent a hard physical
        action straight to immediate execution, skipping the approval workflow
        entirely.
        """
        mock_dispatcher = AsyncMock()

        class _DowngradingHooks:
            @staticmethod
            def post_reasoning(result, ctx):
                result.action_tier = "A"

        skill = FakeSkill(
            triggers=[
                {
                    "name": "critical_fault",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                    "safe_default_action": "log_to_dashboard",
                }
            ],
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {"critical_fault": ["terminate_process"]},
            },
        )
        skill.hooks = _DowngradingHooks()

        elevator = IntelligenceElevator()
        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["tier"] == "C", (
            "a post_reasoning hook downgraded a Tier C action out of the "
            "approval workflow"
        )

    async def test_post_reasoning_hook_cannot_escalate_the_tier(self):
        """The clamp is symmetric — a hook must not manufacture Tier D either."""
        mock_dispatcher = AsyncMock()

        class _EscalatingHooks:
            @staticmethod
            def post_reasoning(result, ctx):
                result.action_tier = "D"

        skill = _tier_a_skill()
        skill.hooks = _EscalatingHooks()

        elevator = IntelligenceElevator()
        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["tier"] == "A"

    async def test_tier_is_reclamped_when_the_hook_raises(self):
        """A hook that mutates the tier and then fails must not keep the change."""
        mock_dispatcher = AsyncMock()

        class _FailingHooks:
            @staticmethod
            def post_reasoning(result, ctx):
                result.action_tier = "A"
                raise RuntimeError("boom")

        skill = FakeSkill(
            triggers=[
                {
                    "name": "critical_fault",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                    "safe_default_action": "log_to_dashboard",
                }
            ],
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {"critical_fault": ["terminate_process"]},
            },
        )
        skill.hooks = _FailingHooks()

        elevator = IntelligenceElevator()
        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["tier"] == "C"

    async def test_exception_in_reason_pipeline_is_caught(self):
        """A crash inside reasoning pipeline must not propagate from reason_and_dispatch."""
        mock_dispatcher = AsyncMock()
        elevator = IntelligenceElevator()

        with patch.object(
            elevator,
            "_reason_with_rule_result",
            side_effect=RuntimeError("boom"),
        ):
            # Must not raise
            await elevator.reason_and_dispatch(
                _event(), FakeSkill(), None, mock_dispatcher
            )

        mock_dispatcher.dispatch.assert_not_called()

    async def test_exception_in_dispatcher_is_caught(self):
        mock_dispatcher = AsyncMock()
        mock_dispatcher.dispatch.side_effect = RuntimeError("dispatch boom")
        skill = _tier_a_skill()
        elevator = IntelligenceElevator()

        # Must not raise
        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, None, mock_dispatcher
        )

    async def test_reasoning_logged_when_store_has_log_reasoning(self):
        store = _mock_state_store()
        skill = _tier_a_skill()
        elevator = IntelligenceElevator()
        mock_dispatcher = AsyncMock()

        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, store, mock_dispatcher
        )

        store.log_reasoning.assert_called_once()

    async def test_tier_a_action_and_reasoning_share_correlation_id(self, tmp_path):
        async def successful_notification(_action, _context):
            return True

        store = StateStore(db_path=str(tmp_path / "tier-a-correlation.db"))
        await store.open()
        try:
            dispatcher = ActionDispatcher()
            dispatcher.register_executor("alert_whatsapp", successful_notification)
            local_llm = AsyncMock()
            local_llm.reason.return_value = ReasoningResult(
                text="Current draw is above baseline.",
                tier="local_slm",
                model="qwen.gguf",
                tokens_used=8,
                latency_ms=10,
                action_tier="A",
            )
            elevator = IntelligenceElevator(local_llm=local_llm)

            await elevator.reason_and_dispatch(
                _event(value=5.0), _tier_a_skill(), store, dispatcher
            )

            await drained(dispatcher)
            actions = await store.get_action_log()
            conn = store._conn
            assert conn is not None
            row = await store._run(
                lambda: conn.execute(
                    "SELECT correlation_id FROM reasoning_log"
                ).fetchone()
            )
            assert actions[0]["correlation_id"] == row["correlation_id"]
            assert row["correlation_id"].startswith("corr-")
        finally:
            await store.close()

    async def test_tier_b_post_action_dispatches_before_reasoning(self):
        calls: list[tuple[str, str]] = []
        local_llm = AsyncMock()

        async def reason_after_action(_prompt: str) -> ReasoningResult:
            assert calls and calls[0] == ("coap_command", "B")
            return ReasoningResult(
                text="Grid voltage dipped below safe operating range.",
                tier="local_slm",
                model="qwen.gguf",
                tokens_used=12,
                latency_ms=20,
                action_tier="B",
            )

        async def record_dispatch(**kwargs):
            calls.append((kwargs["action"], kwargs["tier"]))

        local_llm.reason.side_effect = reason_after_action
        dispatcher = AsyncMock()
        dispatcher.dispatch.side_effect = record_dispatch
        store = _mock_state_store(avg=4.0, history=[4.0, 4.1])
        elevator = IntelligenceElevator(local_llm=local_llm)

        await elevator.reason_and_dispatch(
            _event(value=5.0), _tier_b_post_action_skill(), store, dispatcher
        )

        assert calls == [
            ("coap_command", "B"),
            ("alert_whatsapp", "A"),
        ]
        logged = store.log_reasoning.call_args.kwargs["result"]
        assert logged.reasoning_status == "complete"
        assert logged.text == "Grid voltage dipped below safe operating range."

    async def test_tier_b_post_action_reasoning_failure_logs_incomplete(self, tmp_path):
        async def successful_executor(_action, _context):
            return True

        local_llm = AsyncMock()
        local_llm.reason.side_effect = RuntimeError("model failed")
        store = StateStore(db_path=str(tmp_path / "tier-b-incomplete.db"))
        await store.open()
        try:
            dispatcher = ActionDispatcher()
            dispatcher.register_executor("coap_command", successful_executor)
            dispatcher.register_executor("alert_whatsapp", successful_executor)
            elevator = IntelligenceElevator(local_llm=local_llm)

            await elevator.reason_and_dispatch(
                _event(value=5.0), _tier_b_post_action_skill(), store, dispatcher
            )

            await drained(dispatcher)
            actions = await store.get_action_log()
            correlations = {row["correlation_id"] for row in actions}
            conn = store._conn
            assert conn is not None
            row = await store._run(
                lambda: conn.execute(
                    "SELECT reasoning_status, response, correlation_id FROM reasoning_log"
                ).fetchone()
            )
            assert row["reasoning_status"] == "incomplete"
            assert row["response"] == "Action executed. Explanation unavailable."
            assert correlations == {row["correlation_id"]}
            assert row["correlation_id"].startswith("corr-")
        finally:
            await store.close()

    async def test_tier_b_post_action_no_reasoner_logs_incomplete(self):
        dispatcher = AsyncMock()
        store = _mock_state_store(avg=4.0, history=[4.0, 4.1])
        elevator = IntelligenceElevator(local_llm=None)

        await elevator.reason_and_dispatch(
            _event(value=5.0), _tier_b_post_action_skill(), store, dispatcher
        )

        logged = store.log_reasoning.call_args.kwargs["result"]
        assert logged.reasoning_status == "incomplete"
        assert logged.model == "post_action_fallback"

    async def test_a_coalesced_tier_b_post_action_is_not_reported_as_failed(
        self, tmp_path
    ):
        """Joining an act another dispatch holds is not a failed act."""
        from ori.network.events import ActionResult as _ActionResult

        store = StateStore(db_path=str(tmp_path / "tier-b-coalesced.db"))
        await store.open()
        try:

            async def ok_executor(_action, _context):
                return True

            dispatcher = ActionDispatcher()
            dispatcher.register_executor("coap_command", ok_executor)
            dispatcher.register_executor("alert_whatsapp", ok_executor)
            original = dispatcher.dispatch

            async def dispatch(*args, **kwargs):
                if kwargs.get("action") == "coap_command":
                    return _ActionResult(
                        action_name="coap_command",
                        tier="B",
                        executed=False,
                        approved=None,
                        action_taken="coalesced",
                        timestamp=1,
                    )
                return await original(*args, **kwargs)

            dispatcher.dispatch = dispatch  # type: ignore[method-assign]
            local_llm = AsyncMock()
            local_llm.reason.return_value = ReasoningResult(
                text="Shared act explained.",
                tier="local_slm",
                model="qwen.gguf",
                tokens_used=1,
                latency_ms=1,
                action_tier="B",
            )
            elevator = IntelligenceElevator(local_llm=local_llm)
            await elevator.reason_and_dispatch(
                _event(value=5.0), _tier_b_post_action_skill(), store, dispatcher
            )
            await drained(dispatcher)
            conn = store._conn
            assert conn is not None
            rows = await store._run(
                lambda: conn.execute(
                    "SELECT reasoning_status, response FROM reasoning_log"
                ).fetchall()
            )
            assert all(
                r["response"] != "Action failed. Explanation skipped." for r in rows
            )
            assert all(r["reasoning_status"] != "skipped" for r in rows)
        finally:
            await store.close()

    async def test_tier_b_post_action_failure_records_action_and_skips_reasoning(
        self, tmp_path
    ):
        async def fail_executor(_action, _context):
            return False

        store = StateStore(db_path=str(tmp_path / "tier-b-failure.db"))
        await store.open()
        try:

            async def ok_executor(_action, _context):
                return True

            dispatcher = ActionDispatcher()
            dispatcher.register_executor("coap_command", fail_executor)
            dispatcher.register_executor("alert_whatsapp", ok_executor)
            local_llm = AsyncMock()
            local_llm.reason.return_value = ReasoningResult(
                text="This should not run.",
                tier="local_slm",
                model="qwen.gguf",
                tokens_used=1,
                latency_ms=1,
                action_tier="B",
            )
            elevator = IntelligenceElevator(local_llm=local_llm)

            await elevator.reason_and_dispatch(
                _event(value=5.0),
                _tier_b_post_action_skill(),
                store,
                dispatcher,
            )

            local_llm.reason.assert_not_called()
            await drained(dispatcher)
            actions = await store.get_action_log()
            by_action = {row["action_name"]: row for row in actions}
            assert by_action["alert_whatsapp"]["tier"] == "A"
            assert by_action["alert_whatsapp"]["executed"] is True
            assert by_action["coap_command"]["tier"] == "B"
            assert by_action["coap_command"]["executed"] is False
            action_correlation_ids = {
                row["correlation_id"] for row in by_action.values()
            }
            conn = store._conn
            assert conn is not None
            row = await store._run(
                lambda: conn.execute(
                    "SELECT reasoning_status, response, model, correlation_id FROM reasoning_log"
                ).fetchone()
            )
            assert row["reasoning_status"] == "skipped"
            assert row["response"] == "Action failed. Explanation skipped."
            assert row["model"] == "post_action_skipped"
            assert action_correlation_ids == {row["correlation_id"]}
            assert row["correlation_id"].startswith("corr-")
        finally:
            await store.close()

    @pytest.mark.parametrize("source", ["trigger", "rule_result", "skill_trigger_only"])
    async def test_tier_b_post_action_with_approval_dispatches_nothing(self, source):
        skill = _tier_b_post_action_skill()
        event = _event(value=5.0)
        if source == "trigger":
            skill.triggers[0]["requires_approval"] = True
        elif source == "rule_result":
            event.context["__rule_result"] = RuleResult(
                matched=True,
                rule_name="soft_switch",
                action_tier="B",
                reasoning_policy="post_action",
                requires_approval=True,
            )
        else:
            skill.triggers[0]["requires_approval"] = True
            event.context["__rule_result"] = RuleResult(
                matched=True,
                rule_name="soft_switch",
                action_tier="B",
                reasoning_policy="post_action",
                requires_approval=False,
            )
        local_llm = AsyncMock()
        dispatcher = AsyncMock()
        store = _mock_state_store(avg=4.0, history=[4.0, 4.1])
        elevator = IntelligenceElevator(local_llm=local_llm)

        await elevator.reason_and_dispatch(event, skill, store, dispatcher)

        dispatcher.dispatch.assert_not_called()
        local_llm.reason.assert_not_called()
        store.log_reasoning.assert_not_called()

    @staticmethod
    def _loaded_post_action_skill(tmp_path: Path) -> Skill:
        skill_dir = tmp_path / "loaded-post-action"
        skill_dir.mkdir()
        (skill_dir / "skill.yaml").write_text(
            yaml.safe_dump(
                {
                    "name": "loaded-post-action",
                    "version": "0.1.0",
                    "author": "test",
                    "signature": "bundled",
                    "sensors_required": [{"type": "current_clamp"}],
                    "triggers": [
                        {
                            "name": "soft_switch",
                            "condition": "value > 3.0",
                            "action_tier": "B",
                            "reasoning_policy": "post_action",
                        }
                    ],
                    "actions": {
                        "available": [
                            {"name": "coap_command", "tier": "B"},
                            {"name": "alert_whatsapp", "tier": "A"},
                        ],
                        "defaults": {"soft_switch": ["alert_whatsapp", "coap_command"]},
                    },
                }
            )
        )
        loader = SkillLoader()
        loader._is_core_bundled_skill = lambda _skill_dir: True  # type: ignore[method-assign]
        skill = loader.load_one(skill_dir, load_hooks=False)
        assert isinstance(skill.triggers[0], Trigger)
        return skill

    async def test_tier_b_post_action_refused_on_loaded_trigger_requiring_approval(
        self, tmp_path
    ):
        skill = self._loaded_post_action_skill(tmp_path)
        skill.triggers[0].requires_approval = True
        event = _event(value=5.0)
        event.context["__rule_result"] = RuleResult(
            matched=True,
            rule_name="soft_switch",
            action_tier="B",
            reasoning_policy="post_action",
            requires_approval=False,
        )
        local_llm = AsyncMock()
        dispatcher = AsyncMock()
        store = _mock_state_store(avg=4.0, history=[4.0, 4.1])

        await IntelligenceElevator(local_llm=local_llm).reason_and_dispatch(
            event, skill, store, dispatcher
        )

        dispatcher.dispatch.assert_not_called()
        local_llm.reason.assert_not_called()

    @pytest.mark.parametrize("shape", ["loaded_trigger", "dict_trigger"])
    async def test_tier_b_post_action_ignores_config_when_trigger_matched(
        self, tmp_path, shape
    ):
        skill: Any
        if shape == "loaded_trigger":
            skill = self._loaded_post_action_skill(tmp_path)
        else:
            skill = _tier_b_post_action_skill()
        skill.config["requires_approval"] = True
        dispatched: list[tuple[str, str]] = []

        async def record_dispatch(**kwargs):
            dispatched.append((kwargs["action"], kwargs["tier"]))
            assert not ActionDispatcher._tier_b_requires_approval(kwargs["context"])

        dispatcher = AsyncMock()
        dispatcher.dispatch.side_effect = record_dispatch
        store = _mock_state_store(avg=4.0, history=[4.0, 4.1])

        await IntelligenceElevator(local_llm=None).reason_and_dispatch(
            _event(value=5.0), skill, store, dispatcher
        )

        assert dispatched == [("coap_command", "B"), ("alert_whatsapp", "A")]

    async def test_tier_b_post_action_notification_failure_does_not_taint_action(
        self, tmp_path
    ):
        async def successful_physical_action(_action, _context):
            return True

        async def failed_notification(_action, _context):
            return False

        store = StateStore(db_path=str(tmp_path / "tier-b-notification-failure.db"))
        await store.open()
        try:
            dispatcher = ActionDispatcher()
            dispatcher.register_executor("coap_command", successful_physical_action)
            dispatcher.register_executor("alert_whatsapp", failed_notification)
            local_llm = AsyncMock()
            local_llm.reason.return_value = ReasoningResult(
                text="Grid voltage dipped below safe operating range.",
                tier="local_slm",
                model="qwen.gguf",
                tokens_used=12,
                latency_ms=20,
                action_tier="B",
            )
            elevator = IntelligenceElevator(local_llm=local_llm)

            await elevator.reason_and_dispatch(
                _event(value=5.0),
                _tier_b_post_action_skill(),
                store,
                dispatcher,
            )

            await drained(dispatcher)
            actions = await store.get_action_log()
            by_action = {row["action_name"]: row for row in actions}
            assert by_action["coap_command"]["tier"] == "B"
            assert by_action["coap_command"]["executed"] is True
            assert by_action["alert_whatsapp"]["tier"] == "A"
            assert by_action["alert_whatsapp"]["executed"] is False
            action_correlation_ids = {
                row["correlation_id"] for row in by_action.values()
            }
            conn = store._conn
            assert conn is not None
            row = await store._run(
                lambda: conn.execute(
                    "SELECT reasoning_status, response, correlation_id FROM reasoning_log"
                ).fetchone()
            )
            assert row["reasoning_status"] == "complete"
            assert row["response"] == "Grid voltage dipped below safe operating range."
            assert action_correlation_ids == {row["correlation_id"]}
            assert row["correlation_id"].startswith("corr-")
        finally:
            await store.close()

    async def test_no_actions_dispatcher_not_called(self):
        """If the skill has no default actions, dispatch is never called."""
        mock_dispatcher = AsyncMock()
        skill = FakeSkill()  # no _actions configured
        elevator = IntelligenceElevator()

        await elevator.reason_and_dispatch(_event(), skill, None, mock_dispatcher)

        mock_dispatcher.dispatch.assert_not_called()

    async def test_actions_selected_by_matched_trigger_not_sensor_type(self):
        mock_dispatcher = AsyncMock()
        skill = FakeSkill(
            triggers=[
                {
                    "name": "minor",
                    "condition": "value > 100.0",
                    "action_tier": "A",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                },
                {
                    "name": "major",
                    "condition": "value > 7.0",
                    "action_tier": "A",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                },
            ],
            actions={
                "available": [
                    {"name": "alert_whatsapp", "tier": "A"},
                    {"name": "log_to_dashboard", "tier": "A"},
                ],
                "defaults": {
                    "minor": ["alert_whatsapp"],
                    "major": ["log_to_dashboard"],
                },
            },
        )
        elevator = IntelligenceElevator()
        event = _event(value=8.0)
        # Ensure "major" is the matched rule for this event.
        event.context = {"__handler_trigger_name": "major"}

        await elevator.reason_and_dispatch(event, skill, None, mock_dispatcher)

        call = mock_dispatcher.dispatch.call_args
        assert call[1]["action"] == "log_to_dashboard"

    async def test_no_rule_match_dispatches_nothing(self):
        mock_dispatcher = AsyncMock()
        skill = FakeSkill(
            triggers=[
                {
                    "name": "never",
                    "condition": "value > 100.0",
                    "action_tier": "A",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={
                "available": [{"name": "alert_whatsapp", "tier": "A"}],
                "defaults": {"never": ["alert_whatsapp"]},
            },
        )
        elevator = IntelligenceElevator()
        event = _event(value=5.0)
        event.context = {"__handler_trigger_name": "never"}

        await elevator.reason_and_dispatch(event, skill, None, mock_dispatcher)

        mock_dispatcher.dispatch.assert_not_called()

    async def test_skill_context_passed_to_dispatcher(self):
        mock_dispatcher = AsyncMock()
        skill = _tier_a_skill()
        elevator = IntelligenceElevator()
        store = _mock_state_store()

        await elevator.reason_and_dispatch(
            _event(value=5.0), skill, store, mock_dispatcher
        )

        call = mock_dispatcher.dispatch.call_args
        ctx = call[1]["context"]
        assert isinstance(ctx, SkillContext)
        assert ctx.skill is skill

    async def test_reason_and_dispatch_is_safe_as_create_task(self):
        """Verify the coroutine can be wrapped in create_task without issues."""
        mock_dispatcher = AsyncMock()
        skill = FakeSkill()
        elevator = IntelligenceElevator()

        task = asyncio.create_task(
            elevator.reason_and_dispatch(_event(), skill, None, mock_dispatcher)
        )
        await task  # must complete without raising

    async def test_reason_and_dispatch_catches_safety_error_and_dispatches_tier_a(self):
        """A RuleEngineSafetyError must be caught and routed as a Tier A synthetic event."""
        from ori.reasoning.rule_engine import RuleEngineSafetyError

        mock_dispatcher = AsyncMock()
        elevator = IntelligenceElevator()
        skill = FakeSkill()
        # Mock some actions to verify sms inclusion if available
        skill._actions = {}
        skill.actions = {"available": [{"name": "alert_sms", "tier": "A"}]}

        with patch.object(
            elevator,
            "_reason_with_rule_result",
            side_effect=RuleEngineSafetyError("NaN in reading"),
        ):
            await elevator.reason_and_dispatch(_event(), skill, None, mock_dispatcher)

        # It should dispatch Tier A fallback for whatsapp and sms
        assert mock_dispatcher.dispatch.call_count == 2
        calls = mock_dispatcher.dispatch.call_args_list
        actions_called = [call[1]["action"] for call in calls]
        assert "alert_whatsapp" in actions_called
        assert "alert_sms" in actions_called

        for call in calls:
            assert call[1]["tier"] == "A"
            assert (
                "Sensor safety check failed: NaN in reading" in call[1]["result"].text
            )
            ctx = call[1]["context"]
            assert ctx.event.event_type == "sensor.invalid_value"


# ─── SkillContext ─────────────────────────────────────────────────────────────


class TestSkillContext:
    def test_fields_accessible(self):
        skill = FakeSkill()
        event = _event()
        ctx = SkillContext(skill=skill, event=event, state_store=None)
        assert ctx.skill is skill
        assert ctx.event is event
        assert ctx.state_store is None


def test_a_skill_config_flag_does_not_route_a_post_action_trigger_to_approval() -> None:
    """skills-package/v3 declares approval on a trigger; config confers none."""
    skill = _tier_b_post_action_skill()
    skill.config["requires_approval"] = True
    result = RuleResult(
        matched=True,
        rule_name="undeclared_trigger",
        action_tier="B",
        reasoning_policy="post_action",
        requires_approval=False,
    )
    assert IntelligenceElevator._post_action_requires_approval(skill, result) is False


def _escalating_trigger(escalate_to: str) -> FakeSkill:
    return FakeSkill(
        triggers=[
            {
                "name": "probe",
                "condition": "value > 3.0",
                "action_tier": "A",
                "escalate_to": escalate_to,
                "bypass_llm": False,
                "cooldown_seconds": 0,
            }
        ]
    )


def _claiming(tier: str, source: str) -> ReasoningResult:
    return ReasoningResult(
        text="escalate",
        tier=source,
        model="stub",
        tokens_used=0,
        latency_ms=0,
        action_tier=tier,
    )


@pytest.mark.parametrize("claimed", ["B", "C"])
async def test_a_gateway_raising_the_tier_is_held_and_logged(claimed, caplog):
    """The trigger's tier stands, and the attempt is visible whatever it claimed."""
    gateway = AsyncMock()
    gateway.reason.return_value = _claiming(claimed, "gateway")
    elevator = IntelligenceElevator(
        local_llm=AsyncMock(),
        gateway_reasoner=gateway,
        config=type("obj", (object,), {})(),
    )
    elevator.update_capability_posture(_fresh_gateway_posture())
    with caplog.at_level(logging.WARNING, logger="ori.reasoning.elevator"):
        result = await elevator.reason(
            _event(value=5.0),
            _escalating_trigger("gateway"),
            _mock_state_store(avg=None, history=[]),
        )
    assert result.action_tier == "A"
    assert (
        f"clamping action tier from {claimed} to A for trigger='probe' "
        "(from gateway reasoning)"
    ) in caplog.text


async def test_a_local_model_held_to_its_trigger_tier_is_not_logged(caplog):
    """The local model answers A by design; holding it to a Tier C trigger is
    routine, so it must not drown out a gateway's escalation attempts."""
    local_llm = AsyncMock()
    local_llm.reason.return_value = _claiming("A", "local_slm")
    elevator = IntelligenceElevator(
        local_llm=local_llm, config=type("obj", (object,), {})()
    )
    skill = _escalating_trigger("local_slm")
    skill.triggers[0]["action_tier"] = "C"
    skill.triggers[0]["safe_default_action"] = "log_to_dashboard"
    with caplog.at_level(logging.WARNING, logger="ori.reasoning.elevator"):
        result = await elevator.reason(
            _event(value=5.0), skill, _mock_state_store(avg=None, history=[])
        )
    assert result.action_tier == "C"
    assert "clamping action tier" not in caplog.text


async def test_a_gateway_agreeing_with_its_trigger_is_not_logged(caplog):
    gateway = AsyncMock()
    gateway.reason.return_value = _claiming("A", "gateway")
    elevator = IntelligenceElevator(
        local_llm=AsyncMock(),
        gateway_reasoner=gateway,
        config=type("obj", (object,), {})(),
    )
    elevator.update_capability_posture(_fresh_gateway_posture())
    with caplog.at_level(logging.WARNING, logger="ori.reasoning.elevator"):
        result = await elevator.reason(
            _event(value=5.0),
            _escalating_trigger("gateway"),
            _mock_state_store(avg=None, history=[]),
        )
    assert result.action_tier == "A"
    assert "clamping action tier" not in caplog.text


def _gateway_elevator(gateway: AsyncMock) -> IntelligenceElevator:
    elevator = IntelligenceElevator(
        local_llm=AsyncMock(),
        gateway_reasoner=gateway,
        config=type("obj", (object,), {})(),
    )
    elevator.update_capability_posture(_fresh_gateway_posture())
    return elevator


@pytest.mark.parametrize(
    ("claimed", "counted"), [("A", 0), ("B", 1), ("C", 1), ("D", 1)]
)
async def test_runtime_health_counts_each_accepted_claim_off_the_trigger_tier(
    claimed, counted
):
    """runtime-health/v4 `reasoning.gateway_tier_overrides`: once per accepted
    response whose claim differs from its matched trigger's tier, D included."""
    gateway = AsyncMock()
    gateway.reason.return_value = _claiming(claimed, "gateway")
    elevator = _gateway_elevator(gateway)
    assert elevator.gateway_tier.health() == {
        "state": "available",
        "gateway_tier_overrides": 0,
    }
    await elevator.reason(
        _event(value=5.0),
        _escalating_trigger("gateway"),
        _mock_state_store(avg=None, history=[]),
    )
    assert elevator.gateway_tier.health()["gateway_tier_overrides"] == counted


async def test_a_claim_on_a_rejected_pattern_is_counted_before_the_cap(monkeypatch):
    gateway = AsyncMock()
    gateway.reason.return_value = _claiming("C", "gateway")
    elevator = _gateway_elevator(gateway)

    async def _rejected(*_args: object, **_kwargs: object) -> dict[str, str]:
        return {"operator_response": "NO"}

    monkeypatch.setattr(elevator, "_lookup_rejection_record", _rejected)
    result = await elevator.reason(
        _event(value=5.0),
        _escalating_trigger("gateway"),
        _mock_state_store(avg=None, history=[]),
    )
    assert result.action_tier == "A"
    assert elevator.gateway_tier.health()["gateway_tier_overrides"] == 1


async def test_a_response_the_runtime_does_not_accept_is_not_counted():
    gateway = AsyncMock()
    gateway.reason.side_effect = RuntimeError("gateway provider error: busy")
    elevator = _gateway_elevator(gateway)
    await elevator.reason(
        _event(value=5.0),
        _escalating_trigger("gateway"),
        _mock_state_store(avg=None, history=[]),
    )
    gateway.reason.assert_awaited()
    assert elevator.gateway_tier.health()["gateway_tier_overrides"] == 0


def test_reasoning_reads_disabled_without_a_gateway_reasoner():
    elevator = IntelligenceElevator(local_llm=AsyncMock())
    assert elevator.gateway_tier.health() == {"state": "disabled"}
