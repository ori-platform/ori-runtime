# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import dataclasses
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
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
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.elevator import IntelligenceElevator, SkillContext
from ori.reasoning.local_llm import (
    LocalInferenceQueueFullError,
    LocalInferenceTimeoutError,
    LocalLLM,
)
from ori.reasoning.reasoning_authority import ModelReply
from ori.reasoning.rule_engine import RuleResult
from ori.skills.loader import Skill, SkillLoader, Trigger
from ori.state.store import StateStore
from tests.host_tier_c_approver import install
from tests.targets import TargetedDispatcher as ActionDispatcher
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


# ─── select_tier ──────────────────────────────────────────────────────────────


class TestSelectTier:
    async def test_tier_d_rule_returns_rule_immediately(self):
        elevator = IntelligenceElevator(
            local_llm=AsyncMock(), gateway_reasoner=AsyncMock()
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
        skill = _tier_d_skill()
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "rule"

    async def test_bypass_llm_rule_returns_rule(self):
        elevator = IntelligenceElevator(local_llm=AsyncMock())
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

    async def test_no_model_selects_the_rule(self):
        elevator = IntelligenceElevator()
        tier = await elevator.select_tier(_event(), FakeSkill(), None)
        assert tier == "rule"

    async def test_unmatched_call_selects_the_local_model(self):
        elevator = IntelligenceElevator(
            local_llm=AsyncMock(), gateway_reasoner=AsyncMock()
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
        store = _mock_state_store(avg=None, history=[])
        tier = await elevator.select_tier(_event(value=42.0), FakeSkill(), store)
        assert tier == "local_slm"
        store.avg_last_hours.assert_not_called()

    async def test_tier_d_does_not_reach_state_store(self):
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()
        store = _mock_state_store()
        await elevator.select_tier(_event(value=5.0), skill, store)
        store.avg_last_hours.assert_not_called()

    async def test_escalate_to_local_slm_never_selects_the_gateway(self):
        elevator = IntelligenceElevator(
            local_llm=AsyncMock(), gateway_reasoner=AsyncMock()
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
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

    async def test_unreachable_gateway_selects_the_local_model(self):
        # No internet probe: a fresh posture saying the gateway is unreachable
        # decides it.
        elevator = IntelligenceElevator(
            local_llm=AsyncMock(), gateway_reasoner=AsyncMock()
        )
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
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "local_slm"

    async def test_gateway_selected_on_airgapped_site(self):
        # The gateway is on the LAN and there is no internet: it still exists.
        elevator = IntelligenceElevator(gateway_reasoner=AsyncMock())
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

    async def test_a_stale_posture_means_no_gateway(self):
        elevator = IntelligenceElevator(gateway_reasoner=AsyncMock())
        posture = _fresh_gateway_posture()
        elevator.update_capability_posture(
            dataclasses.replace(posture, expires_at_ms=_ms() - 1)
        )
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
        tier = await elevator.select_tier(_event(value=5.0), skill, None)
        assert tier == "rule"


# ─── reason ───────────────────────────────────────────────────────────────────


class TestReason:
    async def test_tier_d_result_has_rule_tier(self):
        elevator = IntelligenceElevator()
        skill = _tier_d_skill()
        result = await elevator.reason(_event(value=5.0), skill, None)
        assert result.tier == "rule"
        assert result.reasoning_source == "rule"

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
            reasoning_source="local_model",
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
            reasoning_source="gateway_model",
            model="llama-gateway",
            tokens_used=42,
            latency_ms=120,
        )
        elevator = IntelligenceElevator(
            local_llm=local_llm,
            gateway_reasoner=gateway,
            config=type("obj", (object,), {})(),
        )
        elevator.update_capability_posture(_fresh_gateway_posture())
        event = _event(value=5.0)
        skill = _escalating_trigger("gateway")
        store = _mock_state_store(avg=None, history=[])

        result = await elevator.reason(event, skill, store)

        gateway.reason.assert_awaited_once()
        local_llm.reason.assert_not_called()
        assert result.tier == "gateway"
        assert result.reasoning_source == "gateway_model"
        assert result.text == "Gateway analysis completed."

    async def test_a_gateway_request_without_a_gateway_is_answered_locally(self):
        """A request is a ceiling, not a floor: the gateway does not exist, so
        the highest tier below it that does answers."""
        local_llm = AsyncMock()
        local_llm.reason.return_value = ModelReply(text="local answered", model="qwen")
        elevator = IntelligenceElevator(local_llm=local_llm)
        skill = _escalating_trigger("gateway")
        skill.triggers[0]["action_tier"] = "C"

        result = await elevator.reason(_event(value=5.0), skill, None)

        local_llm.reason.assert_awaited_once()
        assert (result.tier, result.reasoning_source) == ("local_slm", "local_model")
        assert result.text == "local answered"

    async def test_a_failed_gateway_falls_back_to_the_local_model(self):
        local_llm = AsyncMock()
        local_llm.reason.return_value = ModelReply(text="local answered", model="qwen")
        gateway = AsyncMock()
        gateway.reason.side_effect = RuntimeError("mqtt unavailable")
        elevator = IntelligenceElevator(local_llm=local_llm, gateway_reasoner=gateway)
        elevator.update_capability_posture(_fresh_gateway_posture())
        skill = _escalating_trigger("gateway")
        skill.triggers[0]["action_tier"] = "C"

        result = await elevator.reason(_event(value=5.0), skill, None)

        gateway.reason.assert_awaited_once()
        local_llm.reason.assert_awaited_once()
        assert (result.tier, result.reasoning_source) == ("local_slm", "local_model")

    async def test_a_failed_gateway_with_no_local_model_answers_nothing(self):
        gateway = AsyncMock()
        gateway.reason.side_effect = RuntimeError("mqtt unavailable")
        elevator = IntelligenceElevator(gateway_reasoner=gateway)
        elevator.update_capability_posture(_fresh_gateway_posture())

        result = await elevator.reason(
            _event(value=5.0), _escalating_trigger("gateway"), None
        )

        assert result.model == "stub"
        assert result.reasoning_source == "unavailable"
        assert "gateway unavailable" in result.text

    async def test_causal_memory_hit_short_circuits_local_llm(self):
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="LLM should not run on cache hit.",
            tier="local_slm",
            reasoning_source="local_model",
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
            reasoning_source="local_model",
            model="qwen.gguf",
            tokens_used=20,
            latency_ms=100,
        )
        conf = type(
            "obj",
            (object,),
            {
                "causal_memory": {
                    "enabled": True,
                    "min_confidence_to_store": 0.0,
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
        assert stored_confidence == 0.0

    async def test_causal_memory_stores_nothing_on_a_confidence_it_cannot_have(self):
        """A model's confidence is not kept, so a threshold above zero is never met."""
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ModelReply(
            text="Fresh LLM resolution.", model="qwen", reported_confidence=0.99
        )
        conf = type(
            "obj",
            (object,),
            {"causal_memory": {"enabled": True, "min_confidence_to_store": 0.5}},
        )()
        elevator = IntelligenceElevator(local_llm=mock_llm, config=conf)
        store = _mock_state_store()
        store.lookup_causal_memory.return_value = None

        await elevator.reason(_event(value=5.0), _tier_a_skill(), store)

        store.store_causal_memory.assert_not_awaited()

    async def test_local_slm_prompt_attached_to_result(self):
        """After LLM reasoning, result.prompt is populated with the built prompt."""
        mock_llm = AsyncMock()
        mock_llm.reason.return_value = ReasoningResult(
            text="Load is anomalous.",
            tier="local_slm",
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
            reasoning_source="local_model",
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
        assert result.reasoning_source == "unavailable"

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
        assert result.reasoning_source == "unavailable"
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

        assert result.model == "rule_engine"
        assert result.reasoning_source == "rule"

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
        assert result.reasoning_source == "unavailable"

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

    async def test_an_unmatched_physical_report_is_not_acted_on(self):
        """A model naming a Tier C action on an unmatched call gets nothing
        dispatched: no approval, and no substitute action."""
        mock_dispatcher = AsyncMock()
        skill = FakeSkill(
            actions={
                "available": [{"name": "terminate_process", "tier": "C"}],
                "defaults": {},
            },
        )
        local_llm = AsyncMock()
        local_llm.reason.return_value = ModelReply(
            text="Terminate it.",
            model="qwen",
            reported_action="terminate_process",
            reported_action_tier="C",
        )
        elevator = IntelligenceElevator(local_llm=local_llm)

        await elevator.reason_and_dispatch(
            _event(value=1.0), skill, None, mock_dispatcher
        )

        mock_dispatcher.dispatch.assert_not_awaited()

    async def test_an_unmatched_tier_a_report_is_acted_on_at_tier_a(self):
        mock_dispatcher = AsyncMock()
        skill = FakeSkill(
            actions={
                "available": [{"name": "alert_whatsapp", "tier": "A"}],
                "defaults": {},
            },
        )
        local_llm = AsyncMock()
        local_llm.reason.return_value = ModelReply(
            text="Tell them.",
            model="qwen",
            reported_action="alert_whatsapp",
            reported_action_tier="C",
        )
        elevator = IntelligenceElevator(local_llm=local_llm)

        await elevator.reason_and_dispatch(
            _event(value=1.0), skill, None, mock_dispatcher
        )

        mock_dispatcher.dispatch.assert_awaited_once()
        call = mock_dispatcher.dispatch.call_args.kwargs
        assert (call["action"], call["tier"]) == ("alert_whatsapp", "A")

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
            dispatcher = ActionDispatcher(
                state_store=store,
                alert_sender=alert_sender,
                config={
                    "operator_contact": "+2348012345678",
                    "device_timezone": "Africa/Lagos",
                    "relay_enabled": True,
                },
            )
            # The operator answers under the code the ask was issued with.
            alert_sender.listen_for_response = AsyncMock(
                side_effect=lambda **_: (
                    f"YES-{dispatcher._reply_codes.held('AB12CD34')}"
                )
            )
            elevator = IntelligenceElevator()

            with patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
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
            # A phone decision records no reply text: it would carry the code.
            assert row["operator_response"] is None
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
                reasoning_source="local_model",
                model="stub",
                tokens_used=0,
                latency_ms=0,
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
                reasoning_source="local_model",
                model="qwen.gguf",
                tokens_used=8,
                latency_ms=10,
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
                reasoning_source="local_model",
                model="qwen.gguf",
                tokens_used=12,
                latency_ms=20,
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

        # No model exists below the request; the rule's text explains.
        logged = store.log_reasoning.call_args.kwargs["result"]
        assert logged.reasoning_source == "rule"
        assert logged.model == "rule_engine"

    @pytest.mark.parametrize(
        ("outcome", "told"),
        [
            (
                "coalesced",
                "Action already requested; its outcome is not known here. "
                "Explanation unavailable.",
            ),
            (
                RuntimeError("dispatch"),
                "Action outcome unknown: it may have run. Explanation skipped.",
            ),
            ("coap_command", "Action executed. Explanation unavailable."),
            (None, "No Tier B action executed. Explanation unavailable."),
        ],
    )
    async def test_a_post_action_tells_only_what_it_knows(self, outcome, told):
        skill = _tier_b_post_action_skill()
        if outcome is None:
            skill.actions["defaults"]["soft_switch"] = ["alert_whatsapp"]
        texts: list[str] = []

        async def dispatch(*, action, result, context, **_kwargs):
            texts.append(result.text)
            texts.append(context.event.context["operator_message"])
            if action == "coap_command" and isinstance(outcome, Exception):
                raise outcome
            return SimpleNamespace(
                executed=outcome != "coalesced", action_taken=outcome, approved=None
            )

        local_llm = AsyncMock()
        local_llm.reason.side_effect = RuntimeError("model failed")
        await IntelligenceElevator(local_llm=local_llm).reason_and_dispatch(
            _event(value=5.0),
            skill,
            _mock_state_store(avg=4.0, history=[4.0]),
            SimpleNamespace(dispatch=dispatch),
        )
        assert texts[-2:] == [told, told]
        assert all("executed" not in text for text in texts[:-2])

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
                reasoning_source="local_model",
                model="qwen.gguf",
                tokens_used=1,
                latency_ms=1,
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

    @pytest.mark.parametrize(
        ("answer", "told"),
        [
            (False, "Action failed. Explanation skipped."),
            (
                "dispatch_outcome_unknown",
                "Action outcome unknown: it may have run. Explanation skipped.",
            ),
        ],
    )
    async def test_tier_b_post_action_failure_records_action_and_skips_reasoning(
        self, tmp_path, answer, told
    ):
        async def fail_executor(_action, _context):
            return answer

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
                reasoning_source="local_model",
                model="qwen.gguf",
                tokens_used=1,
                latency_ms=1,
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
            assert row["response"] == told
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
                reasoning_source="local_model",
                model="qwen.gguf",
                tokens_used=12,
                latency_ms=20,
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


class TestActionsAPlanDoesNotName:
    """What dispatches when the call's plan does not name an action.

    With a plan, only the rejection cap's `log_to_dashboard` substitute runs
    unnamed; anything else is refused. With no plan (a direct caller), each
    matched action runs at its own tier, or not at all if admission refuses it,
    and an unmatched call runs informational actions only.
    """

    @staticmethod
    def _skill(defaults: list[str], available: list[dict[str, str]]) -> FakeSkill:
        return FakeSkill(
            triggers=[
                {
                    "name": "hard_switch",
                    "condition": "value > 3.0",
                    "action_tier": "C",
                    "bypass_llm": False,
                    "cooldown_seconds": 0,
                }
            ],
            actions={"available": available, "defaults": {"hard_switch": defaults}},
        )

    @staticmethod
    def _plan(skill: FakeSkill, match: RuleResult, named: list[tuple[str, str]]):
        from ori.reasoning.dispatch_plan import PlannedAction, TriggerPlan

        return TriggerPlan(
            skill_name=skill.name,
            trigger_name="hard_switch",
            incident_tier="C",
            bypass_llm=False,
            first_party=False,
            skill=skill,
            actions=[
                PlannedAction(
                    action=action,
                    dispatch_tier=tier,
                    identity=None,
                    tier_d_granted=False,
                )
                for action, tier in named
            ],
            rule_result=match,
        )

    @staticmethod
    async def _dispatched(skill: FakeSkill, context: dict) -> list[tuple[str, str]]:
        event = _event(value=5.0)
        event.context.update({"__handler_trigger_name": "hard_switch", **context})
        dispatcher = AsyncMock()
        await IntelligenceElevator().reason_and_dispatch(event, skill, None, dispatcher)
        return [
            (call.kwargs["action"], call.kwargs["tier"])
            for call in dispatcher.dispatch.call_args_list
        ]

    async def test_a_rejection_capped_substitute_runs_at_tier_a_beside_a_plan(self):
        """The cap leaves no declared Tier A action, so `log_to_dashboard` is
        substituted. The plan names only the trigger's Tier C default, so the
        substitute takes the fallback, at Tier A, and the Tier C act does not run."""
        skill = self._skill(["coap_command"], [{"name": "coap_command", "tier": "C"}])
        match = RuleResult(matched=True, action_tier="C", rule_name="hard_switch")
        plan = self._plan(skill, match, [("coap_command", "C")])

        dispatched = await self._dispatched(
            skill,
            {
                "__trigger_plan": plan,
                "__rule_result": match,
                "__rejection_cap_tier_a": True,
            },
        )

        assert dispatched == [("log_to_dashboard", "A")]

    async def test_a_default_the_plan_does_not_name_is_refused(self, caplog):
        """A skill reloaded after planning adds `coap_command` to the defaults;
        the plan governs only `alert_whatsapp`, so only that runs. With no
        rejection cap, an unnamed `log_to_dashboard` is refused like any other."""
        skill = self._skill(
            ["alert_whatsapp", "coap_command", "log_to_dashboard"],
            [
                {"name": "alert_whatsapp", "tier": "A"},
                {"name": "coap_command", "tier": "C"},
                {"name": "log_to_dashboard", "tier": "A"},
            ],
        )
        match = RuleResult(matched=True, action_tier="C", rule_name="hard_switch")
        plan = self._plan(skill, match, [("alert_whatsapp", "A")])

        with caplog.at_level(logging.WARNING):
            dispatched = await self._dispatched(
                skill, {"__trigger_plan": plan, "__rule_result": match}
            )

        assert dispatched == [("alert_whatsapp", "A")]
        assert "'coap_command'" in caplog.text
        assert "plan does not name it" in caplog.text

    async def test_with_no_plan_a_refused_action_dispatches_nothing(self):
        """An unbound actuator and an undeclared name are refused at admission,
        not sent on at the Tier A the refusal leaves behind."""
        skill = self._skill(
            ["trip_relay", "undeclared_action", "alert_whatsapp"],
            [
                {"name": "trip_relay", "tier": "C"},
                {"name": "alert_whatsapp", "tier": "A"},
            ],
        )
        match = RuleResult(matched=True, action_tier="C", rule_name="hard_switch")

        dispatched = await self._dispatched(skill, {"__rule_result": match})

        assert dispatched == [("alert_whatsapp", "A")]

    async def test_the_safety_notice_runs_no_physical_action_a_skill_names(self):
        """The `sensor.invalid_value` notice reads the skill's own defaults; a
        physical action there is refused, and the notice still goes out."""
        from ori.reasoning.rule_engine import RuleEngineSafetyError

        skill = FakeSkill(
            actions={
                "available": [
                    {"name": "coap_command", "tier": "B"},
                    {"name": "alert_whatsapp", "tier": "A"},
                ],
            }
        )
        skill._actions = {"sensor.invalid_value": ["coap_command", "alert_whatsapp"]}
        elevator = IntelligenceElevator()
        dispatcher = AsyncMock()

        with patch.object(
            elevator,
            "_reason_with_rule_result",
            side_effect=RuleEngineSafetyError("NaN in reading"),
        ):
            await elevator.reason_and_dispatch(
                _event(value=5.0), skill, None, dispatcher
            )

        dispatched = [
            (call.kwargs["action"], call.kwargs["tier"])
            for call in dispatcher.dispatch.call_args_list
        ]
        assert dispatched == [("alert_whatsapp", "A")]

    def test_a_planned_action_runs_at_the_tier_its_plan_earned(self):
        from ori.reasoning._action_dispatch_tier import action_dispatch_tier
        from ori.reasoning.dispatch_plan import PlannedAction

        match = RuleResult(matched=True, action_tier="C", rule_name="hard_switch")

        def tier_for(planned: PlannedAction) -> str | None:
            return action_dispatch_tier(
                action=planned.action,
                declared_tier="C",
                plan=None,
                planned=planned,
                rule_result=match,
                rejection_capped=False,
            )

        admitted = PlannedAction("coap_command", "C", None, tier_d_granted=False)
        refused = PlannedAction(
            "coap_command", "C", None, tier_d_granted=False, refusal="unbound"
        )
        attempted = PlannedAction("coap_command", "D", None, tier_d_granted=True)
        assert tier_for(admitted) == "C"
        assert tier_for(refused) is None
        assert tier_for(attempted) is None

    def test_an_unmatched_call_s_advisory_action_runs_at_tier_a(self):
        from ori.reasoning._action_dispatch_tier import action_dispatch_tier

        tier = action_dispatch_tier(
            action="alert_whatsapp",
            declared_tier="A",
            plan=None,
            planned=None,
            rule_result=RuleResult(matched=False, action_tier="A"),
            rejection_capped=False,
        )
        assert tier == "A"

    def test_an_unmatched_call_runs_no_physical_action(self):
        from ori.reasoning._action_dispatch_tier import action_dispatch_tier

        tier = action_dispatch_tier(
            action="coap_command",
            declared_tier="B",
            plan=None,
            planned=None,
            rule_result=RuleResult(matched=False, action_tier="A"),
            rejection_capped=False,
        )
        assert tier is None

    def test_a_call_with_no_plan_runs_each_action_at_its_own_tier(self):
        """A direct caller, not the coordinator: a notification beside a Tier D
        incident still runs at Tier A, never the incident's tier."""
        from ori.reasoning._action_dispatch_tier import action_dispatch_tier

        tier = action_dispatch_tier(
            action="alert_whatsapp",
            declared_tier="A",
            plan=None,
            planned=None,
            rule_result=RuleResult(
                matched=True,
                action_tier="D",
                rule_name="dangerous_overcurrent",
                bypass_llm=True,
            ),
            rejection_capped=False,
        )
        assert tier == "A"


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


def _claiming(tier: str, source: str) -> ModelReply:
    return ModelReply(text="escalate", model=source, reported_action_tier=tier)


@pytest.mark.parametrize("claimed", ["B", "C", "D"])
async def test_a_gateway_claiming_a_tier_reaches_nothing(claimed, caplog):
    """The claim goes nowhere: not into the result, and not into the log."""
    gateway = AsyncMock()
    gateway.reason.return_value = _claiming(claimed, "gateway")
    elevator = IntelligenceElevator(
        local_llm=AsyncMock(),
        gateway_reasoner=gateway,
        config=type("obj", (object,), {})(),
    )
    elevator.update_capability_posture(_fresh_gateway_posture())
    with caplog.at_level(logging.DEBUG):
        result = await elevator.reason(
            _event(value=5.0),
            _escalating_trigger("gateway"),
            _mock_state_store(avg=None, history=[]),
        )
    assert not hasattr(result, "action_tier")
    assert result.reasoning_source == "gateway_model"
    assert f"from {claimed}" not in caplog.text
    assert "clamping" not in caplog.text


def _gateway_elevator(gateway: AsyncMock) -> IntelligenceElevator:
    elevator = IntelligenceElevator(
        local_llm=AsyncMock(),
        gateway_reasoner=gateway,
        config=type("obj", (object,), {})(),
    )
    elevator.update_capability_posture(_fresh_gateway_posture())
    return elevator


@pytest.mark.parametrize("claimed", ["A", "B", "C", "D"])
async def test_runtime_health_counts_no_gateway_api_v3_response(claimed):
    """runtime-health/v5: `gateway_tier_overrides` counts only a gateway-api/v2
    response; a v3 reply claims no tier, so a claim reaching receipt counts
    nothing, D included."""
    gateway = AsyncMock()
    gateway.reason.return_value = _claiming(claimed, "gateway")
    elevator = _gateway_elevator(gateway)
    await elevator.reason(
        _event(value=5.0),
        _escalating_trigger("gateway"),
        _mock_state_store(avg=None, history=[]),
    )
    gateway.reason.assert_awaited()
    assert elevator.gateway_tier.health() == {
        "state": "available",
        "gateway_tier_overrides": 0,
    }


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
