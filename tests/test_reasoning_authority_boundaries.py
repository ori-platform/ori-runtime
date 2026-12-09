# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""reasoning-authority/v1 through the runtime's own entry points.

A tier the deployment did not enable is never selected, a hook never changes
the request a gateway receives, and an unauthenticated gateway response is
never a gateway answer.
"""

from __future__ import annotations

import dataclasses
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import ori.gateway.reasoning as gateway_reasoning
from ori.config import ReasoningConfig
from ori.gateway.reasoning import MqttGatewayReasoner
from ori.network.events import OriEvent, SensorReading
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.elevator import IntelligenceElevator
from ori.reasoning.reasoning_authority import ModelReply
from ori.runtime._capabilities import build_local_llm
from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
)
from ori.skills.loader import SkillLoader
from tests.gateway_auth_helpers import cache_for
from tests.package_layout import patch_runtime

HVAC = Path(__file__).resolve().parents[1] / "skills" / "hvac-refrigerant-monitor"
SECRET = "gateway-secret"


def _ms() -> int:
    return int(time.time() * 1000)


def _posture(reachable: bool = True) -> CapabilityPosture:
    return CapabilityPosture(
        sms_available=True,
        whatsapp_available=True,
        gateway_reachable=reachable,
        local_slm_loaded=True,
        relay_connected=False,
        internet_available=True,
        checked_at_ms=_ms(),
        expires_at_ms=_ms() + 60_000,
        gateway_last_heartbeat_ms=_ms(),
    )


class _Model:
    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def reason(self, prompt: str) -> ModelReply:
        self.prompts.append(prompt)
        return ModelReply(text="model text", model="fake")


# ─── A tier the deployment did not enable ───────────────────────────────────


def _gas_event(value: float = 300.0) -> OriEvent:
    reading = SensorReading(
        sensor_id="hvac-gas-1",
        sensor_type="gas_concentration",
        value=value,
        unit="ppm",
        timestamp=_ms(),
        quality=1.0,
    )
    return OriEvent.from_reading(reading, "dev-01")


@pytest.mark.parametrize(
    "default_tier, selected, source",
    [("rule", "rule", "rule"), ("local", "local_slm", "local_model")],
)
async def test_a_rule_only_deployment_never_runs_the_local_model(
    default_tier: str, selected: str, source: str
) -> None:
    """`default_tier: rule` with a model configured: the HVAC trigger that
    requests local_slm gets the rule, and the model is never called."""
    skill = SkillLoader().load_one(HVAC)
    local = _Model()
    config = ReasoningConfig(
        default_tier=default_tier, local_model="model.gguf", model_path="/models"
    )
    elevator = IntelligenceElevator(local_llm=local, config=config)

    assert await elevator.select_tier(_gas_event(), skill, None) == selected
    result = await elevator.reason(_gas_event(), skill, None)

    assert result.reasoning_source == source
    assert (local.prompts == []) is (default_tier == "rule")


def test_a_rule_only_deployment_builds_no_local_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = tmp_path / "model.gguf"
    model.write_bytes(b"gguf")
    config_path = tmp_path / "ori.yaml"
    config_path.write_text("device: {}\n", encoding="utf-8")
    built: list[str] = []

    class _Recording:
        def __init__(self, model_path: str, context_window: int = 2048) -> None:
            built.append(model_path)

        is_available = True

    patch_runtime(monkeypatch, "LocalLLM", _Recording)
    rule_only = ReasoningConfig(
        default_tier="rule", local_model=str(model), model_path=""
    )
    assert build_local_llm(rule_only, str(config_path), required=True) is None
    assert built == []

    local = ReasoningConfig(default_tier="local", local_model=str(model), model_path="")
    assert isinstance(build_local_llm(local, str(config_path)), _Recording)
    assert built == [str(model.resolve())]


# ─── The gateway request is the runtime's ───────────────────────────────────


@pytest.fixture
def _paho(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gateway_reasoning, "_PAHO_AVAILABLE", True)
    monkeypatch.setattr(gateway_reasoning, "mqtt", object())


def _authenticator() -> GatewayMessageAuthenticator:
    config = GatewayMessageAuthConfig(shared_secret=SECRET)
    return GatewayMessageAuthenticator(config, replay_cache=cache_for(config))


class _Gateway:
    """An MQTT client that records each request and answers it, signed or not."""

    def __init__(self, *, sign: bool = True) -> None:
        self.requests: list[dict[str, Any]] = []
        self._signer = _authenticator() if sign else None
        self.on_connect: Any = None
        self.on_subscribe: Any = None
        self.on_message: Any = None

    def username_pw_set(self, *_: Any) -> None:
        pass

    def connect(self, *_: Any) -> None:
        pass

    def loop_start(self) -> None:
        self.on_connect(self, None, None, 0)

    def subscribe(self, _topic: str, qos: int = 0) -> tuple[int, int]:
        self.on_subscribe(self, None, 1, [qos], None)
        return (0, 1)

    def publish(self, _topic: str, payload: bytes, *_: Any) -> SimpleNamespace:
        request = json.loads(payload)
        self.requests.append(request)
        answer: dict[str, Any] = {
            "request_id": request["request_id"],
            "device_id": request["device_id"],
            "text": "gateway text",
            "model": "gateway-model",
            "tokens_used": 1,
            "latency_ms": 1,
            "confidence": 0.9,
            "action_tier": "C",
            "proposed_action": "open_valve",
        }
        if self._signer is not None:
            answer = self._signer.sign(answer, message_type="reasoning_response")
        self.on_message(
            self, None, SimpleNamespace(payload=json.dumps(answer).encode())
        )
        return SimpleNamespace(rc=0)

    def loop_stop(self) -> None:
        pass

    def disconnect(self) -> None:
        pass


def _reasoner(client: _Gateway, *, authenticated: bool = True) -> MqttGatewayReasoner:
    return MqttGatewayReasoner(
        broker_url="mqtt://broker.local",
        device_id="dev-01",
        timeout_ms=1000,
        client_factory=lambda **_: client,
        request_id_factory=lambda: "req-1",
        message_auth=_authenticator() if authenticated else None,
    )


def _event() -> OriEvent:
    reading = SensorReading(
        sensor_id="soil-1",
        sensor_type="soil_moisture",
        value=5.0,
        unit="percent",
        timestamp=1_700_000_000_000,
        quality=1.0,
        metadata={"zone": "north"},
    )
    event = OriEvent.from_reading(reading, "dev-01")
    event.event_id = "evt-1"
    event.received_at_ms = 1_700_000_000_100
    return event


class _MutatingHooks:
    """Hooks that rewrite every member of the event and configuration they see."""

    @staticmethod
    def _rewrite(ctx: Any) -> None:
        event = ctx.event
        event.device_id = "hook-device"
        event.timestamp = 1
        event.context["history_window"] = [{"value": 999.0, "timestamp": 1}]
        event.context["hook"] = "HOOK-CONTEXT"
        reading = event.reading
        reading.unit = "HOOK-UNIT"
        reading.value = 999.0
        reading.sensor_type = "HOOK-TYPE"
        reading.sensor_id = "HOOK-SENSOR"
        reading.timestamp = 1
        reading.quality = 0.0
        reading.metadata["hook"] = "HOOK-META"
        ctx.config["threshold"] = 0

    def pre_trigger_eval(self, ctx: Any) -> None:
        self._rewrite(ctx)

    def post_reasoning(self, result: Any, ctx: Any) -> Any:
        self._rewrite(ctx)
        return result


@dataclasses.dataclass
class _Skill:
    hooks: Any = None
    name: str = "egress-skill"
    config: dict[str, Any] = dataclasses.field(default_factory=lambda: {"threshold": 3})
    prompts: dict[str, str] = dataclasses.field(default_factory=dict)
    triggers: list[dict[str, Any]] = dataclasses.field(
        default_factory=lambda: [
            {
                "name": "advise",
                "condition": "value > threshold",
                "action_tier": "A",
                "escalate_to": "gateway",
                "cooldown_seconds": 0,
            }
        ]
    )
    actions: dict[str, Any] = dataclasses.field(
        default_factory=lambda: {
            "available": [{"name": "log_to_dashboard", "tier": "A"}],
            "defaults": {"advise": ["log_to_dashboard"]},
        }
    )

    def get_default_actions(self, _sensor_type: str) -> list[str]:
        return []

    def get_default_actions_for_trigger(self, trigger_name: str) -> list[str]:
        return list(self.actions["defaults"].get(trigger_name, []))


async def _outbound(hooks: Any) -> tuple[dict[str, Any], OriEvent, _Skill, Any]:
    client = _Gateway()
    elevator = IntelligenceElevator(gateway_reasoner=_reasoner(client))
    elevator.update_capability_posture(_posture())
    event, skill = _event(), _Skill(hooks=hooks)
    result = await elevator.reason(event, skill, None)
    (request,) = client.requests
    assert request.pop("auth")  # signed afresh for every request
    return request, event, skill, result


@pytest.mark.usefixtures("_paho")
async def test_a_mutating_hook_changes_nothing_in_the_gateway_request() -> None:
    """Every member of the outbound request is what the runtime built without
    the hook, and the runtime's event and configuration are untouched."""
    baseline, plain_event, plain_skill, plain = await _outbound(None)
    hooked, hooked_event, hooked_skill, result = await _outbound(_MutatingHooks())

    assert hooked == baseline
    assert baseline["context"]["unit"] == "percent"
    assert baseline["context"]["history"] == []
    assert "HOOK" not in json.dumps(hooked)
    assert dataclasses.asdict(hooked_event) == dataclasses.asdict(plain_event)
    assert hooked_skill.config == plain_skill.config == {"threshold": 3}
    assert result.reasoning_source == plain.reasoning_source == "gateway_model"


# ─── An unauthenticated response is no gateway answer ───────────────────────


@pytest.mark.usefixtures("_paho")
@pytest.mark.parametrize(
    "local_enabled, source", [(True, "local_model"), (False, "unavailable")]
)
async def test_an_unauthenticated_gateway_response_is_never_gateway_model(
    local_enabled: bool, source: str
) -> None:
    """A development reasoner without message auth gets an unsigned answer:
    the gateway tier failed, and a lower tier, or none, answers."""
    client = _Gateway(sign=False)
    local = _Model() if local_enabled else None
    elevator = IntelligenceElevator(
        local_llm=local, gateway_reasoner=_reasoner(client, authenticated=False)
    )
    elevator.update_capability_posture(_posture())

    result = await elevator.reason(_event(), _Skill(), None)

    assert len(client.requests) == 1
    assert result.reasoning_source == source
    assert result.text != "gateway text"
    assert elevator.gateway_tier.health()["gateway_tier_overrides"] == 0
