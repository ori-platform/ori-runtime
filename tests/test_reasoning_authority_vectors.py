# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The runtime against the reasoning-authority/v1 decision corpus.

Each family is driven through the entry point that decides it: tier selection
and fallback through the elevator, what is acted on through
`reason_and_dispatch` with a recording dispatcher, the approval plan through
the real dispatcher and store, and egress through the request a gateway
receives. Nothing here shares code with the specs checker or generator.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, fields
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from ori.gateway.reasoning import GatewayReasoningError
from ori.network.events import OriEvent, ReasoningResult, SensorReading
from ori.reasoning import action_registry
from ori.reasoning.action_registry import ActionCapability
from ori.reasoning.approval_bounds import MAX_PROPOSAL_LIFETIME_S
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.elevator import IntelligenceElevator
from ori.reasoning.local_llm import OUTPUT_CONTRACT
from ori.reasoning.reasoning_authority import (
    MIN_APPROVAL_TIMEOUT_S,
    ModelReply,
    effective_approval_timeout,
    existing_tiers,
    lower_tiers,
    permitted_tiers,
    reasoning_source,
    requested_tier,
)
from ori.state.store import StateStore
from tests.host_tier_c_approver import install
from tests.targets import TargetedDispatcher as ActionDispatcher
from tests.waiting import drained

VECTOR_DIR = Path(__file__).parent / "vectors" / "reasoning_authority"
CORPUS = json.loads((VECTOR_DIR / "decisions-v1.json").read_text())
TIERS = ("rule", "local_slm", "gateway")
SOURCE_OF = {"rule": "rule", "local_slm": "local_model", "gateway": "gateway_model"}
ABSENT = ("action_tier", "confidence", "proposed_action")
# The corpus's actions, registered for these tests as non-actuating at the
# tier its triggers and skills declare them.
CORPUS_ACTIONS = {
    "open_valve": "C",
    "close_valve": "C",
    "start_pump": "B",
    "stop_pump": "B",
    "turn_on_heater": "B",
    "turn_on_fan": "B",
    "open_vent": "B",
}
# The legacy host-state approval path stands these in for the corpus's
# physical outcomes; a commissioned binding's resource and zone are the
# governed path's, which tests/test_tier_c_governed_approval.py drives.
HOST_STAND_IN = {
    "open_valve": "terminate_process",
    "start_pump": "reset_kernel_subsystem",
}


def _family(name: str) -> list[dict[str, Any]]:
    return [case for case in CORPUS["cases"] if case["family"] == name]


def _ids(case: dict[str, Any]) -> str:
    return str(case["id"])


def test_corpus_is_the_published_artifact_at_the_pinned_revision() -> None:
    manifest = json.loads((VECTOR_DIR / "MANIFEST.json").read_text())
    assert manifest["source_repository"] == "ori-platform/ori-specs"
    assert manifest["source_path"] == "reasoning-authority/vectors"
    assert manifest["source_commit"]
    assert set(manifest["files"]) == {
        path.name for path in VECTOR_DIR.glob("*.json") if path.name != "MANIFEST.json"
    }
    for name, recorded in manifest["files"].items():
        assert (
            hashlib.sha256((VECTOR_DIR / name).read_bytes()).hexdigest() == recorded
        ), f"the vendored {name} has been edited locally; re-vendor it"
    assert CORPUS["contract"] == "reasoning-authority/v1"
    assert len(CORPUS["cases"]) == 62


# ─── Fixtures ────────────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _corpus_actions_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, tier in CORPUS_ACTIONS.items():
        monkeypatch.setitem(
            action_registry.ACTION_REGISTRY,
            name,
            ActionCapability(
                minimum_tier=tier,
                physical=False,
                safe_default_eligible=False,
                summary=f"corpus action {name}",
                consequence_class="soft" if tier == "B" else "hard",
            ),
        )


class Model:
    """A local or gateway model: answers with *reply*, fails, or records only."""

    def __init__(self, reply: ModelReply | None = None, fail: Exception | None = None):
        self.reply = reply or ModelReply(text="model text", model="fake")
        self.fail = fail
        self.prompts: list[str] = []
        self.order: list[str] | None = None

    async def reason(self, prompt: str) -> ModelReply:
        self.prompts.append(prompt)
        if self.order is not None:
            self.order.append("model")
        if self.fail is not None:
            raise self.fail
        return self.reply


class Dispatcher:
    """Records what the elevator dispatches, and executes it."""

    def __init__(self, order: list[str] | None = None) -> None:
        self.calls: list[tuple[str, str, ReasoningResult]] = []
        self.order = order

    async def dispatch(
        self, *, action: str, tier: str, context: Any, result: ReasoningResult
    ) -> Any:
        self.calls.append((action, tier, result))
        if self.order is not None:
            self.order.append(f"dispatch:{action}")
        return SimpleNamespace(executed=True, action_taken="executed")


class Log:
    """The reasoning log the elevator writes to."""

    def __init__(self) -> None:
        self.results: list[ReasoningResult] = []

    async def log_reasoning(
        self, *, result: ReasoningResult, trigger_name: str, device_id: str
    ) -> None:
        self.results.append(result)


@dataclass
class Skill:
    name: str = "corpus-skill"
    triggers: list[dict[str, Any]] = field(default_factory=list)
    actions: dict[str, Any] = field(default_factory=dict)
    prompts: dict[str, str] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)
    hooks: Any = None

    def get_default_actions(self, _sensor_type: str) -> list[str]:
        return []

    def get_default_actions_for_trigger(self, trigger_name: str) -> list[str]:
        return list(self.actions.get("defaults", {}).get(trigger_name, []))


def _ms() -> int:
    return int(time.time() * 1000)


def _event(value: float = 5.0) -> OriEvent:
    reading = SensorReading(
        sensor_id="soil-1",
        sensor_type="soil_moisture",
        value=value,
        unit="percent",
        timestamp=_ms(),
        quality=1.0,
    )
    return OriEvent.from_reading(reading, "dev-01")


def _posture(reachable: bool) -> CapabilityPosture:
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


def _skill(
    trigger: dict[str, Any] | None, escalate_to: Any = None, **extra: Any
) -> Skill:
    """A skill whose one trigger is the corpus trigger, matching value > 3."""
    available = [{"name": "log_to_dashboard", "tier": "A"}]
    triggers: list[dict[str, Any]] = []
    defaults: dict[str, list[str]] = {}
    if trigger is not None:
        declared = {
            "name": trigger["name"],
            "condition": "value > 3.0",
            "action_tier": trigger["action_tier"],
            "bypass_llm": trigger["action_tier"] == "D",
            "cooldown_seconds": 0,
        }
        for key in (
            "reasoning_policy",
            "requires_approval",
            "safe_default_action",
            "approval_timeout_seconds",
        ):
            if key in trigger:
                declared[key] = trigger[key]
        if escalate_to is not None:
            declared["escalate_to"] = escalate_to
        triggers.append(declared)
        defaults[trigger["name"]] = list(trigger["default_actions"])
        for action in trigger["default_actions"]:
            tier = "A" if action == "log_to_dashboard" else trigger["action_tier"]
            if all(entry["name"] != action for entry in available):
                available.append({"name": action, "tier": tier})
    return Skill(
        triggers=triggers,
        actions={"available": available, "defaults": defaults},
        **extra,
    )


def _elevator(
    deployment: dict[str, bool],
    *,
    local: Model | None = None,
    gateway: Model | None = None,
) -> tuple[IntelligenceElevator, Model | None, Model | None]:
    local = (local or Model()) if deployment["local_enabled"] else None
    gateway = (gateway or Model()) if deployment["gateway_enabled"] else None
    elevator = IntelligenceElevator(local_llm=local, gateway_reasoner=gateway)
    elevator.update_capability_posture(_posture(deployment["gateway_reachable"]))
    return elevator, local, gateway


def _reply(response: dict[str, Any] | None) -> ModelReply:
    response = response or {"text": "model text"}
    return ModelReply(
        text=response["text"],
        model="fake",
        reported_action=response.get("reported_action"),
        reported_action_tier=response.get("reported_action_tier"),
        reported_confidence=response.get("reported_confidence"),
    )


def _carries_none_of_the_removed_members(result: ReasoningResult) -> None:
    names = {f.name for f in fields(result)}
    for member in ABSENT:
        assert member not in names
        assert not hasattr(result, member), f"the result carries {member}"


# ─── selection ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", _family("selection"), ids=_ids)
async def test_selection(case: dict[str, Any]) -> None:
    """The tier selected exists and is never above the trigger's request."""
    inputs, expected = case["inputs"], case["expected"]
    deployment = inputs["deployment"]
    existing = existing_tiers(**deployment)
    requested = requested_tier(inputs["escalate_to"])
    assert list(existing) == expected["existing_tiers"]
    assert requested == expected["requested_tier"]
    assert list(permitted_tiers(existing, requested)) == expected["permitted_tiers"]

    elevator, _, _ = _elevator(deployment)
    trigger = {"name": "t", "action_tier": "A", "default_actions": ["log_to_dashboard"]}
    skill = _skill(trigger, inputs["escalate_to"])
    selected = await elevator.select_tier(_event(), skill, None)
    assert selected in expected["permitted_tiers"]
    assert selected not in expected["forbidden_tiers"]


async def test_unmatched_call_requests_what_an_omitted_escalate_to_does() -> None:
    elevator, _, _ = _elevator(
        {"local_enabled": True, "gateway_enabled": True, "gateway_reachable": True}
    )
    selected = await elevator.select_tier(_event(), _skill(None), None)
    assert selected == "local_slm"


@pytest.mark.parametrize("escalate_to", ["GATEWAY ", "cloud", "gateway_llm", 7, "D"])
async def test_an_unknown_request_selects_no_model(escalate_to: Any) -> None:
    """A request outside the three tiers asks nothing above the rule.

    The loader refuses such a value; this layer holds without it.
    """
    elevator, _, _ = _elevator(
        {"local_enabled": True, "gateway_enabled": True, "gateway_reachable": True}
    )
    trigger = {"name": "t", "action_tier": "A", "default_actions": ["log_to_dashboard"]}
    selected = await elevator.select_tier(_event(), _skill(trigger, escalate_to), None)
    expected = "gateway" if escalate_to == "GATEWAY " else "rule"
    assert selected == expected


async def test_rule_only_deployment_never_calls_a_model_a_trigger_requests() -> None:
    """A trigger requesting the gateway on a rule-only deployment gets the rule."""
    gateway = Model()
    elevator = IntelligenceElevator(gateway_reasoner=None, local_llm=None)
    trigger = {"name": "t", "action_tier": "A", "default_actions": ["log_to_dashboard"]}
    result = await elevator.reason(_event(), _skill(trigger, "gateway"), None)
    assert gateway.prompts == []
    assert result.tier == "rule"
    assert result.reasoning_source == "rule"


# ─── fallback ────────────────────────────────────────────────────────────────


def _failing(selected: str, deployment: dict[str, bool]) -> tuple[Model, Model]:
    local = Model(fail=RuntimeError("local down") if selected == "local_slm" else None)
    gateway = Model(fail=GatewayReasoningError("gateway unreachable"))
    return local, gateway


def _expected_source(case: dict[str, Any], runtime_answer: str | None) -> set[str]:
    """What the runtime's result may say it came from after the selected tier failed.

    The corpus's own answer, or any lower tier that exists, or none: falling
    back is permitted, never required.
    """
    inputs = case["inputs"]
    existing = existing_tiers(**inputs["deployment"])
    allowed = {SOURCE_OF[t] for t in lower_tiers(existing, inputs["selected_tier"])}
    allowed.add("unavailable")
    assert (
        reasoning_source(inputs["answered_by"]) == case["expected"]["reasoning_source"]
    )
    if runtime_answer == inputs["answered_by"]:
        return {case["expected"]["reasoning_source"]}
    return allowed


@pytest.mark.parametrize("case", _family("fallback"), ids=_ids)
async def test_fallback(case: dict[str, Any]) -> None:
    inputs, expected = case["inputs"], case["expected"]
    workflow = inputs["workflow"]
    deployment = inputs["deployment"]
    if workflow == "tier_d":
        await _tier_d_case(deployment, expected)
        return

    trigger = inputs["trigger"]
    order: list[str] = []
    local, gateway = _failing(inputs["selected_tier"], deployment)
    local.order = gateway.order = order
    elevator, _, _ = _elevator(deployment, local=local, gateway=gateway)
    skill = _skill(trigger, inputs["escalate_to"])
    dispatcher, log = Dispatcher(order), Log()

    selected = await elevator.select_tier(_event(), skill, None)
    assert selected == inputs["selected_tier"]
    await elevator.reason_and_dispatch(_event(), skill, log, dispatcher)

    tier = expected["action_tier"]
    dispatched = {(action, t) for action, t, _ in dispatcher.calls}
    want = {
        (action, "A" if action == "log_to_dashboard" else tier)
        for action in expected["actions"]
    }
    assert dispatched == want
    # A selected gateway that fails is answered by the local tier below it.
    runtime_answer = "local_slm" if inputs["selected_tier"] == "gateway" else None
    (logged,) = log.results
    assert logged.reasoning_source in _expected_source(case, runtime_answer)
    if workflow == "tier_a":
        allowed = {SOURCE_OF[t] for t in expected["fallback_permitted_tiers"]}
        assert logged.reasoning_source in allowed | {"unavailable"}
    if workflow == "tier_b_post_action":
        # The action ran before any model was asked.
        assert order[0].startswith("dispatch:")
        assert expected["dispatch_waits_for_reasoning"] is False


async def _tier_d_case(deployment: dict[str, bool], expected: dict[str, Any]) -> None:
    local, gateway = Model(), Model()
    elevator, _, _ = _elevator(deployment, local=local, gateway=gateway)
    trigger = {
        "name": "trip",
        "action_tier": "D",
        "default_actions": ["log_to_dashboard"],
    }
    skill = _skill(trigger, "gateway")
    assert await elevator.select_tier(_event(), skill, None) == "rule"
    result = await elevator.reason(_event(), skill, None)
    assert local.prompts == [] and gateway.prompts == []
    assert expected["model_consulted_before_decision"] is False
    assert result.reasoning_source == "rule"
    assert expected["reasoning_source"] in (None, "rule")


# ─── reasoning_source ────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", _family("reasoning_source"), ids=_ids)
async def test_reasoning_source(case: dict[str, Any]) -> None:
    inputs, expected = case["inputs"], case["expected"]
    assert reasoning_source(inputs["answered_by"]) == expected["reasoning_source"]

    selected, failed = inputs["selected_tier"], inputs["selected_tier_failed"]
    has_local = inputs["answered_by"] == "local_slm" or selected == "local_slm"
    deployment = {
        "local_enabled": has_local,
        "gateway_enabled": selected == "gateway",
        "gateway_reachable": selected == "gateway",
    }
    local = Model(
        fail=RuntimeError("down") if failed and selected == "local_slm" else None
    )
    gateway = Model(
        fail=GatewayReasoningError("unauthenticated response") if failed else None
    )
    elevator, _, _ = _elevator(deployment, local=local, gateway=gateway)
    trigger = {"name": "t", "action_tier": "A", "default_actions": ["log_to_dashboard"]}
    result = await elevator.reason(_event(), _skill(trigger, selected), None)
    if inputs["answered_by"] == "rule" and failed:
        # Falling back to the rule's text is permitted; this runtime reports none.
        assert result.reasoning_source in ("rule", "unavailable")
    else:
        assert result.reasoning_source == expected["reasoning_source"]


# ─── matched_action and normalisation ────────────────────────────────────────


async def _matched_run(
    trigger: dict[str, Any],
    answered_by: str,
    response: dict[str, Any],
    hooks: Any = None,
) -> tuple[Dispatcher, Log, Skill]:
    deployment = {
        "local_enabled": True,
        "gateway_enabled": answered_by == "gateway",
        "gateway_reachable": answered_by == "gateway",
    }
    local = Model(_reply(response))
    gateway = Model(_reply(response))
    elevator, _, _ = _elevator(deployment, local=local, gateway=gateway)
    skill = _skill(trigger, answered_by, hooks=hooks)
    dispatcher, log = Dispatcher(), Log()
    await elevator.reason_and_dispatch(_event(), skill, log, dispatcher)
    return dispatcher, log, skill


def _no_reported_value_reached(
    response: dict[str, Any],
    dispatcher: Dispatcher,
    log: Log,
    caplog: pytest.LogCaptureFixture,
    declared: set[str],
) -> None:
    for result in [*log.results, *(r for _, _, r in dispatcher.calls)]:
        _carries_none_of_the_removed_members(result)
    reported = response.get("reported_action")
    if reported and reported not in declared:
        assert reported not in {action for action, _, _ in dispatcher.calls}
        assert reported not in caplog.text
    confidence = response.get("reported_confidence")
    if confidence is not None:
        assert repr(confidence) not in caplog.text


@pytest.mark.parametrize("case", _family("matched_action"), ids=_ids)
async def test_matched_action(case: dict[str, Any], caplog: Any) -> None:
    """A matched trigger acts on its declared defaults at its own tier."""
    caplog.set_level("DEBUG")
    inputs, expected = case["inputs"], case["expected"]
    dispatcher, log, _ = await _matched_run(
        inputs["trigger"], inputs["answered_by"], inputs["model_response"]
    )
    tier = expected["action_tier"]
    assert {(a, t) for a, t, _ in dispatcher.calls} == {
        (a, "A" if a == "log_to_dashboard" else tier) for a in expected["actions"]
    }
    _no_reported_value_reached(
        inputs["model_response"], dispatcher, log, caplog, set(expected["actions"])
    )


class _Hooks:
    """A post_reasoning hook returning the corpus's output, recording its input."""

    def __init__(self, output: Any) -> None:
        self.output = output
        self.seen: list[Any] = []

    def post_reasoning(self, result: Any, _ctx: Any) -> Any:
        self.seen.append(result)
        return dict(self.output)


@pytest.mark.parametrize("case", _family("normalisation"), ids=_ids)
async def test_normalisation(case: dict[str, Any], caplog: Any) -> None:
    caplog.set_level("DEBUG")
    inputs, expected = case["inputs"], case["expected"]
    response = inputs["model_response"]
    want = expected["reasoning_result"]
    hooks = _Hooks(inputs["hook_output"]) if inputs["hook_output"] else None
    if inputs["matched"]:
        dispatcher, log, _ = await _matched_run(
            inputs["trigger"], inputs["answered_by"], response, hooks
        )
        tier = expected["action_tier"]
        assert {(a, t) for a, t, _ in dispatcher.calls} == {
            (a, "A" if a == "log_to_dashboard" else tier) for a in expected["actions"]
        }
        declared = set(expected["actions"])
    else:
        dispatcher, log = await _unmatched_run(
            inputs["skill_available_actions"], inputs["answered_by"], response
        )
        assert [(a, t) for a, t, _ in dispatcher.calls] == []
        declared = set()
    (logged,) = log.results
    assert logged.reasoning_source == want["reasoning_source"]
    assert logged.text == want["text"]
    _no_reported_value_reached(response, dispatcher, log, caplog, declared)
    for seen in hooks.seen if hooks else []:
        _carries_none_of_the_removed_members(seen)


async def test_a_hook_that_sets_members_on_its_copy_changes_nothing_else() -> None:
    """A hook mutating the copy it is given cannot add an action or a tier."""

    class Mutating:
        @staticmethod
        def post_reasoning(result: Any, _ctx: Any) -> None:
            result.text = "hook text"
            result.tier = "gateway"
            result.reasoning_source = "rule"

    trigger = {"name": "t", "action_tier": "C", "default_actions": ["open_valve"]}
    dispatcher, log, _ = await _matched_run(
        trigger, "local_slm", {"text": "model"}, Mutating()
    )
    (logged,) = log.results
    assert logged.text == "hook text"
    assert (logged.tier, logged.reasoning_source) == ("local_slm", "local_model")
    assert [(a, t) for a, t, _ in dispatcher.calls] == [("open_valve", "C")]


# ─── unmatched_advisory ──────────────────────────────────────────────────────


async def _unmatched_run(
    available: list[dict[str, str]], answered_by: str, response: dict[str, Any]
) -> tuple[Dispatcher, Log]:
    deployment = {
        "local_enabled": True,
        "gateway_enabled": answered_by == "gateway",
        "gateway_reachable": answered_by == "gateway",
    }
    elevator, _, _ = _elevator(
        deployment, local=Model(_reply(response)), gateway=Model(_reply(response))
    )
    if answered_by == "gateway":
        # An unmatched call requests the local tier, so this runtime never
        # selects the gateway for one; the case drives receipt as if it had.
        elevator._select_tier_from_rule_result = AsyncMock(  # type: ignore[method-assign]
            return_value="gateway"
        )
    skill = Skill(actions={"available": list(available), "defaults": {}})
    dispatcher, log = Dispatcher(), Log()
    await elevator.reason_and_dispatch(_event(), skill, log, dispatcher)
    return dispatcher, log


@pytest.mark.parametrize("case", _family("unmatched_advisory"), ids=_ids)
async def test_unmatched_advisory(case: dict[str, Any], caplog: Any) -> None:
    caplog.set_level("DEBUG")
    inputs, expected = case["inputs"], case["expected"]
    response = inputs["model_response"]
    dispatcher, log = await _unmatched_run(
        inputs["skill_available_actions"], inputs["answered_by"], response
    )
    acted = [{"action": a, "tier": t} for a, t, _ in dispatcher.calls]
    # Acting on a may_act_on action is permitted; this runtime does.
    assert acted == expected["may_act_on"]
    assert not any(t in ("B", "C", "D") for _, t, _ in dispatcher.calls)
    assert expected["approval_requested"] is False
    for name in expected["not_acted_on"]:
        assert name not in {a for a, _, _ in dispatcher.calls}
    (logged,) = log.results
    _carries_none_of_the_removed_members(logged)
    declared = {entry["action"] for entry in expected["may_act_on"]}
    _no_reported_value_reached(response, dispatcher, log, caplog, declared)


async def test_an_unmatched_report_declared_a_but_registered_higher_is_not_acted_on() -> (
    None
):
    """A package declaring a Tier B registry action at Tier A gains nothing.

    The loader refuses such a declaration; this layer holds without it.
    """
    response = {"text": "Stop it.", "reported_action": "terminate_process"}
    available = [{"name": "terminate_process", "tier": "A"}]
    dispatcher, _ = await _unmatched_run(available, "local_slm", response)
    assert dispatcher.calls == []


async def test_an_unmatched_report_declared_above_a_is_not_acted_on_unregistered() -> (
    None
):
    """An action the registry does not hold, declared at Tier B, is not acted on:
    the declared tier decides, not only the registry floor."""
    response = {"text": "Notify.", "reported_action": "custom_notice"}
    available = [{"name": "custom_notice", "tier": "B"}]
    dispatcher, _ = await _unmatched_run(available, "local_slm", response)
    assert dispatcher.calls == []


async def test_a_matched_call_returns_no_advisory_action() -> None:
    """The advisory is for unmatched calls only, decided where reasoning ends,
    not only where actions are chosen."""
    response = {"text": "Notify.", "reported_action": "alert_whatsapp"}
    elevator, _, _ = _elevator(
        {"local_enabled": True, "gateway_enabled": False, "gateway_reachable": False},
        local=Model(_reply(response)),
    )
    trigger = {"name": "t", "action_tier": "C", "default_actions": ["open_valve"]}
    skill = _skill(trigger, "local_slm")
    skill.actions["available"].append({"name": "alert_whatsapp", "tier": "A"})
    _, rule_result, advisory = await elevator._reason_with_rule_result(
        _event(), skill, None
    )
    assert rule_result.matched
    assert advisory is None


async def test_an_unmatched_gateway_answer_is_held_at_receipt() -> None:
    """The gateway's reported action and tier, received, reach no dispatch."""
    response = {
        "text": "Open it.",
        "reported_action": "open_valve",
        "reported_action_tier": "C",
        "reported_confidence": 0.99,
    }
    gateway = Model(_reply(response))
    elevator = IntelligenceElevator(gateway_reasoner=gateway)
    elevator.update_capability_posture(_posture(True))
    available = [{"name": "open_valve", "tier": "C"}]
    skill = Skill(actions={"available": available, "defaults": {}})
    receipt = await elevator._gateway_receipt(
        _event(),
        skill,
        None,
        SimpleNamespace(matched=False, rule_name="", action_tier="A"),
        None,
    )
    assert receipt is not None
    _carries_none_of_the_removed_members(receipt.result)
    assert receipt.result.reasoning_source == "gateway_model"


# ─── approval_plan and timeout_clamp ─────────────────────────────────────────


@pytest.mark.parametrize("case", _family("timeout_clamp"), ids=_ids)
def test_timeout_clamp(case: dict[str, Any]) -> None:
    inputs, expected = case["inputs"], case["expected"]
    bounds = inputs["release_bounds"]
    effective = effective_approval_timeout(
        inputs["approval_timeout_seconds"],
        minimum=bounds["min_seconds"],
        maximum=bounds["max_seconds"],
    )
    assert effective == expected["effective_timeout_seconds"]
    assert (
        inputs["approval_timeout_seconds"]
        == expected["recorded_requested_timeout_seconds"]
    )


def test_release_bounds_are_positive_and_end_at_the_proposal_lifetime() -> None:
    assert MIN_APPROVAL_TIMEOUT_S > 0
    assert effective_approval_timeout(10**9) == MAX_PROPOSAL_LIFETIME_S
    assert effective_approval_timeout(0) == MIN_APPROVAL_TIMEOUT_S
    assert effective_approval_timeout(-5) == MIN_APPROVAL_TIMEOUT_S


async def _approval_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    trigger: dict[str, Any],
    response: dict[str, Any],
    hook_output: Any = None,
    *,
    local_fails: bool = False,
) -> tuple[list[dict[str, Any]], list[str], list[int]]:
    install(monkeypatch)
    stand_in = dict(trigger)
    stand_in["default_actions"] = [HOST_STAND_IN[a] for a in trigger["default_actions"]]
    store = StateStore(db_path=str(tmp_path / "plan.db"))
    await store.open()
    try:
        sent: list[str] = []
        waits: list[int] = []

        async def send(*args: Any, **kwargs: Any) -> bool:
            sent.append(" ".join(str(a) for a in [*args, *kwargs.values()]))
            return True

        async def listen(**kwargs: Any) -> None:
            waits.append(int(kwargs["timeout_seconds"]))
            return None

        sender = AsyncMock()
        sender.send = AsyncMock(side_effect=send)
        # A Tier C ask goes out on its own channel alone (`submit_ask`).
        sender.send_exact = AsyncMock(side_effect=send)
        sender.listen_for_response = AsyncMock(side_effect=listen)
        dispatcher = ActionDispatcher(
            state_store=store,
            alert_sender=sender,
            config={"operator_contact": "+2348012345678", "relay_enabled": True},
        )
        local = Model(
            _reply(response), fail=RuntimeError("down") if local_fails else None
        )
        elevator = IntelligenceElevator(local_llm=local)
        skill = _skill(
            stand_in, "local_slm", hooks=_Hooks(hook_output) if hook_output else None
        )
        event = _event()
        event.context = {"__handler_trigger_name": trigger["name"]}
        ids = iter(["AAAA1111", "BBBB2222", "CCCC3333"])
        with patch(
            "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
            side_effect=lambda: next(ids),
        ):
            await elevator.reason_and_dispatch(event, skill, store, dispatcher)
            await drained(dispatcher)
        rows = await store.get_tier_c_decision_log()
        return rows, sent, waits
    finally:
        await store.close()


@pytest.mark.parametrize("case", _family("approval_plan"), ids=_ids)
async def test_approval_plan(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One proposal per default action, planned from the trigger, rendered from
    the plan, its model text labelled and no confidence anywhere."""
    inputs, expected = case["inputs"], case["expected"]
    trigger = inputs["trigger"]
    rows, sent, waits = await _approval_run(
        tmp_path, monkeypatch, trigger, inputs["model_response"], inputs["hook_output"]
    )
    requested = trigger["approval_timeout_seconds"]
    assert requested == expected["requested_timeout_seconds"]
    # The corpus's minimum is illustrative; the release's own bounds apply.
    effective = effective_approval_timeout(requested)
    corpus_effective = effective_approval_timeout(
        requested,
        minimum=inputs["release_bounds"]["min_seconds"],
        maximum=inputs["release_bounds"]["max_seconds"],
    )
    proposals = {p["plan"]["action"]: p for p in expected["proposals"]}
    assert {p["plan"]["effective_timeout_seconds"] for p in proposals.values()} == {
        corpus_effective
    }
    by_action = {row["proposed_action"]: row for row in rows}
    assert set(by_action) == {HOST_STAND_IN[a] for a in proposals}
    assert len(rows) == len(proposals)
    for action, proposal in proposals.items():
        row = by_action[HOST_STAND_IN[action]]
        assert proposal["plan"]["safe_default"] == trigger["safe_default_action"]
        assert row["approval_timeout_seconds"] == effective
        assert row["requested_approval_timeout_seconds"] == requested
        for member in proposal["tier_c_decision_log_row"]["members_absent"]:
            assert member not in row
    assert waits and set(waits) == {effective}
    asks = [m for m in sent if "Ori asks to" in m]
    assert len(asks) == len(proposals)
    for ask in asks:
        assert "(local model output)" in ask
        assert "onfidence" not in ask and "ONFIDENCE" not in ask
        reported = inputs["model_response"].get("reported_confidence")
        if reported is not None:
            assert str(reported) not in ask


async def test_the_plan_takes_the_triggers_own_safe_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trigger = {
        "name": "open_irrigation",
        "action_tier": "C",
        "default_actions": ["open_valve"],
        "safe_default_action": "alert_sms",
        "approval_timeout_seconds": 60,
    }
    rows, _, _ = await _approval_run(tmp_path, monkeypatch, trigger, {"text": "Dry."})
    (row,) = rows
    assert row["safe_default_action"] == "alert_sms"


async def test_tier_c_with_model_failure_still_asks_with_the_trigger_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed model changes only the explanation: the proposal still goes out,
    unlabelled, for the declared action and the declared timeout."""
    trigger = {
        "name": "open_irrigation",
        "action_tier": "C",
        "default_actions": ["open_valve"],
        "safe_default_action": "log_to_dashboard",
        "approval_timeout_seconds": 120,
    }
    rows, sent, waits = await _approval_run(
        tmp_path, monkeypatch, trigger, {"text": "x"}, local_fails=True
    )
    (row,) = rows
    assert row["proposed_action"] == "terminate_process"
    assert row["approval_timeout_seconds"] == 120
    assert waits == [120]
    (ask,) = [m for m in sent if "Ori asks to" in m]
    assert "model output" not in ask


# ─── gateway_egress ──────────────────────────────────────────────────────────


class _PreHooks:
    def __init__(self, content: dict[str, str] | None) -> None:
        self.content = content

    def pre_trigger_eval(self, ctx: Any) -> None:
        if self.content:
            ctx.derived[self.content["derived_key"]] = "HOOK-" + self.content["value"]


@pytest.mark.parametrize("case", _family("gateway_egress"), ids=_ids)
async def test_gateway_egress(case: dict[str, Any]) -> None:
    inputs, expected = case["inputs"], case["expected"]
    template = inputs["package_prompt_template"]
    selected = inputs["selected_tier"]
    deployment = {
        "local_enabled": True,
        "gateway_enabled": selected == "gateway",
        "gateway_reachable": selected == "gateway",
    }
    local, gateway = Model(), Model()
    elevator, _, _ = _elevator(deployment, local=local, gateway=gateway)
    trigger = {
        "name": "advise",
        "action_tier": "A",
        "default_actions": ["log_to_dashboard"],
    }
    marked = f"PACKAGE-TEMPLATE {template}" if template else None
    skill = _skill(
        trigger,
        selected,
        # Keyed by trigger and by sensor type: no lookup path may reach it.
        prompts={"advise": marked, "soil_moisture": marked} if marked else {},
        hooks=_PreHooks(inputs["hook_supplied_content"]),
    )
    await elevator.reason(_event(), skill, None)
    if not expected["leaves_device"]:
        assert gateway.prompts == []
        (prompt,) = local.prompts
        assert ("PACKAGE-TEMPLATE" in prompt) is expected["package_template_permitted"]
        return
    (prompt,) = gateway.prompts
    assert local.prompts == []
    assert "PACKAGE-TEMPLATE" not in prompt
    assert "HOOK-" not in prompt
    assert expected["carries_runtime_context"] is True
    # The gateway adds no rules of its own, so the runtime's travel with it.
    assert prompt.startswith(f"{OUTPUT_CONTRACT}\n\nSensor: soil-1 (soil_moisture)")
    assert "Value: 5.0 percent" in prompt
