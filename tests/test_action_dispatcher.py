# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import base64
import contextlib
import dataclasses
import itertools
import json
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, cast
from unittest.mock import AsyncMock, patch

import pytest

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.network.events import (
    ActionResult,
    ActionTier,
    OriEvent,
    ReasoningResult,
    SensorReading,
)
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_dispatcher._core import DispatcherCore
from ori.reasoning.action_dispatcher._dispatcher import _PROPOSAL_ID_ALPHABET
from ori.reasoning.action_taken import NO_EXECUTOR
from ori.reasoning.action_targets import on_target
from ori.reasoning.approval_replies import classify_approval_response
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.elevator import SkillContext
from ori.security.approvers.forms import PhoneIngress
from ori.security.offline_tokens import TokenVerificationResult
from ori.state.store import StateStore
from tests.host_tier_c_approver import APPROVER, install
from tests.targets import FixedTarget
from tests.targets import TargetedDispatcher as ActionDispatcher
from tests.waiting import drained, settle, wait_until


@pytest.fixture(autouse=True)
def _enrolled_host_approver(monkeypatch: pytest.MonkeyPatch) -> None:
    """Host-state Tier C replies here come from an enrolled SMS approver."""
    install(monkeypatch)


# ─── Helpers ──────────────────────────────────────────────────────────────────


def _phone_reply(d: DispatcherCore, reply: object) -> AsyncMock:
    """A listener answering *reply* for the ask it is asked about.

    A phone reply decides only when it names the ask's reply code
    (tier-c-approval/v2), which the dispatcher draws per ask. ``{code}`` in a
    text reply, or in an inbound reply's body, stands for that code.
    """

    async def listen(**kwargs: object) -> object:
        code = d._reply_codes.held(str(kwargs["proposal_id"]))
        if isinstance(reply, str):
            return reply.replace("{code}", code)
        if isinstance(reply, InboundApprovalResponse):
            return dataclasses.replace(reply, body=reply.body.replace("{code}", code))
        return reply

    return AsyncMock(side_effect=listen)


def _ms() -> int:
    return int(time.time() * 1000)


def _reading(value: float = 5.0) -> SensorReading:
    return SensorReading(
        sensor_id="load-current",
        sensor_type="current_clamp",
        value=value,
        unit="ampere",
        timestamp=_ms(),
        quality=1.0,
    )


def _event() -> OriEvent:
    return OriEvent.from_reading(_reading(), "dev-01")


@dataclass
class FakeSkill:
    # These tests exercise dispatcher mechanics for skills the loader has
    # already accepted, so the double stands in for a packaged skill and
    # declares the provenance explicitly. Tier D authority is *not* a default
    # in production: `Skill.first_party` defaults to False, and the untrusted
    # case is covered in test_skill_authority_boundary.py.
    name: str = "test-skill"
    config: dict = field(default_factory=dict)
    triggers: list = field(default_factory=list)
    actions: dict = field(default_factory=dict)
    first_party: bool = True


def _context(
    skill_config: dict | None = None,
    actions: dict | None = None,
    triggers: list | None = None,
    trigger_name: str = "",
    state_store: object = None,
) -> SkillContext:
    skill = FakeSkill(
        config=skill_config or {},
        actions=actions or {},
        triggers=triggers or [],
    )
    return SkillContext(
        skill=skill,
        event=_event(),
        state_store=state_store,
        trigger_name=trigger_name,
    )


def _result(
    text: str = "Load is 40% above baseline.",
    source: str = "local_model",
) -> ReasoningResult:
    return ReasoningResult(
        text=text,
        tier="local_slm",
        reasoning_source=source,
        model="qwen.gguf",
        tokens_used=20,
        latency_ms=500,
    )


def _mock_store() -> AsyncMock:
    store = AsyncMock()
    store.log_action = AsyncMock(return_value=None)
    store.log_action_for_event = AsyncMock(return_value=None)
    store.log_tier_c_decision = AsyncMock(return_value=None)
    return store


def _structured_remote_command_text(command_id: str = "local-command") -> str:
    return json.dumps(
        {
            "command_id": command_id,
            "device_id": "dev-01",
            "issued_at_ms": 1_000,
            "command": "UPDATE_CONFIG",
            "args": {"threshold": 42},
        }
    )


# ─── classify_approval_response ───────────────────────────────────────────────


class TestParseApprovalResponse:
    def test_yes_returns_true(self):
        assert classify_approval_response("YES") == "approve"

    def test_bare_yes_invalid_when_scoped_required(self):
        assert (
            classify_approval_response(
                "YES", proposal_id="AB12CD34", require_scoped=True
            )
            == "invalid"
        )

    async def test_string_false_scoped_reply_config_never_allows_a_bare_phone_yes(self):
        d = ActionDispatcher(config={"approval_require_scoped_replies": "false"})
        exec_mock = AsyncMock()
        d.register_executor("terminate_process", exec_mock)

        with patch.object(d, "_listen_for_response", new=AsyncMock(return_value="YES")):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                approval_timeout_seconds=1,
            )

        assert result.approved is False
        exec_mock.assert_not_awaited()

    def test_scoped_yes_matching_proposal_returns_true(self):
        assert (
            classify_approval_response("YES-AB12CD34", proposal_id="AB12CD34")
            == "approve"
        )

    def test_scoped_yes_wrong_proposal_returns_false(self):
        assert (
            classify_approval_response("YES-WRONG999", proposal_id="AB12CD34")
            == "invalid"
        )

    def test_no_returns_false(self):
        assert classify_approval_response("NO") == "reject"

    @pytest.mark.parametrize(
        "word",
        [
            "Y",
            "N",
            "ok",
            "go",
            "approve",
            "confirm",
            "cancel",
            "stop",
            "reject",
            "deny",
        ],
    )
    @pytest.mark.parametrize("require_scoped", [False, True])
    def test_a_synonym_of_yes_or_no_decides_nothing(
        self, word: str, require_scoped: bool
    ):
        for reply in (word, f"{word}-AB12CD34"):
            assert (
                classify_approval_response(
                    reply, proposal_id="AB12CD34", require_scoped=require_scoped
                )
                == "invalid"
            )

    @pytest.mark.parametrize(
        "reply",
        [
            "YES-AB-12-CD-34",
            ".YES-AB12CD34",
            "YES-.AB12CD34",
            "YES-AB12CD34!",
            "YES-AB12CD34.ok",
            "YES -AB12CD34",
            "YES-AB12CD34 ok",
            "YES-",
        ],
    )
    def test_the_proposal_id_is_matched_as_given(self, reply: str):
        assert (
            classify_approval_response(
                reply, proposal_id="AB12CD34", require_scoped=True
            )
            == "invalid"
        )

    @pytest.mark.parametrize(
        ("reply", "kind"),
        [
            ("YES-AB12CD34.", "approve"),
            ("no-ab12cd34. ", "reject"),
            ("YES-AB12CD34 ..", "approve"),
        ],
    )
    def test_a_trailing_period_a_keyboard_adds_is_trimmed(self, reply: str, kind: str):
        assert (
            classify_approval_response(
                reply, proposal_id="AB12CD34", require_scoped=True
            )
            == kind
        )
        assert "." not in _PROPOSAL_ID_ALPHABET

    def test_a_trailing_period_never_makes_a_bare_reply_scoped(self):
        assert classify_approval_response("YES.") == "approve"
        assert (
            classify_approval_response(
                "YES.", proposal_id="AB12CD34", require_scoped=True
            )
            == "invalid"
        )

    def test_the_proposal_id_ignores_ascii_case(self):
        assert (
            classify_approval_response(
                "no-ab12cd34", proposal_id="AB12CD34", require_scoped=True
            )
            == "reject"
        )

    def test_none_returns_false(self):
        assert classify_approval_response(None) == "invalid"

    def test_gibberish_returns_false(self):
        assert classify_approval_response("maybe") == "invalid"

    def test_case_insensitive(self):
        assert classify_approval_response("Yes") == "approve"
        assert classify_approval_response("YES") == "approve"
        assert classify_approval_response("yes") == "approve"

    def test_strips_whitespace(self):
        assert classify_approval_response("  yes  ") == "approve"


# ─── Tier A — executes immediately ────────────────────────────────────────────


class TestTierA:
    async def test_executes_immediately(self):
        d = ActionDispatcher()
        d.register_executor("alert_whatsapp", AsyncMock(return_value=True))
        result = await d.dispatch(
            "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert result.executed is True
        assert result.action_taken == "alert_whatsapp"

    async def test_approved_is_none(self):
        d = ActionDispatcher()
        result = await d.dispatch(
            "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert result.approved is None

    async def test_action_name_in_result(self):
        d = ActionDispatcher()
        result = await d.dispatch(
            "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert result.action_name == "alert_whatsapp"

    async def test_tier_in_result(self):
        d = ActionDispatcher()
        result = await d.dispatch(
            "alert_sms", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert result.tier == ActionTier.INFORMATIONAL

    async def test_registered_executor_called(self):
        mock_exec = AsyncMock()
        d = ActionDispatcher()
        d.register_executor("alert_whatsapp", mock_exec)
        ctx = _context()
        await d.dispatch("alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result())
        mock_exec.assert_awaited_once_with("alert_whatsapp", ctx)

    async def test_no_executor_reports_that_nothing_executed(self):
        """A missing executor is a non-execution, and says which kind it is."""
        d = ActionDispatcher()
        result = await d.dispatch(
            "unknown_action", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert result.executed is False
        assert result.action_taken == NO_EXECUTOR

    async def test_logged_to_state_store(self):
        store = _mock_store()
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)
        d = ActionDispatcher()
        await d.dispatch("alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result())
        await drained(d)
        store.log_action_for_event.assert_awaited_once()

    async def test_returns_action_result_instance(self):
        d = ActionDispatcher()
        result = await d.dispatch(
            "log_to_dashboard", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert isinstance(result, ActionResult)


# ─── Tier D — executes immediately, safety-critical ──────────────────────────


class TestTierD:
    async def test_executes_immediately(self):
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher()
        d.register_executor("trip_relay", mock_exec)
        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
        )
        assert result.executed is True
        mock_exec.assert_awaited_once()

    async def test_a_failing_clock_never_keeps_the_act_from_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from ori.reasoning.action_dispatcher import _dispatcher as module

        def now_ms() -> int:
            raise RuntimeError("the clock failed")

        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher()
        d.register_executor("trip_relay", mock_exec)
        context = _context()
        monkeypatch.setattr(module, "now_ms", now_ms)
        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, context, _result()
        )
        monkeypatch.undo()

        mock_exec.assert_awaited_once()
        assert result.executed is True
        assert result.timestamp == context.event.timestamp

    async def test_approved_is_none(self):
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher()
        d.register_executor("trip_relay", mock_exec)
        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
        )
        assert result.approved is None

    async def test_tier_d_in_result(self):
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher()
        d.register_executor("trip_relay", mock_exec)
        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
        )
        assert result.tier == ActionTier.SAFETY_CRITICAL

    async def test_registered_executor_called(self):
        mock_exec = AsyncMock()
        d = ActionDispatcher()
        d.register_executor("trip_relay", mock_exec)
        ctx = _context()
        await d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result())
        mock_exec.assert_awaited_once()

    async def test_bypasses_approval_workflow(self):
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher()
        d.register_executor("trip_relay", mock_exec)
        with patch.object(d, "_approval_workflow", new=AsyncMock()) as mock_wf:
            await d.dispatch(
                "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
            )
        mock_wf.assert_not_awaited()

    async def test_missing_non_relay_executor_fails_loudly_and_alerts(self):
        d = ActionDispatcher(config={"operator_contact": "+234000000000"})

        with (
            patch.object(d, "_emergency_sms", new=AsyncMock()) as mock_sms,
            patch("ori.reasoning.action_dispatcher._dispatcher.logger") as mock_logger,
        ):
            result = await d.dispatch(
                "close_gas_valve", ActionTier.SAFETY_CRITICAL, _context(), _result()
            )
            # The notice is sent beside the act, not ahead of the next one.
            await asyncio.gather(*d.get_inflight_tier_d_tasks())

        assert result.executed is False
        assert result.action_taken == NO_EXECUTOR
        critical_messages = [
            str(call.args) for call in mock_logger.critical.call_args_list
        ]
        assert any(
            "Tier D executor is not registered" in msg for msg in critical_messages
        )
        assert any("TIER D ACTION NOT CONFIRMED" in msg for msg in critical_messages)
        mock_sms.assert_awaited_once_with("close_gas_valve", "dev-01")

    async def test_tier_d_tasks_are_tracked_without_task_attribute_hacks(self):
        running_flags: list[bool] = []
        started = asyncio.Event()
        release = asyncio.Event()

        async def _capturing_executor(action, context):
            running_flags.append(
                asyncio.current_task() in d.get_inflight_tier_d_tasks()
            )
            started.set()
            await release.wait()

        d = ActionDispatcher()
        d.register_executor("trip_relay", _capturing_executor)

        dispatch_task = asyncio.create_task(
            d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result())
        )
        await started.wait()
        assert running_flags == [True]
        assert len(d.get_inflight_tier_d_tasks()) == 1

        release.set()
        await dispatch_task
        assert d.get_inflight_tier_d_tasks() == set()

    async def test_executor_failure_logs_critical_and_calls_emergency_sms(self):
        """When a Tier D executor raises, logger.critical fires and
        _emergency_sms is awaited — _emergency_sms is mocked to avoid
        real SMS calls."""

        async def _failing_executor(action, context):
            raise RuntimeError("relay hardware fault")

        d = ActionDispatcher(config={"operator_contact": "+234000000000"})
        d.register_executor("trip_relay", _failing_executor)

        with (
            patch.object(d, "_emergency_sms", new=AsyncMock()) as mock_sms,
            patch("ori.reasoning.action_dispatcher._dispatcher.logger") as mock_logger,
        ):
            result = await d.dispatch(
                "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
            )
            await asyncio.gather(*d.get_inflight_tier_d_tasks())

        assert result.executed is False

        # logger.critical must have been called (at least the TIER D FAILED message)
        critical_messages = [
            str(call.args) for call in mock_logger.critical.call_args_list
        ]
        assert any("TIER D ACTION NOT CONFIRMED" in msg for msg in critical_messages), (
            f"Expected 'TIER D ACTION NOT CONFIRMED' in critical log calls: {critical_messages}"
        )

        # _emergency_sms must have been awaited with the action name and device_id
        mock_sms.assert_awaited_once()
        call_args = mock_sms.call_args
        assert call_args.args[0] == "trip_relay"


# ─── A missing executor is a non-execution at every tier ─────────────────────


class TestMissingExecutorNeverReportsExecution:
    """`executed` must mean an executor ran and reported success.

    Below Tier D it did not. A Tier C action with no executor returned
    `executed=True, approved=True` after the operator approved it, and Tier C is
    on the evidence-signing path, so that row sealed into the chain as a signed
    attestation that a safety circuit had been opened while nothing was driven.
    """

    @pytest.mark.parametrize(
        ("action", "tier"),
        [
            ("alert_whatsapp", ActionTier.INFORMATIONAL),
            ("coap_command", ActionTier.SOFT_PHYSICAL),
            ("terminate_process", ActionTier.HARD_PHYSICAL),
            ("terminate_process", ActionTier.SAFETY_CRITICAL),
        ],
    )
    async def test_no_executor_reports_not_executed(self, action, tier):
        d = ActionDispatcher()
        with patch.object(d, "_listen_for_response", new=_phone_reply(d, "YES-{code}")):
            result = await d.dispatch(
                action,
                tier,
                _context(),
                _result(),
                approval_timeout_seconds=5,
            )

        assert result.executed is False
        assert result.action_taken == NO_EXECUTOR

    async def test_approved_tier_c_without_executor_is_not_recorded_as_taken(self):
        """The case that sealed a false attestation: approval is not execution."""
        d = ActionDispatcher()
        with patch.object(d, "_listen_for_response", new=_phone_reply(d, "YES-{code}")):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                approval_timeout_seconds=5,
            )

        assert result.approved is True
        assert result.executed is False
        assert result.action_taken == NO_EXECUTOR

    async def test_missing_executor_is_distinguishable_from_a_failing_one(self):
        """Different faults, different remedies, so they must not collapse."""
        absent = ActionDispatcher()
        failing = ActionDispatcher()
        failing.register_executor("coap_command", AsyncMock(return_value=False))

        absent_result = await absent.dispatch(
            "coap_command", ActionTier.SOFT_PHYSICAL, _context(), _result()
        )
        failing_result = await failing.dispatch(
            "coap_command", ActionTier.SOFT_PHYSICAL, _context(), _result()
        )

        assert absent_result.executed is False
        assert failing_result.executed is False
        assert absent_result.action_taken == NO_EXECUTOR
        assert failing_result.action_taken == ""

    async def test_a_registered_executor_still_reports_execution(self):
        """The mutation that would make the rest of this class vacuous."""
        d = ActionDispatcher()
        d.register_executor("coap_command", AsyncMock(return_value=True))
        result = await d.dispatch(
            "coap_command", ActionTier.SOFT_PHYSICAL, _context(), _result()
        )

        assert result.executed is True
        assert result.action_taken == "coap_command"


# ─── Tier B — dispatches without approval unless requires_approval is set ────


class TestTierBWithoutApproval:
    async def test_executes_without_approval_by_default(self):
        d = ActionDispatcher()
        d.register_executor("coap_command", AsyncMock(return_value=True))
        ctx = _context(skill_config={})
        result = await d.dispatch(
            "coap_command", ActionTier.SOFT_PHYSICAL, ctx, _result()
        )
        assert result.executed is True
        assert result.approved is None

    async def test_requires_approval_false_executes_immediately(self):
        d = ActionDispatcher()
        ctx = _context(
            triggers=[{"name": "soft", "requires_approval": False}],
            trigger_name="soft",
        )
        result = await d.dispatch(
            "coap_command", ActionTier.SOFT_PHYSICAL, ctx, _result()
        )
        assert result.approved is None

    async def test_executor_called_for_tier_b(self):
        mock_exec = AsyncMock()
        d = ActionDispatcher()
        d.register_executor("coap_command", mock_exec)
        ctx = _context()
        await d.dispatch("coap_command", ActionTier.SOFT_PHYSICAL, ctx, _result())
        mock_exec.assert_awaited_once()


# ─── Tier B with requires_approval=True → approval workflow ──────────────────


class TestTierBWithApproval:
    async def test_a_skill_config_flag_does_not_ask_for_approval(self):
        """skills-package/v3 declares approval on a trigger; config confers none."""
        d = ActionDispatcher()
        ctx = _context(skill_config={"requires_approval": True})
        assert d._tier_b_requires_approval(ctx) is False

    async def test_a_tier_b_action_flagged_only_in_config_executes(self):
        mock_exec = AsyncMock()
        d = ActionDispatcher()
        d.register_executor("coap_command", mock_exec)
        ctx = _context(skill_config={"requires_approval": True})
        with patch.object(d, "_approval_workflow", new=AsyncMock()) as workflow:
            result = await d.dispatch(
                "coap_command", ActionTier.SOFT_PHYSICAL, ctx, _result()
            )
        workflow.assert_not_awaited()
        mock_exec.assert_awaited_once()
        assert result.approved is None

    async def test_calls_approval_workflow_when_configured(self):
        d = ActionDispatcher()
        ctx = _context(
            triggers=[{"name": "soft", "requires_approval": True}],
            trigger_name="soft",
        )

        with patch.object(
            d,
            "_approval_workflow",
            new=AsyncMock(
                return_value=ActionResult(
                    action_name="coap_command",
                    tier=ActionTier.SOFT_PHYSICAL,
                    executed=True,
                    approved=True,
                    action_taken="coap_command",
                    timestamp=_ms(),
                )
            ),
        ) as mock_wf:
            result = await d.dispatch(
                "coap_command",
                ActionTier.SOFT_PHYSICAL,
                ctx,
                _result(),
            )

        mock_wf.assert_awaited_once()
        assert result.approved is True

    async def test_calls_approval_workflow_when_trigger_requires_approval(self):
        d = ActionDispatcher()
        ctx = _context(
            triggers=[
                {
                    "name": "soft_switch",
                    "action_tier": "B",
                    "requires_approval": True,
                }
            ],
            trigger_name="soft_switch",
        )

        with patch.object(
            d,
            "_approval_workflow",
            new=AsyncMock(
                return_value=ActionResult(
                    action_name="coap_command",
                    tier=ActionTier.SOFT_PHYSICAL,
                    executed=True,
                    approved=True,
                    action_taken="coap_command",
                    timestamp=_ms(),
                )
            ),
        ) as mock_wf:
            result = await d.dispatch(
                "coap_command",
                ActionTier.SOFT_PHYSICAL,
                ctx,
                _result(),
            )

        mock_wf.assert_awaited_once()
        assert result.approved is True

    async def test_does_not_call_approval_without_config(self):
        d = ActionDispatcher()
        ctx = _context(skill_config={})

        with patch.object(d, "_approval_workflow", new=AsyncMock()) as mock_wf:
            await d.dispatch("coap_command", ActionTier.SOFT_PHYSICAL, ctx, _result())

        mock_wf.assert_not_awaited()


# ─── Tier C — approval workflow ALWAYS ───────────────────────────────────────


class TestTierC:
    async def test_always_calls_approval_workflow(self):
        d = ActionDispatcher()
        ctx = _context()

        with patch.object(
            d,
            "_approval_workflow",
            new=AsyncMock(
                return_value=ActionResult(
                    action_name="terminate_process",
                    tier=ActionTier.HARD_PHYSICAL,
                    executed=False,
                    approved=False,
                    action_taken="log_to_dashboard",
                    timestamp=_ms(),
                )
            ),
        ) as mock_wf:
            await d.dispatch(
                "terminate_process", ActionTier.HARD_PHYSICAL, ctx, _result()
            )

        mock_wf.assert_awaited_once()

    async def test_tier_c_with_yes_response_executes_action(self):
        d = ActionDispatcher()
        d.register_executor("terminate_process", AsyncMock(return_value=True))
        mock_sender = AsyncMock()
        d._alert_sender = mock_sender
        d._config = {"operator_contact": "+234800000000"}
        ctx = _context()

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=_phone_reply(d, "YES-{code}"),
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )

        assert result.approved is True
        assert result.executed is True
        assert result.action_taken == "terminate_process"

    async def test_tier_c_with_no_response_executes_safe_default(self):
        d = ActionDispatcher()
        ctx = _context()

        with patch.object(d, "_listen_for_response", new=_phone_reply(d, "NO-{code}")):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=10,
            )

        assert result.approved is False
        assert result.operator_response is None
        assert result.action_taken == "log_to_dashboard"

    async def test_tier_c_timeout_executes_safe_default(self):
        d = ActionDispatcher()
        ctx = _context()

        async def slow_listen(**_kwargs: object) -> None:
            await asyncio.sleep(999)
            return None  # pragma: no cover

        with patch.object(d, "_listen_for_response", new=slow_listen):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=0,  # expire immediately
            )

        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"

    async def test_tier_c_uses_provided_approval_timeout(self):
        d = ActionDispatcher()
        ctx = _context()
        captured: dict[str, float] = {}

        async def slow_listen(*args, **kwargs):
            await asyncio.sleep(999)
            return None  # pragma: no cover

        async def fake_wait_for(awaitable, timeout):
            captured["timeout"] = timeout
            raise asyncio.TimeoutError

        with patch.object(d, "_listen_for_response", new=slow_listen):
            with patch(
                "ori.reasoning.action_dispatcher._dispatcher.asyncio.wait_for",
                new=AsyncMock(side_effect=fake_wait_for),
            ):
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    ctx,
                    _result(),
                    safe_default_action="log_to_dashboard",
                    approval_timeout=60,
                )

        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        assert captured["timeout"] == pytest.approx(61.0, abs=0.5)

    async def test_tier_c_timeout_escalates_to_secondary(self):
        mock_sender = AsyncMock()
        d = ActionDispatcher(
            alert_sender=mock_sender,
            config={
                "operator_contact": "+234800000000",
                "secondary_contact": "+234800000001",
            },
        )
        ctx = _context()

        async def slow_listen(**_kwargs: object) -> None:
            await asyncio.sleep(999)
            return None  # pragma: no cover

        with patch.object(d, "_listen_for_response", new=slow_listen):
            await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=0,
            )

        # send() called: once for operator (approval request), once for secondary (escalation)
        assert mock_sender.send.await_count >= 1
        # Check secondary was notified
        calls = [str(c) for c in mock_sender.send.await_args_list]
        assert any("+234800000001" in c for c in calls)

    async def test_tier_c_approved_flag_true_on_yes(self):
        d = ActionDispatcher()
        ctx = _context()

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=_phone_reply(d, "YES-{code}"),
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )

        assert result.approved is True

    async def test_tier_c_operator_response_preserved_in_result(self):
        d = ActionDispatcher()
        ctx = _context()

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=_phone_reply(d, "YES-{code}"),
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )

        assert result.operator_response is None

    async def test_tier_c_scoped_yes_matches_proposal_id_and_is_logged(self, tmp_path):
        store = StateStore(db_path=str(tmp_path / "proposal-id.db"))
        await store.open()
        try:
            sender = AsyncMock()
            d = ActionDispatcher(
                state_store=store,
                alert_sender=sender,
                config={"operator_contact": "+234800000000"},
            )
            exec_mock = AsyncMock()
            d.register_executor("terminate_process", exec_mock)

            with (
                patch(
                    "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                    return_value="AB12CD34",
                ),
                patch.object(
                    d,
                    "_listen_for_response",
                    new=_phone_reply(d, "YES-{code}"),
                ),
            ):
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    _context(state_store=None),
                    _result(),
                    approval_timeout_seconds=10,
                )

            assert result.approved is True
            assert result.proposal_id == "AB12CD34"
            exec_mock.assert_awaited_once()
            sent_alert = sender.send_exact.await_args.kwargs["alert"]
            assert sent_alert.intent.value == "tier_c_approval"
            # The ask carries its own reply code, never the proposal ID.
            code = sent_alert.template_variables[3]
            assert code != "AB12CD34" and len(code) == 8
            assert (
                f"\nReply YES-{code} to approve or NO-{code} to cancel.\n"
                in sent_alert.sms_body
            )
            assert "AB12CD34" not in sent_alert.sms_body
            # WhatsApp states the window as the SMS does (#1204).
            assert sent_alert.template_variables[4].startswith("under 1 min, at ")
            assert "\nExpires in under 1 min, at " in sent_alert.sms_body
            assert all(
                "Detailed explanation" not in value
                for value in sent_alert.template_variables
            )
            await drained(d)
            action_rows = await store.get_action_log()
            assert action_rows[0]["proposal_id"] == "AB12CD34"
            decision_rows = await store.get_tier_c_decision_log()
            assert decision_rows[0]["proposal_id"] == "AB12CD34"
        finally:
            await store.close()

    async def test_tier_c_wrong_scoped_yes_does_not_approve(self):
        d = ActionDispatcher()
        safe_default = AsyncMock()
        d.register_executor("log_to_dashboard", safe_default)

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=AsyncMock(return_value="YES-WRONG999"),
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=1,
            )

        assert result.approved is False
        assert result.operator_response is None
        assert result.action_taken == "log_to_dashboard"
        assert result.proposal_id == "AB12CD34"
        safe_default.assert_awaited_once()

    async def test_tier_c_bare_remote_yes_does_not_approve_by_default(self):
        d = ActionDispatcher()
        safe_default = AsyncMock()
        d.register_executor("log_to_dashboard", safe_default)

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=AsyncMock(return_value="YES"),
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=1,
            )

        assert result.approved is False
        assert result.operator_response is None
        assert result.action_taken == "log_to_dashboard"
        assert result.proposal_id == "AB12CD34"
        safe_default.assert_awaited_once()

    async def test_tier_c_phone_yes_naming_the_proposal_id_does_not_approve(self):
        """The proposal ID is public on the LAN; it is not the reply code."""
        d = ActionDispatcher()
        action = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", AsyncMock())

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=AsyncMock(return_value="YES-AB12CD34"),
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=1,
            )

        assert result.approved is False
        assert result.operator_response is None
        action.assert_not_awaited()

    async def test_tier_c_logged_to_store(self):
        store = _mock_store()
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)
        d = ActionDispatcher()

        with patch.object(d, "_listen_for_response", new=AsyncMock(return_value="NO")):
            await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )
        await drained(d)

        store.log_action_for_event.assert_awaited_once()

    async def test_tier_c_decision_logged_with_context(self):
        store = _mock_store()
        event = _event()
        event.context = {
            "site_type": "pharmacy",
            "location": "Lagos",
            "device_timezone": "Africa/Lagos",
            "history_window": [{"timestamp": 1, "value": 5.0}],
        }
        ctx = SkillContext(
            skill=FakeSkill(name="energy-anomaly-detector"),
            event=event,
            state_store=store,
            trigger_name="overcurrent",
        )
        d = ActionDispatcher(
            config={"device_timezone": "Africa/Lagos", "relay_enabled": True}
        )

        with patch.object(d, "_listen_for_response", new=_phone_reply(d, "NO-{code}")):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=10,
            )

        assert result.approved is False
        await drained(d)
        store.log_tier_c_decision.assert_awaited_once()
        kwargs = store.log_tier_c_decision.await_args.kwargs
        assert kwargs["device_id"] == "dev-01"
        assert kwargs["site_type"] == "pharmacy"
        assert kwargs["sensor_id"] == "load-current"
        assert kwargs["sensor_type"] == "current_clamp"
        assert kwargs["history_window"] == [{"timestamp": 1, "value": 5.0}]
        assert kwargs["skill_name"] == "energy-anomaly-detector"
        assert kwargs["trigger_name"] == "overcurrent"
        assert kwargs["proposed_action"] == "terminate_process"
        assert kwargs["operator_decision"] == "rejected"
        assert kwargs["operator_response"] is None
        assert kwargs["safe_default_action"] == "log_to_dashboard"
        assert kwargs["safe_default_used"] is True
        assert kwargs["action_taken"] == "log_to_dashboard"
        assert kwargs["approval_timeout_seconds"] == 10
        assert kwargs["decision_latency_ms"] >= 0

    async def test_tier_c_decision_retains_inbound_provider_provenance(self):
        store = _mock_store()
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)
        dispatcher = ActionDispatcher()
        response = InboundApprovalResponse(
            body="YES-{code}",
            channel="sms",
            from_number=APPROVER,
            received_at_ms=12_345,
            provider_message_id="SM" + "c" * 32,
            ingress=PhoneIngress.MODEM,
        )

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                dispatcher,
                "_listen_for_response",
                new=_phone_reply(dispatcher, response),
            ),
        ):
            result = await dispatcher.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )

        assert result.approved is True
        await drained(dispatcher)
        fields = store.log_tier_c_decision.await_args.kwargs
        assert fields["operator_response"] is None
        assert fields["operator_response_channel"] == "sms"
        assert fields["operator_response_provider_message_id"] == "SM" + "c" * 32
        assert fields["operator_response_from_number"] == APPROVER
        assert fields["operator_response_received_at_ms"] == 12_345
        assert (
            fields["final_action_result"]["operator_response_provider_message_id"]
            == "SM" + "c" * 32
        )

    async def test_tier_c_uses_local_console_fallback_when_comms_unavailable(self):
        d = ActionDispatcher(
            config={
                "operator_contact": "+234800000000",
                "local_console_enabled": True,
                "local_console_poll_interval_ms": 100,
                "local_console_channel_id": "local_console",
            }
        )
        d.register_executor("terminate_process", AsyncMock(return_value=True))
        d.update_capability_posture(
            CapabilityPosture(
                sms_available=False,
                whatsapp_available=False,
                gateway_reachable=False,
                local_slm_loaded=True,
                relay_connected=True,
                internet_available=False,
                checked_at_ms=_ms(),
                expires_at_ms=_ms() + 30_000,
            )
        )
        ctx = _context()

        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_local_console_response",
                new=AsyncMock(return_value="YES-AB12CD34"),
            ) as local_listener,
            patch.object(
                d,
                "_listen_for_response",
                new=AsyncMock(return_value="NO"),
            ) as remote_listener,
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )

        local_listener.assert_awaited_once()
        remote_listener.assert_not_awaited()
        # The console is heard, but presents no enrolled key, so it cannot
        # approve Tier C (tier-c-approvers/v1): the safe default runs.
        assert result.approved is False
        assert result.operator_response == "LOCAL:YES-AB12CD34"
        assert result.action_taken != "terminate_process"

    async def test_tier_c_local_console_no_response_runs_safe_default(self):
        d = ActionDispatcher(
            config={
                "operator_contact": "+234800000000",
                "local_console_enabled": True,
                "local_console_poll_interval_ms": 100,
                "local_console_channel_id": "local_console",
            }
        )
        d.update_capability_posture(
            CapabilityPosture(
                sms_available=False,
                whatsapp_available=False,
                gateway_reachable=False,
                local_slm_loaded=True,
                relay_connected=True,
                internet_available=False,
                checked_at_ms=_ms(),
                expires_at_ms=_ms() + 30_000,
            )
        )
        ctx = _context()

        with patch.object(
            d,
            "_listen_for_local_console_response",
            new=AsyncMock(return_value=None),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                safe_default_action="log_to_dashboard",
                approval_timeout_seconds=10,
            )

        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"

    async def test_local_console_ignores_structured_command_before_approval(
        self, tmp_path
    ):
        store = StateStore(db_path=str(tmp_path / "local-console-boundary.db"))
        await store.open()
        try:
            operator = "+234800000000"
            await store.store_incoming_message(
                channel="local_console",
                from_number=operator,
                message=_structured_remote_command_text("local-ignored-command"),
                received_at_ms=10_000,
                ingress=PhoneIngress.MODEM,
            )
            await store.store_incoming_message(
                channel="local_console",
                from_number=operator,
                message="maybe",
                received_at_ms=10_001,
                ingress=PhoneIngress.MODEM,
            )
            await store.store_incoming_message(
                channel="local_console",
                from_number=operator,
                message="YES-AB12CD34",
                received_at_ms=10_002,
                ingress=PhoneIngress.MODEM,
            )

            d = ActionDispatcher(
                state_store=store,
                config={
                    "operator_contact": operator,
                    "local_console_enabled": True,
                    "local_console_poll_interval_ms": 100,
                    "local_console_channel_id": "local_console",
                },
            )
            exec_mock = AsyncMock()
            d.register_executor("terminate_process", exec_mock)

            with (
                patch(
                    "ori.reasoning.action_dispatcher._dispatcher.now_ms",
                    return_value=10_000,
                ),
                patch(
                    "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                    return_value="AB12CD34",
                ),
            ):
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    _context(state_store=None),
                    _result(),
                    approval_timeout_seconds=1,
                )

            # Heard after the ignored command, and still no approval: the
            # console cannot approve Tier C (tier-c-approvers/v1).
            assert result.approved is False
            assert result.operator_response == "LOCAL:YES-AB12CD34"
            assert result.proposal_id == "AB12CD34"
            exec_mock.assert_not_awaited()
            command_rows = await store.get_remote_command_log()
            assert command_rows[0]["command_id"] == "local-ignored-command"
            assert command_rows[0]["channel"] == "local_console"
            assert command_rows[0]["reason"] == "local_console_command_not_supported"
        finally:
            await store.close()

    async def test_local_console_structured_command_alone_does_not_approve(
        self, tmp_path
    ):
        store = StateStore(db_path=str(tmp_path / "local-console-no-approval.db"))
        await store.open()
        try:
            operator = "+234800000000"
            await store.store_incoming_message(
                channel="local_console",
                from_number=operator,
                message=f"ORI_COMMAND {_structured_remote_command_text('local-only-command')}",
                received_at_ms=10_000,
                ingress=PhoneIngress.MODEM,
            )

            d = ActionDispatcher(
                state_store=store,
                config={
                    "operator_contact": operator,
                    "local_console_enabled": True,
                    "local_console_poll_interval_ms": 100,
                    "local_console_channel_id": "local_console",
                },
            )
            safe_default = AsyncMock()
            d.register_executor("log_to_dashboard", safe_default)

            # The window is at least the release minimum, one second; a clock
            # that advances lets it lapse.
            clock = itertools.count(10_000, 250)
            with patch(
                "ori.reasoning.action_dispatcher._dispatcher.now_ms",
                side_effect=lambda: next(clock),
            ):
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    _context(state_store=None),
                    _result(),
                    safe_default_action="log_to_dashboard",
                    approval_timeout_seconds=1,
                )

            assert result.approved is False
            assert result.operator_response is None
            assert result.action_taken == "log_to_dashboard"
            safe_default.assert_awaited_once()
        finally:
            await store.close()

    async def test_tier_c_uses_remote_listener_when_comms_available(self):
        mock_sender = AsyncMock()
        d = ActionDispatcher(
            alert_sender=mock_sender,
            config={
                "operator_contact": "+234800000000",
                "local_console_enabled": True,
            },
        )
        ctx = _context()
        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(
                d,
                "_listen_for_response",
                new=_phone_reply(d, "YES-{code}"),
            ) as remote_listener,
            patch.object(
                d,
                "_listen_for_local_console_response",
                new=AsyncMock(return_value="NO"),
            ) as local_listener,
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )
        remote_listener.assert_awaited_once()
        local_listener.assert_not_awaited()
        assert result.approved is True


# ─── Failed action — exception handling ───────────────────────────────────────


class TestFailedAction:
    async def test_executor_raises_returns_executed_false(self):
        async def boom(action, context):
            raise RuntimeError("GPIO failure")

        d = ActionDispatcher()
        d.register_executor("alert_whatsapp", boom)
        result = await d.dispatch(
            "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert result.executed is False

    async def test_executor_raises_still_returns_action_result(self):
        async def boom(action, context):
            raise RuntimeError("network down")

        d = ActionDispatcher()
        d.register_executor("alert_sms", boom)
        result = await d.dispatch(
            "alert_sms", ActionTier.INFORMATIONAL, _context(), _result()
        )
        assert isinstance(result, ActionResult)

    async def test_unhandled_exception_returns_action_result(self):
        d = ActionDispatcher()

        with patch.object(
            d, "_execute_immediately", side_effect=RuntimeError("very unexpected")
        ):
            result = await d.dispatch(
                "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
            )

        assert isinstance(result, ActionResult)
        assert result.executed is False

    async def test_failed_log_does_not_raise(self):
        store = AsyncMock()
        store.log_action_for_event.side_effect = RuntimeError("db locked")
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)
        d = ActionDispatcher()
        # Must not raise even when logging fails
        result = await d.dispatch(
            "alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result()
        )
        assert isinstance(result, ActionResult)


# ─── Logging ──────────────────────────────────────────────────────────────────


class TestLogging:
    async def test_dispatcher_store_used_when_context_has_none(self):
        store = _mock_store()
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=None)
        d = ActionDispatcher(state_store=store)
        await d.dispatch("alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result())
        await drained(d)
        store.log_action_for_event.assert_awaited_once()

    async def test_context_store_takes_priority(self):
        ctx_store = _mock_store()
        dispatcher_store = _mock_store()
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=ctx_store)
        d = ActionDispatcher(state_store=dispatcher_store)
        await d.dispatch("alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result())
        await drained(d)
        ctx_store.log_action_for_event.assert_awaited_once()
        dispatcher_store.log_action_for_event.assert_not_awaited()

    async def test_no_store_does_not_raise(self):
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=None)
        d = ActionDispatcher(state_store=None)
        result = await d.dispatch(
            "alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result()
        )
        assert isinstance(result, ActionResult)

    async def test_log_called_on_execution_failure_too(self):
        store = _mock_store()
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)
        d = ActionDispatcher()

        async def boom(action, context):
            raise RuntimeError("fail")

        d.register_executor("alert_whatsapp", boom)
        await d.dispatch("alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result())
        await drained(d)
        store.log_action_for_event.assert_awaited_once()


# ─── Approval message format ─────────────────────────────────────────────────


class TestApprovalMessageFormat:
    def test_contains_device_id(self):
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-lagos-01",
            timestamp_ms=1_700_000_000_000,
            result=_result(text="AC unit drawing 40% above baseline."),
            action="close_gas_valve",
            timeout_seconds=300,
            reply_code="AB12CD34",
            device_timezone="Africa/Lagos",
        )
        assert "dev-lagos-01" in msg

    def test_contains_observation_text(self):
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=_result(text="Dangerous overcurrent detected."),
            action="trip_relay",
            timeout_seconds=60,
            reply_code="AB12CD34",
        )
        assert "Dangerous overcurrent detected." in msg

    def test_contains_action_name(self):
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=_result(),
            action="close_gas_valve",
            timeout_seconds=300,
            reply_code="AB12CD34",
        )
        assert "close_gas_valve" in msg

    def test_carries_no_confidence_and_labels_model_text(self):
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=_result(source="gateway_model"),
            action="a",
            timeout_seconds=300,
            reply_code="AB12CD34",
        )
        assert "\nWhy (gateway model output): Load is 40% above baseline.\n" in msg
        assert "onfidence" not in msg

    def test_contains_timeout_value(self):
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=_result(),
            action="a",
            timeout_seconds=120,
            reply_code="AB12CD34",
        )
        assert "Expires in 2 min, at " in msg

    def test_contains_yes_no_instructions(self):
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=_result(),
            action="a",
            timeout_seconds=300,
            reply_code="AB12CD34",
        )
        assert "YES" in msg
        assert "NO" in msg

    def test_the_reasoning_has_its_own_line(self):
        """Without a separate reasoning, the result's text is the reason."""
        d = ActionDispatcher()
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=_result(text="Overcurrent detected.", source="rule"),
            action="close_gas_valve",
            timeout_seconds=300,
            reply_code="AB12CD34",
        )
        assert "\nWhy: Overcurrent detected.\n" in msg

    def test_reasoning_field_used_when_set(self):
        """When result.reasoning is non-empty it is the reason; the text is shown apart."""
        from ori.network.events import ReasoningResult

        d = ActionDispatcher()
        result = ReasoningResult(
            text="Short summary.",
            tier="rule",
            reasoning_source="rule",
            model="qwen.gguf",
            tokens_used=10,
            latency_ms=100,
            reasoning="Detailed explanation of the fault pattern.",
        )
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=_ms(),
            result=result,
            action="close_gas_valve",
            timeout_seconds=300,
            reply_code="AB12CD34",
        )
        assert "\nWhy: Detailed explanation of the fault pattern.\n" in msg
        assert "\nObserved: Short summary.\n" in msg

    def test_timestamp_is_human_readable_day_name(self):
        """Timestamp must contain a day name (e.g. 'Wednesday'), not 'UTC'."""
        d = ActionDispatcher()
        # 1_700_000_000_000 ms = 2023-11-14 22:13:20 UTC = 2023-11-14 23:13 WAT
        msg = d._format_approval_message(
            device_id="dev-01",
            timestamp_ms=1_700_000_000_000,
            result=_result(),
            action="a",
            timeout_seconds=300,
            reply_code="AB12CD34",
            device_timezone="Africa/Lagos",
        )
        assert "UTC" not in msg
        days = {
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
        }
        assert any(day in msg for day in days), f"No day name found in: {msg!r}"

    def test_timezone_shifts_day_at_boundary(self):
        """23:30 UTC on a Monday = 00:30 WAT on a Tuesday — timezone must shift
        the displayed day, not just the hour."""
        import datetime
        from zoneinfo import ZoneInfo

        d = ActionDispatcher()
        # Find a Monday 23:30 UTC timestamp
        utc = ZoneInfo("UTC")
        ZoneInfo("Africa/Lagos")
        # 2024-01-01 is a Monday
        monday_2330_utc = datetime.datetime(2024, 1, 1, 23, 30, tzinfo=utc)
        ts_ms = int(monday_2330_utc.timestamp() * 1000)
        reading = SensorReading(
            "s", "current", 1.0, "ampere", ts_ms, 1.0, producer_time="reported"
        )

        msg_utc = d._format_approval_message(
            device_id="d",
            timestamp_ms=ts_ms,
            result=_result(),
            action="a",
            timeout_seconds=300,
            reply_code="AB12CD34",
            device_timezone="UTC",
            reading=reading,
        )
        msg_wat = d._format_approval_message(
            device_id="d",
            timestamp_ms=ts_ms,
            result=_result(),
            action="a",
            timeout_seconds=300,
            reply_code="AB12CD34",
            device_timezone="Africa/Lagos",
            reading=reading,
        )
        assert "Monday" in msg_utc
        assert "Tuesday" in msg_wat


# ─── Capability tier guard ───────────────────────────────────────────────────


class TestCapabilityTierGuard:
    async def test_capability_tier_can_escalate(self):
        d = ActionDispatcher(
            config={"operator_contact": "+234000", "relay_enabled": True},
            alert_sender=AsyncMock(),
        )
        ctx = _context(actions={"available": [{"name": "trip_relay", "tier": "C"}]})

        with patch.object(d, "_listen_for_response", return_value="no"):
            result = await d.dispatch("trip_relay", "B", ctx, _result())

        assert result.tier == "C"
        # Raised to the floor, and then refused as a proposal: no commissioned
        # zone binds it, so no operator is asked and nothing actuates.
        assert result.action_taken == "refused_uncommissioned"
        assert not d._alert_sender.send.called

    async def test_capability_tier_never_downgrades(self):
        d = ActionDispatcher(
            config={"operator_contact": "+234000", "relay_enabled": True},
            alert_sender=AsyncMock(),
        )
        ctx = _context(actions={"available": [{"name": "trip_relay", "tier": "A"}]})

        with patch.object(d, "_listen_for_response", return_value="no"):
            result = await d.dispatch("trip_relay", "C", ctx, _result())

        assert result.tier == "C"
        assert result.action_taken == "refused_uncommissioned"
        assert not d._alert_sender.send.called


# ─── Unknown tier fallback ────────────────────────────────────────────────────


class TestUnknownTier:
    async def test_unknown_tier_is_refused_not_executed(self):
        """An unrecognised tier is refused rather than treated as Tier A.

        The previous behaviour executed it immediately with no approval, which
        made any path that could produce an unexpected tier value — a malformed
        declaration, a mutated ``ReasoningResult`` — a route to autonomous
        execution.
        """
        d = ActionDispatcher()
        ran = False

        async def _exec(action, ctx):
            nonlocal ran
            ran = True

        d.register_executor("alert_sms", _exec)

        result = await d.dispatch("alert_sms", "X", _context(), _result())

        assert result.executed is False
        assert result.action_taken == "refused_unknown_tier"
        assert ran is False, "executor ran for an unknown tier"

    async def test_lowercase_tier_routes_to_the_real_tier(self):
        """Case is not authority: 'd' must reach the Tier D path."""
        d = ActionDispatcher()
        result = await d.dispatch("trip_relay", "d", _context(), _result())
        assert result.tier == ActionTier.SAFETY_CRITICAL


# ─── Cancellation Shielding & Logging ─────────────────────────────────────────


class TestCancellationHandling:
    async def test_asyncio_shield_prevents_tier_d_abandonment_on_cancellation(self):
        d = ActionDispatcher()
        executor_started = asyncio.Event()
        executor_ran = asyncio.Event()

        async def _mock_exec(action, ctx):
            executor_started.set()
            await asyncio.sleep(0.1)
            executor_ran.set()

        d.register_executor("trip_relay", _mock_exec)

        task = asyncio.create_task(
            d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result())
        )
        await wait_until(executor_started.is_set, what="the Tier D executor to start")
        task.cancel()

        await task
        # Wait for the shielded task to finish in the background
        await settle(d.get_inflight_tier_d_tasks(), what="the shielded Tier D act")

        assert executor_ran.is_set(), "Shielded executor was abandoned"

    async def test_a_cancelled_dispatch_is_recorded_then_propagates(self):
        """Whoever cancels a dispatch learns it was honoured, and the attempt is
        still written."""
        store = _mock_store()
        d = ActionDispatcher(state_store=store)
        started = asyncio.Event()

        async def _slow(action, ctx):
            started.set()
            await asyncio.sleep(3600)

        d.register_executor("alert_whatsapp", _slow)
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=None)
        task = asyncio.create_task(
            d.dispatch("alert_whatsapp", ActionTier.INFORMATIONAL, ctx, _result())
        )
        await wait_until(started.is_set, what="the executor to start")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=30.0)
        await drained(d)
        store.log_action_for_event.assert_awaited_once()
        logged = store.log_action_for_event.await_args.args[0]
        assert logged.executed is False

    async def test_a_tier_d_dispatch_still_driving_answers_rather_than_raises(self):
        d = ActionDispatcher()
        started = asyncio.Event()

        async def _slow_trip(action, ctx):
            started.set()
            await asyncio.sleep(0.1)

        d.register_executor("trip_relay", _slow_trip)
        task = asyncio.create_task(
            d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result())
        )
        await wait_until(started.is_set, what="the Tier D executor to start")
        task.cancel()
        assert isinstance(await task, ActionResult)
        await settle(d.get_inflight_tier_d_tasks(), what="the shielded Tier D act")

    async def test_an_approval_survives_a_cancel_while_the_approved_act_runs(self):
        """The workflow finishes its records before the cancellation is handed
        back: the row keeps the approval and its proposal, and the decision is
        logged."""
        store = _mock_store()
        d = ActionDispatcher(state_store=store)
        started = asyncio.Event()

        async def _slow(action, ctx):
            started.set()
            await asyncio.sleep(3600)
            return True

        d.register_executor("terminate_process", _slow)
        d._alert_sender = AsyncMock()
        d._config = {"operator_contact": "+234800000000"}
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=None)
        with (
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="AB12CD34",
            ),
            patch.object(d, "_listen_for_response", new=_phone_reply(d, "YES-{code}")),
        ):
            task = asyncio.create_task(
                d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    ctx,
                    _result(),
                    approval_timeout_seconds=10,
                )
            )
            await wait_until(started.is_set, what="the approved act to start")
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=30.0)
        await drained(d)
        row = store.log_action_for_event.await_args.args[0]
        assert (row.approved, row.proposal_id) == (True, "AB12CD34")
        store.log_tier_c_decision.assert_awaited()

    async def test_a_cancelled_tier_d_executor_still_escalates(self):
        d = ActionDispatcher()
        emergency = AsyncMock()
        d._emergency_sms = emergency  # type: ignore[method-assign]
        started = asyncio.Event()

        async def _slow_trip(action, ctx):
            started.set()
            await asyncio.sleep(3600)

        d.register_executor("trip_relay", _slow_trip)
        task = asyncio.create_task(
            d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result())
        )
        await wait_until(started.is_set, what="the Tier D executor to start")
        for inner in d.get_inflight_tier_d_tasks():
            inner.cancel()
        result = await task
        assert result.executed is False
        await wait_until(
            lambda: emergency.await_count == 1, what="the emergency notice"
        )

    async def test_a_tier_d_act_that_finished_is_recorded_as_it_ran(self):
        """A cancellation that reaches the caller after the shielded act finished
        is handed back, and the row records the act that ran."""
        store = _mock_store()
        d = ActionDispatcher(state_store=store)
        d.register_executor("trip_relay", AsyncMock(return_value=True))
        outer: list[asyncio.Task[Any]] = []
        track = d._track_tier_d_task

        def _track(task: asyncio.Task[Any]) -> None:
            track(task)
            task.add_done_callback(lambda _done: outer[0].cancel())

        d._track_tier_d_task = _track  # type: ignore[method-assign]
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=None)
        outer.append(
            asyncio.create_task(
                d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result())
            )
        )
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(outer[0], timeout=30.0)
        await drained(d)
        assert store.log_action_for_event.await_args.args[0].executed is True

    async def test_a_cancellation_from_before_the_dispatch_is_not_handed_back(self):
        """Only a cancellation during this attempt is re-raised: a caller that
        consumed an earlier one gets its result."""
        d = ActionDispatcher()
        d.register_executor("alert_whatsapp", AsyncMock(return_value=True))

        async def _caller() -> ActionResult:
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.sleep(3600)
            return await d.dispatch(
                "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
            )

        task = asyncio.create_task(_caller())
        await asyncio.sleep(0)
        task.cancel()
        result = await task
        assert result.executed is True

    async def test_a_tier_d_act_cancelled_before_it_ran_is_still_recorded(self):
        store = _mock_store()
        d = ActionDispatcher(state_store=store)
        d.register_executor("trip_relay", AsyncMock(return_value=True))
        track = d._track_tier_d_task

        def _track(task: asyncio.Task[Any]) -> None:
            track(task)
            task.cancel()  # before its first step, as a loop-wide cancel can

        d._track_tier_d_task = _track  # type: ignore[method-assign]
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=None)
        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result()
        )
        await drained(d)
        assert result.executed is False
        assert store.log_action_for_event.await_args.args[0].executed is False

    async def test_cancelled_error_on_non_tier_d_logs_at_exception_not_critical(
        self, caplog
    ):
        import logging

        d = ActionDispatcher()

        async def _mock_exec(action, ctx):
            raise asyncio.CancelledError()

        d.register_executor("alert_whatsapp", _mock_exec)

        with caplog.at_level(logging.ERROR):
            result = await d.dispatch(
                "alert_whatsapp", ActionTier.INFORMATIONAL, _context(), _result()
            )

        assert result.executed is False
        assert any(record.levelno == logging.ERROR for record in caplog.records)
        assert not any(record.levelno == logging.CRITICAL for record in caplog.records)

    async def test_cancelled_error_on_tier_d_logs_at_critical_level(self, caplog):
        import logging

        d = ActionDispatcher()

        async def _mock_exec(action, ctx):
            raise asyncio.CancelledError()

        d.register_executor("trip_relay", _mock_exec)

        with caplog.at_level(logging.WARNING):
            result = await d.dispatch(
                "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
            )

        assert result.executed is False
        assert any(record.levelno == logging.CRITICAL for record in caplog.records)
        assert any("Tier D" in record.message for record in caplog.records)


class _StatusSpy:
    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []

    def set_tier_c_pending(self, *, has_comms: bool) -> None:
        self.calls.append(("tier_c_pending", has_comms))

    def clear_tier_c_pending(self) -> None:
        self.calls.append(("tier_c_clear", None))

    def set_tier_d_firing(self) -> None:
        self.calls.append(("tier_d_set", None))

    def clear_tier_d_firing(self) -> None:
        self.calls.append(("tier_d_clear", None))

    def set_policy_state(self, state: str) -> None:
        self.calls.append(("policy", state))


class TestStatusSignalingHooks:
    async def test_tier_c_pending_set_and_cleared(self):
        status = _StatusSpy()
        d = ActionDispatcher(status_indicator=status)
        ctx = _context()

        with patch.object(d, "_listen_for_response", new=AsyncMock(return_value="NO")):
            await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                ctx,
                _result(),
                approval_timeout_seconds=10,
            )

        assert ("tier_c_pending", False) in status.calls
        assert ("tier_c_clear", None) in status.calls

    async def test_tier_c_pending_cleared_when_asking_fails(self):
        status = _StatusSpy()
        d = ActionDispatcher(status_indicator=status)

        with patch.object(
            d, "_format_approval_message", side_effect=RuntimeError("format failed")
        ):
            await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                approval_timeout_seconds=10,
            )

        pending = [
            c for c in status.calls if c[0] in ("tier_c_pending", "tier_c_clear")
        ]
        assert pending and pending[0][0] == "tier_c_pending"
        assert pending[-1] == ("tier_c_clear", None), status.calls

    async def test_tier_d_set_and_clear(self):
        status = _StatusSpy()
        d = ActionDispatcher(status_indicator=status)
        await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, _context(), _result()
        )
        assert ("tier_d_set", None) in status.calls
        assert ("tier_d_clear", None) in status.calls

    def test_policy_state_restricted_for_expired_policy(self):
        status = _StatusSpy()
        d = ActionDispatcher(status_indicator=status)
        expired = DevicePolicy(
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=int(time.time()) - 1,
            policy_version=1,
            issued_at=0,
            signature="ed25519:test",
        )
        d.update_policy(expired)
        assert ("policy", "restricted") in status.calls


class TestPolicyStateSnapshot:
    def test_snapshot_none_policy(self):
        d = ActionDispatcher()
        d._policy = None
        snapshot = d.get_policy_state_snapshot()
        assert snapshot["available"] is False
        assert snapshot["is_expired"] is None

    def test_snapshot_uses_property_not_callable(self):
        d = ActionDispatcher()
        policy = DevicePolicy(
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=int(time.time()) + 10_000,
            policy_version=3,
            issued_at=0,
            signature="ed25519:test",
        )
        d.update_policy(policy)
        snapshot = d.get_policy_state_snapshot()
        assert snapshot["available"] is True
        assert snapshot["policy_version"] == 3
        assert snapshot["is_expired"] is False


class TestTierDFailureNoticeRoute:
    async def test_the_notice_takes_the_injected_route(self):
        route = AsyncMock()
        d = ActionDispatcher(
            tier_d_failure_notice=route,
            config={"operator_contact": "+2348000000000"},
        )

        await d._emergency_sms("trip_relay", "dev-01")

        route.assert_awaited_once_with("trip_relay", "dev-01")

    async def test_without_a_route_the_direct_sms_is_sent(self, monkeypatch):
        from ori.reasoning.action_dispatcher import _dispatcher as action_dispatcher

        direct = AsyncMock(return_value=True)
        monkeypatch.setattr(action_dispatcher, "direct_failure_notice", direct)
        d = ActionDispatcher(config={"operator_contact": "+2348000000000"})

        await d._emergency_sms("trip_relay", "dev-01")

        direct.assert_awaited_once_with(None, "+2348000000000", "trip_relay", "dev-01")

    async def test_a_route_that_raises_is_contained(self):
        d = ActionDispatcher(tier_d_failure_notice=AsyncMock(side_effect=RuntimeError))

        await d._emergency_sms("trip_relay", "dev-01")


class TestOfflineTokenApproval:
    async def test_a_v1_token_never_approves_a_tier_c_action(self):
        """A v1 token names no proposal; it is refused before it is verified."""
        verifier = AsyncMock()
        verifier.verify_token = AsyncMock(
            return_value=TokenVerificationResult(
                approved=True,
                reason="approved",
                token_id="tok-1",
            )
        )
        d = ActionDispatcher(
            offline_token_verifier=verifier,
            config={
                "local_console_enabled": True,
                "operator_contact": "+2348000000000",
            },
        )
        exec_mock = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", exec_mock)
        d.register_executor("log_to_dashboard", safe_default)
        with patch.object(
            d,
            "_listen_for_local_console_response",
            new=AsyncMock(return_value="TOKEN:abc"),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
            )
        assert result.approved is False
        assert result.executed is True and result.safe_default_used is True
        assert (
            result.operator_response == "LOCAL:TOKEN_REJECTED:v1_token_is_not_approval"
        )
        verifier.verify_token.assert_not_awaited()
        exec_mock.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def test_local_console_token_rejected_runs_safe_default(self):
        verifier = AsyncMock()
        verifier.verify_token = AsyncMock(
            return_value=TokenVerificationResult(
                approved=False,
                reason="expired",
                token_id="tok-2",
            )
        )
        d = ActionDispatcher(
            offline_token_verifier=verifier,
            config={
                "local_console_enabled": True,
                "operator_contact": "+2348000000000",
            },
        )
        safe_default = AsyncMock()
        d.register_executor("log_to_dashboard", safe_default)
        with patch.object(
            d,
            "_listen_for_local_console_response",
            new=AsyncMock(return_value="TOKEN:abc"),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
            )
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        safe_default.assert_awaited_once()

    async def test_a_token_the_real_verifier_cannot_encode_runs_the_safe_default(
        self,
    ):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        from ori.security.offline_tokens import OfflineTierCTokenVerifier

        public_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        d = ActionDispatcher(
            offline_token_verifier=OfflineTierCTokenVerifier(
                public_key_b64=base64.b64encode(public_key).decode("ascii")
            ),
            config={
                "local_console_enabled": True,
                "operator_contact": "+2348000000000",
            },
        )
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        token = (
            '{"token_id":"t\\ud800","device_id":"x","action_scope":"*",'
            '"issued_at":0,"expires_at":9999999999,"signature":"ed25519:'
            + base64.b64encode(b"\x00" * 64).decode("ascii")
            + '"}'
        )
        with patch.object(
            d,
            "_listen_for_local_console_response",
            new=AsyncMock(return_value="TOKEN:" + token),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
            )
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def test_a_verifier_that_raises_refuses_the_token(self):
        verifier = AsyncMock()
        verifier.verify_token = AsyncMock(side_effect=RuntimeError("verifier broke"))
        d = ActionDispatcher(
            offline_token_verifier=verifier,
            config={
                "local_console_enabled": True,
                "operator_contact": "+2348000000000",
            },
        )
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        with patch.object(
            d,
            "_listen_for_local_console_response",
            new=AsyncMock(return_value="TOKEN:abc"),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.SOFT_PHYSICAL,
                _context(
                    triggers=[{"name": "soft", "requires_approval": True}],
                    trigger_name="soft",
                ),
                _result(),
            )
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        assert "verifier_error" in str(result.operator_response)
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    @pytest.mark.parametrize(
        "reply",
        [
            "ORI_COMMAND " + '{"a":' * 50_000 + "1" + "}" * 50_000,
            'ORI_COMMAND {"command_id":' + "9" * 5_000 + "}",
        ],
        ids=["deep nesting", "5000-digit integer"],
    )
    async def test_a_hostile_local_console_reply_runs_the_safe_default(self, reply):
        class _Store:
            def __init__(self) -> None:
                self.replies = [reply]

            async def consume_incoming_message(self, **_: object) -> str | None:
                return self.replies.pop(0) if self.replies else None

            def __getattr__(self, _name: str):
                async def _noop(*_: object, **__: object) -> None:
                    return None

                return _noop

        d = ActionDispatcher(
            config={"local_console_enabled": True, "local_console_poll_interval_ms": 1}
        )
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        context = _context()
        context.state_store = _Store()
        result = await d.dispatch(
            "terminate_process",
            ActionTier.HARD_PHYSICAL,
            context,
            _result(),
            approval_timeout_seconds=1,
        )
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    @pytest.mark.parametrize("mode", ["local console", "remote"])
    async def test_a_listener_that_raises_resolves_to_the_safe_default(self, mode):
        config: dict[str, object] = {"operator_contact": "+2348000000000"}
        if mode == "local console":
            config["local_console_enabled"] = True
        d = ActionDispatcher(config=config)
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        listener = (
            "_listen_for_local_console_response"
            if mode == "local console"
            else "_listen_for_response"
        )
        with (
            patch.object(d, "_tier_c_comms_available", return_value=mode == "remote"),
            patch.object(
                d, listener, new=AsyncMock(side_effect=RuntimeError("listener broke"))
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                approval_timeout_seconds=1,
            )
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    @pytest.mark.parametrize(
        "reply",
        [
            "NO-\ud800",
            InboundApprovalResponse(
                body="x\ud800", channel="whatsapp", from_number="+1", received_at_ms=1
            ),
            InboundApprovalResponse(
                body=cast(Any, b"YES"),
                channel="whatsapp",
                from_number="+1",
                received_at_ms=1,
            ),
            InboundApprovalResponse(
                body=cast(Any, 5),
                channel="whatsapp",
                from_number="+1",
                received_at_ms=1,
            ),
        ],
        ids=["surrogate text", "surrogate body", "bytes body", "integer body"],
    )
    async def test_a_remote_reply_the_store_cannot_hold_still_resolves(
        self, reply, tmp_path
    ):
        store = StateStore(str(tmp_path / "state.db"))
        await store.open()
        try:
            d = ActionDispatcher(config={"operator_contact": "+2348000000000"})
            action = AsyncMock()
            safe_default = AsyncMock()
            d.register_executor("terminate_process", action)
            d.register_executor("log_to_dashboard", safe_default)
            context = _context()
            context.state_store = store
            with (
                patch.object(d, "_tier_c_comms_available", return_value=True),
                patch.object(
                    d, "_listen_for_response", new=AsyncMock(return_value=reply)
                ),
            ):
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    context,
                    _result(),
                    approval_timeout_seconds=1,
                )
            # The decision record lands after the act; the store must still
            # be open when it does.
            await drained(d)
        finally:
            await store.close()
        with sqlite3.connect(tmp_path / "state.db") as conn:
            decisions = conn.execute(
                "SELECT COUNT(*) FROM tier_c_decision_log"
            ).fetchone()[0]
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        action.assert_not_awaited()
        safe_default.assert_awaited_once()
        assert decisions == 1

    @pytest.mark.parametrize("fault", ["override write fails", "classifier raises"])
    async def test_a_fault_after_the_reply_still_resolves_the_proposal(
        self, fault, tmp_path
    ):
        store = StateStore(str(tmp_path / "state.db"))
        await store.open()
        try:
            d = ActionDispatcher(config={"operator_contact": "+2348000000000"})
            action = AsyncMock()
            safe_default = AsyncMock()
            d.register_executor("terminate_process", action)
            d.register_executor("log_to_dashboard", safe_default)
            context = _context()
            context.state_store = store
            broken = (
                patch.object(
                    store,
                    "log_override",
                    new=AsyncMock(side_effect=OSError("disk full")),
                )
                if fault == "override write fails"
                else patch(
                    "ori.reasoning.action_dispatcher._dispatcher.classify_approval_response",
                    side_effect=TypeError("unclassifiable"),
                )
            )
            with (
                patch.object(d, "_tier_c_comms_available", return_value=True),
                patch.object(
                    d, "_listen_for_response", new=AsyncMock(return_value="NO")
                ),
                broken,
            ):
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    context,
                    _result(),
                    approval_timeout_seconds=1,
                )
        finally:
            await store.close()
        assert result.approved is False
        assert result.action_taken == "log_to_dashboard"
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def _remote_dispatch(
        self,
        tmp_path,
        *,
        reply: object = "NO",
        context: SkillContext | None = None,
        patches: tuple = (),
    ):
        store = StateStore(str(tmp_path / "state.db"))
        await store.open()
        d = ActionDispatcher(config={"operator_contact": "+2348000000000"})
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        context = context or _context()
        context.state_store = store
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(
                    patch.object(d, "_tier_c_comms_available", return_value=True)
                )
                stack.enter_context(
                    patch.object(d, "_listen_for_response", new=_phone_reply(d, reply))
                )
                for extra in patches:
                    stack.enter_context(extra(d))
                result = await d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    context,
                    _result(),
                    approval_timeout_seconds=1,
                )
            # The decision record lands after the act; the store must still
            # be open when it does.
            await drained(d)
        finally:
            await store.close()
        with sqlite3.connect(tmp_path / "state.db") as conn:
            decisions = conn.execute(
                "SELECT COUNT(*) FROM tier_c_decision_log"
            ).fetchone()[0]
        return result, action, safe_default, decisions

    async def test_escaping_a_reply_never_makes_it_a_valid_approval(self, tmp_path):
        # backslashreplace would spell the surrogate as "ud800", which is in the
        # proposal alphabet; the raw reply must be what is classified.
        result, action, safe_default, _ = await self._remote_dispatch(
            tmp_path,
            reply="YES-XY\ud8001",
            patches=(
                lambda _d: patch(
                    "ori.reasoning.phone_replies.draw_reply_code",
                    return_value="XYUD8001",
                ),
            ),
        )
        assert result.approved is False
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    @pytest.mark.parametrize(
        "reading_value, timestamp, reply",
        [
            (1e308, None, "NO"),
            (1.0, 10**17, "NO"),
            (1.0, 10**17, None),
            (1.0, -(10**18), "NO"),
        ],
        ids=[
            "huge reading, NO",
            "far-future timestamp, NO",
            "far-future timestamp, timeout",
            "far-past timestamp, NO",
        ],
    )
    async def test_a_reading_the_workflow_cannot_format_still_resolves(
        self, tmp_path, reading_value, timestamp, reply
    ):
        context = _context()
        assert context.event is not None and context.event.reading is not None
        context.event.reading.value = reading_value
        if timestamp is not None:
            context.event.timestamp = timestamp
            context.event.reading.timestamp = timestamp
        result, action, safe_default, _ = await self._remote_dispatch(
            tmp_path, reply=reply, context=context
        )
        assert result.approved is False
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def test_a_fault_before_any_decision_runs_the_safe_default(self, tmp_path):
        result, action, safe_default, _ = await self._remote_dispatch(
            tmp_path,
            patches=(
                lambda d: patch.object(
                    d, "_format_approval_message", side_effect=RuntimeError("boom")
                ),
            ),
        )
        assert result.approved is False
        assert result.safe_default_used is True
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def test_a_fault_after_the_safe_default_ran_does_not_run_it_again(
        self, tmp_path
    ):
        result, action, safe_default, _ = await self._remote_dispatch(
            tmp_path,
            reply=None,
            patches=(
                lambda d: patch.object(
                    d, "_escalate_to_secondary", side_effect=RuntimeError("boom")
                ),
            ),
        )
        assert result.approved is False
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def test_a_fault_after_an_approved_act_reports_the_act(self, tmp_path):
        result, action, safe_default, _ = await self._remote_dispatch(
            tmp_path,
            reply="YES-{code}",
            patches=(
                lambda d: patch.object(
                    d, "_log_tier_c_decision", side_effect=RuntimeError("boom")
                ),
            ),
        )
        assert result.approved is True
        assert result.executed is True
        action.assert_awaited_once()
        safe_default.assert_not_awaited()

    @pytest.mark.parametrize(
        "overrides",
        [
            {"provider_message_id": "\ud800"},
            {"from_number": "\ud800"},
            {"channel": "\ud800"},
            {"received_at_ms": 10**30},
        ],
        ids=["provider id", "from number", "channel", "received time"],
    )
    async def test_an_approval_is_recorded_whatever_its_provider_fields(
        self, tmp_path, overrides
    ):
        # The enrolled approver's text; a sender or channel that is not theirs
        # is refused, and its decision is still recorded.
        fields = {
            "body": "YES-{code}",
            "channel": "sms",
            "from_number": APPROVER,
            "received_at_ms": 1,
            "provider_message_id": "m1",
            "ingress": PhoneIngress.MODEM,
        } | overrides
        theirs = not ({"from_number", "channel"} & set(overrides))
        result, action, _, decisions = await self._remote_dispatch(
            tmp_path,
            reply=InboundApprovalResponse(**fields),
        )
        assert result.approved is theirs
        assert action.await_count == int(theirs)
        assert decisions == 1

    @pytest.mark.parametrize("mode", ["local console", "remote"])
    async def test_a_listener_raising_cancelled_error_still_resolves(self, mode):
        config: dict[str, object] = {"operator_contact": "+2348000000000"}
        if mode == "local console":
            config["local_console_enabled"] = True
        d = ActionDispatcher(config=config)
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        listener = (
            "_listen_for_local_console_response"
            if mode == "local console"
            else "_listen_for_response"
        )
        with (
            patch.object(d, "_tier_c_comms_available", return_value=mode == "remote"),
            patch.object(
                d, listener, new=AsyncMock(side_effect=asyncio.CancelledError())
            ),
        ):
            result = await d.dispatch(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                _context(),
                _result(),
                approval_timeout_seconds=1,
            )
        assert result.approved is False
        action.assert_not_awaited()
        safe_default.assert_awaited_once()

    async def test_cancelling_the_dispatch_itself_is_not_a_listener_failure(self):
        # Shutdown cancelling a pending approval is not treated as a failed
        # listener: no safe default runs because of it. Whether dispatch
        # propagates its own cancellation is decided elsewhere, so either it
        # raises or it answers with a result that records no operator decision.
        d = ActionDispatcher(config={"operator_contact": "+2348000000000"})
        safe_default = AsyncMock()
        d.register_executor("terminate_process", AsyncMock())
        d.register_executor("log_to_dashboard", safe_default)
        listening = asyncio.Event()

        async def _listen(*_: object, **__: object) -> str:
            listening.set()
            await asyncio.sleep(3600)
            return "NO"

        with (
            patch.object(d, "_tier_c_comms_available", return_value=True),
            patch.object(d, "_listen_for_response", new=_listen),
        ):
            task = asyncio.create_task(
                d.dispatch(
                    "terminate_process",
                    ActionTier.HARD_PHYSICAL,
                    _context(),
                    _result(),
                    approval_timeout_seconds=3600,
                )
            )
            await listening.wait()
            task.cancel()
            outcome: ActionResult | None = None
            with contextlib.suppress(asyncio.CancelledError):
                outcome = await task
        assert outcome is None or outcome.approved is None
        safe_default.assert_not_awaited()

    async def test_a_late_refusal_survives_an_indicator_fault(self):
        class _Gate:
            async def mark_proposal(self, _token: object, _proposal_id: str) -> None:
                return None

            async def reply_admitted(self, _token: object) -> bool:
                return False

        class _Indicator:
            def set_tier_c_pending(self, **_: object) -> None:
                return None

            def clear_tier_c_pending(self) -> None:
                raise RuntimeError("indicator broke")

            def __getattr__(self, _name: str):
                return lambda *_a, **_k: None

        d = ActionDispatcher(config={"operator_contact": "+2348000000000"})
        d._resource_gate = _Gate()  # type: ignore[assignment]
        d._status_indicator = _Indicator()  # type: ignore[assignment]
        action = AsyncMock()
        safe_default = AsyncMock()
        d.register_executor("terminate_process", action)
        d.register_executor("log_to_dashboard", safe_default)
        with (
            patch.object(d, "_tier_c_comms_available", return_value=True),
            patch.object(d, "_listen_for_response", new=_phone_reply(d, "YES-{code}")),
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value="P0000001",
            ),
        ):
            result = await d._approval_workflow(
                "terminate_process",
                ActionTier.HARD_PHYSICAL,
                on_target(_context(), FixedTarget()),
                _result(),
                "log_to_dashboard",
                1,
                gate_token=object(),
            )
        assert result.action_taken == "refused_late_approval"
        assert result.operator_response is None
        assert result.safe_default_used is False
        assert result.approved is True and result.executed is False
        action.assert_not_awaited()
        safe_default.assert_not_awaited()


class TestFirmwareProvenanceAtomicity:
    """The registration snapshot with approval provenance must be inserted
    in the SAME transaction as the action row, so a crash between logging
    and attestation cannot strand a pending action without provenance."""

    async def test_snapshot_is_in_the_initial_action_row_insert(self, tmp_path):
        from ori.state.store import StateStore

        store = StateStore(db_path=str(tmp_path / "state.db"))
        await store.open()
        try:
            snapshot = json.dumps(
                {
                    "device_id": "fw-1",
                    "approval_actor": "uid=3:dana",
                    "approval_reason": "commissioning",
                    "approved": True,
                },
                sort_keys=True,
            )
            # log_action_for_event is the single insert. The snapshot is a
            # parameter of THAT call, not a follow-up update.
            result = ActionResult(
                action_name="trip_relay",
                tier="D",
                executed=True,
                approved=None,
                action_taken="trip_relay",
                timestamp=1_760_000_000_000,
            )
            action_id = await store.log_action_for_event(
                result,
                trigger_name="dangerous_overcurrent",
                input_firmware_device_id="fw-1",
                input_firmware_registration=snapshot,
                attestation_pending=True,
                record_key=uuid.uuid4().hex,
            )

            # Read the raw column directly: it is already populated, with no
            # intervening write.
            row = await store._run_read(
                lambda conn, _id: conn.execute(
                    "SELECT input_firmware_registration FROM action_log WHERE id = ?",
                    (_id,),
                ).fetchone(),
                action_id,
            )
            assert row[0] == snapshot
        finally:
            await store.close()


class TestSnapshotBuildFailureIsContained:
    """A store read failure while building the provenance snapshot must not
    stop the action being logged. The evidence gap should fail visibly, not
    take the action record down with it."""

    async def test_action_is_still_logged_when_snapshot_build_raises(self):
        store = _mock_store()
        store.log_action_for_event = AsyncMock(return_value=101)
        # The snapshot build reads the firmware device; make it explode.
        store.get_firmware_device = AsyncMock(side_effect=RuntimeError("db down"))
        store.firmware_active_promotion_attribution = AsyncMock(return_value=None)

        reading = SensorReading(
            sensor_id="load-current",
            sensor_type="current_clamp",
            value=9.0,
            unit="ampere",
            timestamp=_ms(),
            quality=1.0,
            metadata={
                "source": "firmware",
                "firmware_device_id": "fw-1",
                "boot_id": 3,
                "seq": 7,
                "attestation": "attested",
                "posture": "sealed_flash",
            },
        )
        event = OriEvent.from_reading(reading, "dev-01")
        ctx = SkillContext(skill=FakeSkill(), event=event, state_store=store)

        d = ActionDispatcher()
        # Tier D executes immediately and logs; no attestor wired, so no
        # attestation is attempted -- we only assert the action was logged
        # despite the snapshot build failing.
        await d.dispatch(
            "trip_relay",
            ActionTier.SAFETY_CRITICAL,
            ctx,
            _result(),
        )
        await drained(d)

        store.log_action_for_event.assert_awaited()
        # The snapshot could not be built, so nothing spurious was logged.
        _, kwargs = store.log_action_for_event.await_args
        assert kwargs["input_firmware_registration"] == ""


class TestTierDIsIndependentOfEvidence:
    """Evidence unavailability must never prevent a physical safety action.

    Tier D fires before any LLM and cannot be disabled or overridden. Evidence
    is a record of what happened, not a precondition for it: a chain that will
    not open, an attestor that raises, or an anchor registration still waiting
    on a commissioning authorisation must not become the reason a relay failed
    to open. Attestation is append-after-log for exactly this reason -- the
    action executes first, and the record is written afterwards.

    Every test here asserts that attestation was actually attempted. Without a
    state store the dispatcher returns before it reaches the attestor, so a
    test that only checked ``executed`` would pass while exercising nothing.
    """

    @staticmethod
    def _attesting_context():
        store = _mock_store()
        store.set_action_attestation = AsyncMock(return_value=None)
        store.log_action_for_event = AsyncMock(return_value=7)
        store.get_firmware_device = AsyncMock(return_value=None)
        return SkillContext(skill=FakeSkill(), event=_event(), state_store=store), store

    async def test_tier_d_executes_when_the_attestor_raises(self):
        attempted: list[str] = []

        class _ExplodingAttestor:
            available = True
            public_key_hex = ""
            artifact_version = ""
            protocol_version = ""
            action_event_type = "SAFETY_ACTION_EXECUTED"
            atomic_freshness_available = False

            async def attest_action(self, row):
                attempted.append("attest")
                raise RuntimeError("evidence chain is unavailable")

        ctx, _store = self._attesting_context()
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher(evidence_attestor=_ExplodingAttestor())
        d.register_executor("trip_relay", mock_exec)

        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result()
        )
        await drained(d)

        assert attempted == ["attest"], "attestation was never attempted"
        assert result.executed is True
        assert result.tier == ActionTier.SAFETY_CRITICAL
        mock_exec.assert_awaited()

    async def test_tier_d_executes_when_attestation_returns_no_sequence(self):
        """A chain that answers but seals nothing is still not a veto."""
        attempted: list[str] = []

        class _SilentAttestor:
            available = True
            public_key_hex = ""
            artifact_version = ""
            protocol_version = ""
            action_event_type = "SAFETY_ACTION_EXECUTED"
            atomic_freshness_available = False

            async def attest_action(self, row):
                attempted.append("attest")
                return None

        ctx, store = self._attesting_context()
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher(evidence_attestor=_SilentAttestor())
        d.register_executor("trip_relay", mock_exec)

        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result()
        )
        await drained(d)

        assert attempted == ["attest"]
        assert result.executed is True
        store.set_action_attestation.assert_awaited()

    async def test_tier_d_executes_with_no_attestor_at_all(self):
        ctx, _store = self._attesting_context()
        mock_exec = AsyncMock(return_value=True)
        d = ActionDispatcher(evidence_attestor=None)
        d.register_executor("trip_relay", mock_exec)

        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result()
        )

        assert result.executed is True
        mock_exec.assert_awaited()

    async def test_attestation_runs_after_the_action_not_before(self):
        """Ordering is the invariant, not merely that both happen.

        If attestation preceded execution, a slow or wedged evidence path would
        delay a safety cutoff even when it eventually succeeded.
        """
        order: list[str] = []

        class _OrderingAttestor:
            available = True
            public_key_hex = ""
            artifact_version = ""
            protocol_version = ""
            action_event_type = "SAFETY_ACTION_EXECUTED"
            atomic_freshness_available = False

            async def attest_action(self, row):
                order.append("attest")
                return 1

        async def _executor(*args, **kwargs):
            order.append("execute")
            return True

        ctx, _store = self._attesting_context()
        d = ActionDispatcher(evidence_attestor=_OrderingAttestor())
        d.register_executor("trip_relay", _executor)

        await d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result())
        await drained(d)

        assert "attest" in order, "attestation was never attempted"
        assert order[0] == "execute", order


class TestWhichTiersReachEvidence:
    """Approved Tier C and all Tier D are attested, on the real dispatch path.

    Tier A and B are excluded because evidence exists for actions with physical
    consequence a third party may later need to reason about. Signing them would
    not merely be wasteful: it would dilute the chain with records nobody needs
    to verify, and make the gap count meaningless as a safety signal.
    """

    @staticmethod
    def _attestor(seen: list):
        class _Recording:
            available = True
            public_key_hex = ""
            protocol_version = "ori.evidence.v2"
            action_event_type = "SAFETY_ACTION_EXECUTED"
            atomic_freshness_available = False

            async def attest_action(self, row, *, reconciled: bool = False):
                seen.append((row.get("tier"), reconciled))
                return len(seen)

        return _Recording()

    @staticmethod
    def _ctx():
        store = _mock_store()
        store.set_action_attestation = AsyncMock(return_value=None)
        store.log_action_for_event = AsyncMock(return_value=3)
        store.get_firmware_device = AsyncMock(return_value=None)
        return SkillContext(skill=FakeSkill(), event=_event(), state_store=store), store

    async def test_an_unapproved_tier_c_resolution_is_never_offered(self):
        """A proposal that times out to its safe default has no licence.

        The row is logged, but never offered for signing. An approved Tier C
        action is signed through the real dispatch path in
        `tests/evidence/test_authority_snapshot.py`.
        """
        seen: list = []
        ctx, store = self._ctx()
        d = ActionDispatcher(
            evidence_attestor=self._attestor(seen),
            config={"approval_timeout_seconds": 0},
        )
        d.register_executor("close_gas_valve", AsyncMock(return_value=True))
        d.register_executor("log_to_dashboard", AsyncMock(return_value=True))

        await d.dispatch("close_gas_valve", ActionTier.HARD_PHYSICAL, ctx, _result())
        await drained(d)

        store.log_action_for_event.assert_awaited()
        tier_c_rows = [
            call.kwargs
            for call in store.log_action_for_event.await_args_list
            if call.args[0].tier == "C"
        ]
        assert tier_c_rows, "the Tier C resolution was never logged"
        assert all(not row["attestation_pending"] for row in tier_c_rows)
        assert "C" not in [tier for tier, _reconciled in seen]

    async def test_a_tier_d_action_is_signed_on_the_dispatch_path(self):
        seen: list = []
        ctx, _store = self._ctx()
        d = ActionDispatcher(evidence_attestor=self._attestor(seen))
        d.register_executor("trip_relay", AsyncMock(return_value=True))
        await d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result())
        await drained(d)
        assert ("D", False) in seen, "a Tier D action was not attested"

    @pytest.mark.parametrize(
        "tier", [ActionTier.INFORMATIONAL, ActionTier.SOFT_PHYSICAL]
    )
    async def test_a_non_attested_tier_is_never_signed(self, tier):
        seen: list = []
        ctx, _store = self._ctx()
        d = ActionDispatcher(evidence_attestor=self._attestor(seen))
        d.register_executor("alert_whatsapp", AsyncMock(return_value=True))
        d.register_executor("coap_command", AsyncMock(return_value=True))
        action = (
            "alert_whatsapp" if tier == ActionTier.INFORMATIONAL else "coap_command"
        )
        await d.dispatch(action, tier, ctx, _result())
        assert seen == [], f"tier {tier} reached the evidence path"

    async def test_the_attested_tier_matrix_is_exactly_c_and_d(self):
        """The matrix itself, independent of any dispatch."""
        from ori.security.evidence.policy import tier_requires_attestation

        assert tier_requires_attestation("C") is True
        assert tier_requires_attestation("D") is True
        assert tier_requires_attestation("A") is False
        assert tier_requires_attestation("B") is False
        # Case and whitespace must not change the answer: a tier read from a
        # skill file is untrusted input.
        assert tier_requires_attestation("d") is True
        assert tier_requires_attestation("") is False
        assert tier_requires_attestation("X") is False


class TestAttestationFailureIsRecordedNotSilent:
    """A gap that cannot be seen is indistinguishable from no gap."""

    async def test_a_failing_attestation_marks_the_row_failed(self):
        class _Failing:
            available = True
            public_key_hex = ""
            protocol_version = "ori.evidence.v2"
            action_event_type = "SAFETY_ACTION_EXECUTED"
            atomic_freshness_available = False

            async def attest_action(self, row, *, reconciled: bool = False):
                raise RuntimeError("chain unavailable")

        store = _mock_store()
        store.set_action_attestation = AsyncMock(return_value=None)
        store.log_action_for_event = AsyncMock(return_value=5)
        store.get_firmware_device = AsyncMock(return_value=None)
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)

        d = ActionDispatcher(evidence_attestor=_Failing())
        d.register_executor("trip_relay", AsyncMock(return_value=True))
        result = await d.dispatch(
            "trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result()
        )
        await drained(d)

        assert result.executed is True
        store.set_action_attestation.assert_awaited()
        statuses = [
            call.kwargs.get("status")
            for call in store.set_action_attestation.await_args_list
        ]
        assert "failed" in statuses, (
            "a failed attestation left no visible record; the gap is invisible"
        )

    async def test_an_attestation_returning_no_sequence_is_marked_failed(self):
        class _Silent:
            available = True
            public_key_hex = ""
            protocol_version = "ori.evidence.v2"
            action_event_type = "SAFETY_ACTION_EXECUTED"
            atomic_freshness_available = False

            async def attest_action(self, row, *, reconciled: bool = False):
                return None

        store = _mock_store()
        store.set_action_attestation = AsyncMock(return_value=None)
        store.log_action_for_event = AsyncMock(return_value=6)
        store.get_firmware_device = AsyncMock(return_value=None)
        ctx = SkillContext(skill=FakeSkill(), event=_event(), state_store=store)

        d = ActionDispatcher(evidence_attestor=_Silent())
        d.register_executor("trip_relay", AsyncMock(return_value=True))
        await d.dispatch("trip_relay", ActionTier.SAFETY_CRITICAL, ctx, _result())
        await drained(d)

        statuses = [
            call.kwargs.get("status")
            for call in store.set_action_attestation.await_args_list
        ]
        assert "failed" in statuses, (
            "a chain that sealed nothing was recorded as signed"
        )


class _RecordingSender:
    """A sender whose delivery outcome and reply timing the test decides."""

    def __init__(
        self, *, accept: bool, reply_after: float = 0.0, raise_first: bool = False
    ) -> None:
        self._accept = accept
        self._reply_after = reply_after
        self._raise_first = raise_first
        self.sent: list[tuple[str, str]] = []

    async def send(self, alert=None, to_number=None, **_kwargs) -> bool:
        self.sent.append((str(to_number), str(getattr(alert, "sms_body", ""))))
        if self._raise_first:
            self._raise_first = False
            raise RuntimeError("provider unreachable")
        return self._accept

    async def listen_for_response(self, from_number, timeout_seconds):
        await asyncio.sleep(self._reply_after)
        return None


class TestAnUnansweredApprovalSaysWhyItEnded:
    """Only a window that ran out is a timeout. An operator who was never told,
    or a reply channel that stopped listening, must not be reported to the
    secondary contact or recorded as an operator who did not answer."""

    SECONDARY = "+2348000000001"

    async def _dispatch(self, tmp_path, sender, *, timeout: int, local=False):
        store = StateStore(db_path=str(tmp_path / "state.db"))
        await store.open()
        config: dict[str, object] = {"secondary_contact": self.SECONDARY}
        if local:
            config["local_console_enabled"] = True
        else:
            config["operator_contact"] = "+2348000000000"
        dispatcher = ActionDispatcher(
            alert_sender=None if local else sender, config=config
        )
        context = _context(trigger_name="critical_fault")
        context.state_store = store

        async def approver_reply(_store, _approvers, _since, timeout_s, *_rest):
            # The enrolled approver's reply channel behaves as *sender*'s does.
            return await sender.listen_for_response(None, timeout_s)

        try:
            with patch(
                "ori.reasoning.action_dispatcher._dispatcher.next_approver_reply",
                approver_reply,
            ):
                outcome = await dispatcher.dispatch(
                    "terminate_process",
                    "C",
                    context,
                    _result(),
                    safe_default_action="log_to_dashboard",
                    approval_timeout_seconds=timeout,
                )
            await drained(dispatcher)

            def records(conn):
                decision = conn.execute(
                    "SELECT operator_decision, final_action_result_json "
                    "FROM tier_c_decision_log"
                ).fetchone()
                override = conn.execute("SELECT reason FROM override_log").fetchone()
                return decision[0], override[0], json.loads(decision[1])

            decision, override, self.final = await store._run_read(records)
        finally:
            await store.close()
        return outcome, decision, override

    def _escalations(self, sender) -> list[str]:
        return [body for to, body in sender.sent if to == self.SECONDARY]

    async def test_an_undelivered_request_is_not_reported_as_a_timeout(
        self, tmp_path, caplog
    ):
        sender = _RecordingSender(accept=False)
        outcome, decision, override = await self._dispatch(
            tmp_path, sender, timeout=300
        )

        assert outcome.approved is False and outcome.safe_default_used
        assert outcome.operator_response is None
        assert (decision, override) == ("undelivered", "undelivered")
        [escalation] = self._escalations(sender)
        assert "was not delivered" in escalation
        assert "timed out" not in escalation
        assert "in its 300s window (undelivered" in caplog.text
        assert "window_elapsed" not in caplog.text

    async def test_a_listener_that_stops_early_is_not_reported_as_a_timeout(
        self, tmp_path, caplog
    ):
        sender = _RecordingSender(accept=True)
        outcome, decision, override = await self._dispatch(
            tmp_path, sender, timeout=300
        )

        assert outcome.safe_default_used and outcome.operator_response is None
        assert (decision, override) == ("no_reply", "no_reply")
        [escalation] = self._escalations(sender)
        assert "could not receive a reply" in escalation
        assert "timed out" not in escalation
        assert "ended without a reply in its 300s window (listener_ended)" in (
            caplog.text
        )

    async def test_a_window_that_runs_out_is_a_timeout(self, tmp_path, caplog):
        sender = _RecordingSender(accept=True, reply_after=1.1)
        outcome, decision, override = await self._dispatch(tmp_path, sender, timeout=1)

        assert outcome.safe_default_used and outcome.operator_response is None
        assert (decision, override) == ("timeout", "timeout")
        [escalation] = self._escalations(sender)
        assert "timed out" in escalation
        assert "action='terminate_process'" in caplog.text
        assert "ended without a reply in its 1s window (window_elapsed)" in caplog.text

    async def test_a_local_console_that_stops_early_is_not_a_timeout(
        self, tmp_path, caplog
    ):
        with patch.object(
            ActionDispatcher,
            "_listen_for_local_console_response",
            AsyncMock(return_value=None),
        ):
            outcome, decision, override = await self._dispatch(
                tmp_path, None, timeout=300, local=True
            )

        assert outcome.safe_default_used
        assert (decision, override) == ("no_reply", "no_reply")
        assert "ended without a reply (listener_ended)" in caplog.text

    async def test_a_send_that_raises_is_recorded_as_undelivered(self, tmp_path):
        sender = _RecordingSender(accept=True, raise_first=True)
        outcome, decision, override = await self._dispatch(
            tmp_path, sender, timeout=300
        )

        assert outcome.safe_default_used and outcome.operator_response is None
        assert (decision, override) == ("undelivered", "undelivered")
        [escalation] = self._escalations(sender)
        assert "was not delivered" in escalation
        assert self.final["approval_delivery"]["error"] == "sender_raised"
