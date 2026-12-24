# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A Tier C decision records a safe default only where one was dispatched."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from typing import Any
from unittest.mock import patch

import pytest

from ori.network.events import OriEvent, ReasoningResult, SensorReading
from ori.reasoning._action_dispatch_tier import record_planned_outcome
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.dispatch_plan import (
    DispatchOutcome,
    PlannedAction,
    consumes_cooldown,
    resource_identity,
)
from ori.reasoning.elevator import SkillContext
from ori.reasoning.resource_gate import Contributor, ResourceGate
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor
from ori.state.store import StateStore
from tests.host_tier_c_approver import install
from tests.targets import FixedTarget
from tests.waiting import drained


@pytest.fixture(autouse=True)
def _enrolled_host_approver(monkeypatch: pytest.MonkeyPatch) -> None:
    """Host-state Tier C replies here come from an enrolled SMS approver."""
    install(monkeypatch)


PROPOSAL = "P0000001"
TARGET = "pid:4242"


class _HostSkill:
    name = "host-guard"
    version = "1.0.0"
    first_party = True
    config: dict[str, Any] = {}
    triggers: list[Any] = [{"name": "t", "requires_approval": True}]

    def __init__(self, tier: str) -> None:
        self.actions: dict[str, Any] = {
            "available": [{"name": "terminate_process", "tier": tier}],
            "defaults": {"t": ["terminate_process"]},
        }


def _event() -> OriEvent:
    return OriEvent.from_reading(
        SensorReading(
            sensor_id="cpu",
            sensor_type="cpu_percent",
            value=99.0,
            unit="percent",
            timestamp=int(time.time() * 1000),
            quality=1.0,
        ),
        "dev-01",
    )


class _Harness:
    def __init__(
        self, store: StateStore, *, evidence_attestor: Any = None, **config: Any
    ) -> None:
        self.store = store
        self.gate = ResourceGate()
        self.ran: list[str] = []
        self.dispatcher = ActionDispatcher(
            state_store=store,
            evidence_attestor=evidence_attestor,
            config={"operator_contact": "+2348000000000", **config},
        )
        self.dispatcher.bind_resource_gate(self.gate)

        async def terminate(*_a: Any, **_k: Any) -> bool:
            self.ran.append("terminate_process")
            return True

        async def log_default(*_a: Any, **_k: Any) -> bool:
            self.ran.append("log_to_dashboard")
            return True

        self.dispatcher.register_executor("terminate_process", terminate)
        self.dispatcher.register_executor("log_to_dashboard", log_default)
        self.dispatcher.register_resource_resolver(
            "terminate_process",
            lambda _context: FixedTarget(resource={"target": TARGET}),
        )

    async def displace(self) -> None:
        """What a Tier D arrival does to the proposal's resource at the gate."""
        identity = resource_identity("terminate_process", target=TARGET)
        assert identity is not None
        await self.gate.request(
            identity,
            "D",
            Contributor(
                skill_name="core",
                trigger_name="safety",
                action="terminate_process",
                dispatch_tier="D",
                tier_d_granted=True,
            ),
        )

    async def run(
        self,
        listen: Any,
        *,
        timeout: int = 5,
        tier: str = "C",
        local_console: bool = False,
    ) -> Any:
        listener = (
            "_listen_for_local_console_response"
            if local_console
            else "_listen_for_response"
        )
        with (
            patch.object(
                self.dispatcher,
                "_tier_c_comms_available",
                return_value=not local_console,
            ),
            patch.object(self.dispatcher, listener, new=listen),
            patch(
                "ori.reasoning.action_dispatcher._dispatcher._generate_proposal_id",
                return_value=PROPOSAL,
            ),
        ):
            outcome = await self.dispatcher.dispatch(
                action="terminate_process",
                tier=tier,
                context=SkillContext(
                    skill=_HostSkill(tier),
                    event=_event(),
                    state_store=self.store,
                    trigger_name="t",
                ),
                result=ReasoningResult(
                    text="cpu pinned",
                    tier="rule",
                    reasoning_source="rule",
                    model="m",
                    tokens_used=0,
                    latency_ms=0,
                ),
                safe_default_action="log_to_dashboard",
                approval_timeout=timeout,
            )
        await drained(self.dispatcher)
        return outcome

    def reply(self, verb: str) -> str:
        """A phone reply naming the live ask's code, as tier-c-approval/v2 requires."""
        return f"{verb}-{self.dispatcher._reply_codes.held(PROPOSAL)}"

    async def decision_rows(self) -> list[dict]:
        return await self.store.get_tier_c_decision_log()

    async def action_rows(self) -> list[dict]:
        return [
            row
            for row in await self.store.get_action_log()
            if row["action_name"] == "terminate_process"
        ]


async def _harness(tmp_path: Any, **kwargs: Any) -> _Harness:
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    return _Harness(store, **kwargs)


class TestALateRefusalUsesNoSafeDefault:
    @pytest.mark.parametrize("tier", ["C", "B"])
    async def test_a_displaced_approval_records_no_safe_default(self, tmp_path, tier):
        h = await _harness(tmp_path)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("YES")

        try:
            outcome = await h.run(listen, tier=tier)
            decisions = await h.decision_rows()
            actions = await h.action_rows()
        finally:
            await h.store.close()
        assert outcome.tier == tier
        assert outcome.action_taken == "refused_late_approval"
        assert outcome.approved is True
        assert outcome.executed is False
        assert outcome.safe_default_used is False
        assert h.ran == []
        assert len(decisions) == 1
        decision = decisions[0]
        assert decision["operator_decision"] == "approved"
        assert decision["operator_response"] is None
        assert decision["safe_default_used"] is False
        assert decision["action_executed"] is False
        assert decision["action_taken"] == "refused_late_approval"
        assert decision["final_action_result"]["approved"] is True
        assert decision["final_action_result"]["executed"] is False
        assert [
            (r["approved"], r["executed"], r["action_taken"], r["safe_default_used"])
            for r in actions
        ] == [(True, False, "refused_late_approval", False)]

    async def test_a_no_records_the_safe_default(self, tmp_path):
        h = await _harness(tmp_path)

        async def listen(**_k: Any) -> str:
            return h.reply("NO")

        try:
            outcome = await h.run(listen)
            decisions = await h.decision_rows()
            actions = await h.action_rows()
        finally:
            await h.store.close()
        assert outcome.safe_default_used is True
        assert h.ran == ["log_to_dashboard"]
        assert [row["safe_default_used"] for row in decisions] == [True]
        assert [row["safe_default_used"] for row in actions] == [True]

    async def test_no_reply_records_the_safe_default(self, tmp_path):
        h = await _harness(tmp_path)

        async def listen(**_k: Any) -> None:
            return None

        try:
            outcome = await h.run(listen)
            decisions = await h.decision_rows()
        finally:
            await h.store.close()
        assert outcome.safe_default_used is True
        assert h.ran == ["log_to_dashboard"]
        assert [row["safe_default_used"] for row in decisions] == [True]

    async def test_a_displaced_proposal_whose_reply_misses_the_deadline(self, tmp_path):
        # The YES lands after the window closed: the proposal times out and its
        # safe default runs, so that is what the record says.
        h = await _harness(tmp_path)

        async def listen(**_k: Any) -> str:
            await h.displace()
            await asyncio.sleep(2.5)
            return h.reply("YES")

        try:
            outcome = await h.run(listen, timeout=1)
            decisions = await h.decision_rows()
        finally:
            await h.store.close()
        assert outcome.approved is False
        assert outcome.safe_default_used is True
        assert h.ran == ["log_to_dashboard"]
        assert [row["safe_default_used"] for row in decisions] == [True]
        assert [row["operator_decision"] for row in decisions] == ["timeout"]

    async def test_a_refused_approval_is_not_turned_into_a_safe_default_by_a_busy_store(
        self, tmp_path
    ):
        h = await _harness(tmp_path)
        real = h.store.log_tier_c_decision
        attempts: list[bool] = []

        async def busy_once(**kwargs: Any) -> None:
            attempts.append(bool(kwargs["safe_default_used"]))
            if len(attempts) == 1:
                raise sqlite3.OperationalError("database is locked")
            await real(**kwargs)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("YES")

        try:
            with patch.object(h.store, "log_tier_c_decision", new=busy_once):
                outcome = await h.run(listen)
            decisions = await h.decision_rows()
        finally:
            await h.store.close()
        assert outcome.safe_default_used is False
        assert h.ran == []
        assert len(attempts) >= 2 and not any(attempts)
        assert [row["safe_default_used"] for row in decisions] == [False]

    async def test_a_store_that_refuses_the_decision_leaves_the_result_true_to_the_act(
        self, tmp_path
    ):
        h = await _harness(tmp_path)

        async def refused(**_k: Any) -> None:
            raise sqlite3.IntegrityError("refused")

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("YES")

        try:
            with patch.object(h.store, "log_tier_c_decision", new=refused):
                outcome = await h.run(listen)
            decisions = await h.decision_rows()
        finally:
            await h.store.close()
        assert outcome.safe_default_used is False
        assert outcome.action_taken == "refused_late_approval"
        assert h.ran == []
        assert decisions == []

    async def test_a_late_refusal_whose_decision_record_fails_reports_no_safe_default(
        self, tmp_path
    ):
        # A fault after the refusal returns the in-flight result, which is then
        # what the action log records.
        h = await _harness(tmp_path)
        defer = h.dispatcher._defer_record

        def failing_defer(write: Any, **kwargs: Any) -> None:
            label = kwargs.get("label", "")
            if isinstance(label, str) and label.startswith("tier_c_decision"):
                raise RuntimeError("decision record failed")
            defer(write, **kwargs)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("YES")

        try:
            with patch.object(h.dispatcher, "_defer_record", new=failing_defer):
                outcome = await h.run(listen)
            actions = await h.action_rows()
        finally:
            await h.store.close()
        assert outcome.action_taken == "refused_late_approval"
        assert outcome.operator_response is None
        assert outcome.approved is True and outcome.executed is False
        assert outcome.safe_default_used is False
        assert h.ran == []
        assert [
            (r["approved"], r["executed"], r["action_taken"], r["safe_default_used"])
            for r in actions
        ] == [(True, False, "refused_late_approval", False)]

    async def test_a_no_on_a_displaced_proposal_is_a_rejection(self, tmp_path):
        h = await _harness(tmp_path)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("NO")

        try:
            outcome = await h.run(listen)
            decisions = await h.decision_rows()
        finally:
            await h.store.close()
        assert outcome.approved is False
        assert outcome.safe_default_used is True
        assert h.ran == ["log_to_dashboard"]
        assert [
            (r["operator_decision"], r["safe_default_used"]) for r in decisions
        ] == [("rejected", True)]

    async def test_a_v1_token_on_a_displaced_proposal_is_still_a_rejection(
        self, tmp_path
    ):
        # A v1 token approves no Tier C action, so there is no approval for the
        # displacement to refuse late.
        h = await _harness(tmp_path, local_console_enabled=True)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return "TOKEN:abc"

        try:
            outcome = await h.run(listen, local_console=True)
            decisions = await h.decision_rows()
            actions = await h.action_rows()
        finally:
            await h.store.close()
        assert outcome.approved is False
        assert outcome.action_taken == "log_to_dashboard"
        assert outcome.safe_default_used is True
        assert outcome.operator_response == (
            "LOCAL:TOKEN_REJECTED:v1_token_is_not_approval"
        )
        assert h.ran == ["log_to_dashboard"]
        assert [
            (r["operator_decision"], r["safe_default_used"]) for r in decisions
        ] == [("rejected", True)]
        assert [r["approved"] for r in actions] == [False]

    async def test_a_late_refusal_is_a_refused_plan_that_spends_no_cooldown(
        self, tmp_path
    ):
        h = await _harness(tmp_path)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("YES")

        try:
            outcome = await h.run(listen)
        finally:
            await h.store.close()
        planned = PlannedAction(
            action="terminate_process",
            dispatch_tier="C",
            identity=None,
            tier_d_granted=False,
        )
        record_planned_outcome(planned, outcome)
        assert planned.outcome == DispatchOutcome.FULLY_REFUSED
        assert planned.refusal == "late_approval"
        assert consumes_cooldown(planned.outcome) is False


class TestALateRefusalIsAttestedAsApprovedAndNotExecuted:
    async def test_the_sealed_row_carries_the_approval_and_no_act(self, tmp_path):
        attestor = FirstPartyEvidenceAttestor(
            db_path=str(tmp_path / "evidence.db"),
            key_path=str(tmp_path / "evidence.key"),
            device_secret="install-secret-for-late-refusal-tests",
            device_id="dev-01",
        )
        assert await attestor.start()
        h = await _harness(tmp_path, evidence_attestor=attestor)

        async def listen(**_k: Any) -> str:
            await h.displace()
            return h.reply("YES")

        try:
            outcome = await h.run(listen)
            actions = await h.action_rows()
        finally:
            await h.store.close()
            attestor.close()
        assert outcome.approved is True and outcome.executed is False
        [row] = actions
        assert row["attestation_status"] == "signed"
        conn = sqlite3.connect(str(tmp_path / "evidence.db"))
        try:
            payloads = [
                json.loads(raw)
                for (raw,) in conn.execute(
                    "SELECT payload_json FROM evidence_chain WHERE event_type = ?",
                    (attestor.action_event_type,),
                )
            ]
        finally:
            conn.close()
        assert len(payloads) == 1
        payload = payloads[0]
        assert payload["authority"] == {
            "kind": "tier_c_approval",
            "proposal_id": PROPOSAL,
        }
        assert payload["approved"] is True
        assert payload["executed"] is False
        assert payload["action_taken"] == "refused_late_approval"
