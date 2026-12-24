# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The state every dispatcher seam shares: ``ActionDispatcher.__init__``.

``ActionDispatcher`` is composed over this class, as ``OriRuntime`` is over
``RuntimeCore``; every seam reads and writes the one instance's attributes.
The methods ``__init__`` calls live here with it, and so do the module-level
helpers more than one seam module reads.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final

from ori.actions.logger import LoggerAction
from ori.network.events import ActionResult
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.approval_ask import ApprovalAsk
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.elevator import SkillContext
from ori.reasoning.phone_replies import ReplyCodes
from ori.security.offline_tokens import (
    OfflineTierCTokenVerifier,
)
from ori.state.deferred_writer import AwaitedWrites, DeferredWriter
from ori.utils.bool_utils import is_truthy

#: Approvals whose outcome may be pending at once. The admission commit
#: reserves one slot each; at the ceiling a reply is not an approval.
_PENDING_OUTCOME_CEILING: Final = 64

# Records waiting for the store. A store that never answers must not grow this
# without limit; past it, a record is counted lost and reported, never waited
# for by an act.
_RECORD_QUEUE_CEILING = 1024


def _stamp_correlation_id(action_result: ActionResult, context: Any) -> None:
    """Carry the event's correlation id onto a result that has none."""
    event = getattr(context, "event", None)
    if action_result.correlation_id or event is None:
        return
    raw = getattr(event, "context", None)
    event_context = raw if isinstance(raw, dict) else {}
    action_result.correlation_id = str(event_context.get("correlation_id") or "")


@dataclass
class _RecordMeta:
    """What one dispatch's action-log row records, fixed before it acts."""

    key: str
    kind: str = "dispatch"
    contributed_to: str | None = None


class DispatcherCore:
    """Every attribute the dispatcher holds, set before any seam runs."""

    def __init__(
        self,
        state_store: Any = None,
        alert_sender: Any = None,
        tier_d_failure_notice: Callable[[str, str], Awaitable[object]] | None = None,
        offline_token_verifier: OfflineTierCTokenVerifier | None = None,
        status_indicator: Any = None,
        config: dict | None = None,
        evidence_attestor: Any = None,
        binding_seq_in_force: Callable[[], int | None] | None = None,
        authority_facts: Callable[[str | None], Any] | None = None,
        measured_time: Callable[[Any, str], str | None] | None = None,
        approvers: Callable[[], Any] | None = None,
    ) -> None:
        self._state_store = state_store
        # The run's approver registry service; while it is None, none approves.
        self._approvers = approvers
        # What the approval request's Measured line may say about a reading,
        # given the device timezone: None keeps the reading's own timestamp.
        # Supplied by the runtime, so nothing here reads where a reading came from.
        self._measured_time = measured_time
        # The commissioned binding in force when a physical action is logged,
        # looked up at the moment of logging so a revision between two actions
        # attributes each to the arrangement it was taken under.
        self._binding_seq_in_force = binding_seq_in_force
        # What a governed Tier C proposal binds: the commissioned zone, the
        # binding in force, the safety profile and the admission policy inputs.
        # None means no zone is commissioned, and no physical Tier C proposal
        # can be governed.
        self._authority_facts = authority_facts
        # Governed approvals whose outcome is not yet durably recorded, by the
        # monotonic time their dispatch began; those the store refused to
        # take while live; and the proposals this process holds a deadline for.
        self._pending_outcomes: dict[str, float] = {}
        # Outcomes the live runtime could not hold or has failed to append, by
        # proposal, with the zone and outcome they command: each blocks a later
        # proposal at creation as an unresolved uncertainty does.
        self._unknown_live: dict[str, tuple[str, str]] = {}
        self._append_failed: dict[str, tuple[str, str]] = {}
        self._proposal_deadlines: dict[str, float] = {}
        # The ask of each open proposal, so closing the proposal stops its resend.
        self._open_asks: dict[str, ApprovalAsk] = {}
        self._reply_codes = ReplyCodes()
        # Uncertain dispatches known to this process, by decision state, kept
        # in step with the store so health reads nothing.
        self._uncertain: dict[str, str] = {}
        # Why Tier C recovery at start did not complete, or "" when it did. Set,
        # no governed proposal is raised over proposals this process never read.
        self._tier_c_recovery_failed: str = ""
        # The monotonic clock a proposal's deadline is decided on. Wall time is
        # record and display data only.
        self._clock: Callable[[], float] = time.monotonic
        self._pending_ceiling: int = _PENDING_OUTCOME_CEILING
        self._alert_sender = alert_sender
        self._tier_d_failure_notice = tier_d_failure_notice
        self._offline_token_verifier = offline_token_verifier
        self._evidence_attestor = evidence_attestor
        self._config: dict = config or {}
        self._log_action_decisions = bool(
            self._config.get("log_action_decisions", True)
        )
        self._log_approval_workflow = bool(
            self._config.get("log_approval_workflow", True)
        )
        self._relay_b_c_enabled = bool(self._config.get("relay_enabled", False))
        self._local_console_enabled = bool(
            self._config.get("local_console_enabled", False)
        )
        self._local_console_poll_interval_ms = max(
            100, int(self._config.get("local_console_poll_interval_ms", 1000))
        )
        self._local_console_channel_id = str(
            self._config.get("local_console_channel_id", "local_console")
        )
        self._rejection_days = int(self._config.get("rejection_expiry_days", 30))
        scoped_replies = self._config.get("approval_require_scoped_replies", True)
        self._approval_require_scoped_replies = is_truthy(scoped_replies)
        self._policy_source = is_truthy(self._config.get("device_policy_enabled"))
        self._policy: DevicePolicy | None = self._no_policy()
        self._capability_posture: CapabilityPosture | None = None
        self._status_indicator = status_indicator
        self._sync_policy_led_state()
        self._logger_action = LoggerAction()
        self._inflight_tier_d_tasks: set[asyncio.Task[Any]] = set()
        # Records of acts, written after the act and never ahead of the next
        # one. The writer keeps them landing in the order the acts settled.
        self._records = DeferredWriter(
            "ActionDispatcher records", ceiling=_RECORD_QUEUE_CEILING
        )
        # Records an approval workflow waits on before it reports a decision.
        self._awaited = AwaitedWrites("ActionDispatcher decision records")
        self._records_awaiting = 0
        self._unsettled_at_close = 0
        # Operator decisions whose record the store never took. A lost decision
        # record is critical, not degraded: the operator's decision is what the
        # record exists to keep.
        self._decision_records_lost = 0
        # Records whose act was interrupted while its executor kept driving:
        # they wait for the executor rather than recording the interruption.
        self._held_by_executor: set[int] = set()
        # The gate is consulted here, at the last point before an executor runs,
        # rather than by whatever built the plan. A check that holds only
        # because an earlier check held is not a boundary: an action reaching
        # this method from any caller is admitted against the resource it
        # drives, or it does not run.
        self._resource_gate: Any = None
        self._binding_view: Any = None
        self._resource_resolvers: dict[str, Any] = {}
        self._executors: dict[str, Any] = {
            # Built-in fallback for test environments.
            # OriRuntime.start() overwrites this with a closure
            # that has the real config.device.id from the deployment.
            "log_to_dashboard": self._log_to_dashboard_executor,
        }

    def _no_policy(self) -> DevicePolicy | None:
        """None held with a policy source configured; else self-hosted."""
        return None if self._policy_source else DevicePolicy.unrestricted()

    def permits_app_notices(self) -> bool:
        """Whether the held policy turns the `app` channel on; off with none."""
        return self._policy is not None and self._policy.permits_app_notices()

    async def _log_to_dashboard_executor(
        self, action: str, context: SkillContext
    ) -> None:
        """Built-in executor for ``log_to_dashboard``.

        Used as the safe default for Tier C timeouts and operator rejections.
        Delegates to :class:`~ori.actions.logger.LoggerAction` so the fallback
        path is always auditable even when no external alert channel is wired.
        """
        device_id = context.event.device_id if context and context.event else "unknown"
        self._logger_action.log_override(
            action=action,
            override_type="safe_default",
            device_id=device_id,
        )

    def _sync_policy_led_state(self) -> None:
        if self._status_indicator is None:
            return
        if self._policy is None:
            self._status_indicator.set_policy_state("restricted")
            return
        if self._policy.is_expired:
            self._status_indicator.set_policy_state("restricted")
            return
        if self._policy.signature == "self_hosted":
            self._status_indicator.set_policy_state("normal")
            return
        if not (
            self._policy.relay_b_enabled
            and self._policy.relay_c_enabled
            and self._policy.cloud_llm_enabled
        ):
            self._status_indicator.set_policy_state("grace")
            return
        self._status_indicator.set_policy_state("normal")
