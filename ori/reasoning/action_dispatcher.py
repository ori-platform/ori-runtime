# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Action Dispatcher — the agent's executor.

Routes every :class:`~ori.network.events.ReasoningResult` to the appropriate
execution path based on its action tier:

- **Tier A** (Informational): execute immediately, no approval.
- **Tier B** (Soft Physical): execute immediately *unless* the matched
  trigger's ``requires_approval`` is ``True``, in which case run the approval
  workflow. The skill config is read only when no trigger has that name.
- **Tier C** (Hard Physical): approval workflow **always**.  No exception.
- **Tier D** (Safety-Critical): execute immediately, attempted before
  lower-authority work and subject to the resource gate.

Every dispatch attempt produces an :class:`~ori.network.events.ActionResult`
and is logged to the ``action_log`` table — even on failure.  A failed action
must never crash the runtime.
"""

import asyncio
import dataclasses
import datetime
import json
import logging
import secrets
import sqlite3
import string
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final

from ori.actions.alert_delivery import (
    AlertIntent,
    AlertSendReceipt,
    InboundApprovalResponse,
    OutboundAlert,
    build_outbound_alert,
    coerce_alert_send_receipt,
    receipt_audit_fields,
)
from ori.actions.logger import LoggerAction
from ori.network.events import (
    ActionResult,
    ActionTier,
    OriEvent,
    ReasoningResult,
    event_received_at_ms,
)
from ori.network.producer_time import NOT_REPORTED, UNKNOWN, read_producer_time
from ori.policy.device_policy import DevicePolicy
from ori.reasoning.action_authority import authority_snapshot_json
from ori.reasoning.action_registry import (
    ACTION_REGISTRY,
    capability,
    enforce_minimum_tier,
    is_physical,
    is_safe_default_eligible,
    is_valid_tier,
)
from ori.reasoning.action_taken import (
    COALESCED,
    NO_EXECUTOR,
    NOT_PERFORMED,
    PROPOSAL_NOT_COMMITTED,
    SUPPRESSED,
    UNRECORDED_SUFFIX,
)
from ori.reasoning.approval_bounds import MAX_PROPOSAL_LIFETIME_S
from ori.reasoning.approval_replies import (
    classifiable_reply,
    classify_approval_response,
    storable_reply,
)
from ori.reasoning.capability_posture import CapabilityPosture
from ori.reasoning.dispatch_plan import (
    is_informational as plan_is_informational,
)
from ori.reasoning.dispatch_plan import resource_identity
from ori.reasoning.elevator import SkillContext
from ori.reasoning.resource_gate import Admission, Contributor
from ori.reasoning.tier_c_admission import (
    APPROVAL_BINDING_CHANGED,
    APPROVED_PENDING_DISPATCH,
    DISPATCH_FAILED,
    DISPATCH_NOT_PROVEN,
    DISPATCH_OUTCOME_UNKNOWN,
    DISPATCH_STARTED,
    EXECUTED,
    FEEDBACK_ENTRY_POINT,
    PROPOSAL_ABORTED_RESTART,
    PROPOSAL_BLOCKED_UNCERTAIN_OUTCOME,
    PROPOSAL_EXPIRED,
    PROPOSED,
    RECONCILE_REASONS,
    REJECTED,
    UNCERTAIN_STATES,
    AuthorityInputs,
    MalformedSnapshotError,
    build_snapshot,
    governed_outcome,
    safe_default_admitted,
    snapshot_bytes,
)
from ori.reasoning.tier_c_approvers import (
    admitted_as,
    approval_contacts,
    approver_registry,
    may_approve,
    next_approver_reply,
    sms_approvers,
)
from ori.reasoning.tier_c_settlement import (
    kept_after,
    refuse_before_act,
    schedule_dispatch_marker,
    settle_undispatched,
)
from ori.reasoning.tier_d_failure_notice import direct_failure_notice
from ori.security.evidence.first_party import (
    AUTHORITY_UNAVAILABLE_REASON,
    AuthorityUnavailableError,
)
from ori.security.evidence.policy import tier_requires_attestation
from ori.security.offline_tokens import (
    OfflineTierCTokenVerifier,
    ProposalClaims,
    TokenVerificationResult,
)
from ori.security.remote_commands.commands import extract_remote_command_payload
from ori.state.deferred_writer import DeferredWriter
from ori.utils.bool_utils import is_truthy
from ori.utils.time_utils import now_ms

APPROVAL_WINDOW_ELAPSED: Final = "window_elapsed"
APPROVAL_UNDELIVERED: Final = "undelivered"
APPROVAL_LISTENER_ENDED: Final = "listener_ended"

# The tier_c_decision_log and override_log value for each way an approval ends
# unanswered.
_APPROVAL_END_DECISION: Final[dict[str, str]] = {
    APPROVAL_WINDOW_ELAPSED: "timeout",
    APPROVAL_UNDELIVERED: "undelivered",
    APPROVAL_LISTENER_ENDED: "no_reply",
}
_APPROVAL_END_HEADLINE: Final[dict[str, str]] = {
    APPROVAL_WINDOW_ELAPSED: "Tier C approval timed out",
    APPROVAL_UNDELIVERED: "Tier C approval request was not delivered",
    APPROVAL_LISTENER_ENDED: "Tier C approval could not receive a reply",
}

#: Approvals whose outcome may be pending at once. The admission commit
#: reserves one slot each; at the ceiling a reply is not an approval.
_PENDING_OUTCOME_CEILING: Final = 64
#: Replies one proposal listens to before it closes unanswered. An operator
#: retypes a few times; a channel answering instantly with noise must not
#: hold the workflow in a loop.
_MAX_REPLIES_PER_PROPOSAL: Final = 20

logger = logging.getLogger(__name__)

_DEFAULT_APPROVAL_TIMEOUT = 300  # seconds
_DEFAULT_SAFE_DEFAULT_ACTION = "log_to_dashboard"
# How long the record writer waits on one signature. A signer that does not
# answer leaves its row pending for reconciliation rather than holding every
# record behind it.
_ATTESTATION_BOUND_S = 10.0
# Records waiting for the store. A store that never answers must not grow this
# without limit; past it, a record is counted lost and reported, never waited
# for by an act.
_RECORD_QUEUE_CEILING = 1024
_PROPOSAL_ID_ALPHABET = string.ascii_uppercase + string.digits
_TIER_RANK: dict[str, int] = {
    ActionTier.INFORMATIONAL: 1,
    ActionTier.SOFT_PHYSICAL: 2,
    ActionTier.HARD_PHYSICAL: 3,
    ActionTier.SAFETY_CRITICAL: 4,
}
_INPUT_ATTESTATION_GRADES = frozenset({"attested", "attested_dev", "unattested"})
_INPUT_POSTURES = frozenset({"development", "sealed_flash", "hardware_key"})


def _action_taken(
    action: str,
    *,
    executed: bool,
    suppressed: bool,
    missing_executor: bool,
) -> str:
    """What actually happened, which is not always what was asked for.

    Naming the action is a claim that it was taken, so it is made only when an
    executor ran and reported success. The two non-execution causes stay
    distinguishable because they need different remedies: a suppressed action
    was a deliberate non-action, a missing executor is a capability the
    deployment does not have, and a bare empty string is an executor that ran
    and failed.
    """
    if executed:
        return action
    if suppressed:
        return SUPPRESSED
    if missing_executor:
        return NO_EXECUTOR
    return ""


def _generate_proposal_id(length: int = 8) -> str:
    """Generate a short human-readable identifier for a Tier C proposal."""
    return "".join(secrets.choice(_PROPOSAL_ID_ALPHABET) for _ in range(length))


def _input_attestation_evidence(context: Any) -> tuple[str, str]:
    """Receiver-derived trust grade and posture of the triggering reading.

    Firmware telemetry accepted by :class:`FirmwareTelemetryGate` carries
    ``metadata["attestation"]`` and ``metadata["posture"]``. All legacy/local
    HAL readings are explicit ``unattested`` inputs for evidence purposes
    rather than silently blank.
    """
    event = getattr(context, "event", None)
    reading = getattr(event, "reading", None)
    metadata = getattr(reading, "metadata", None)
    if not isinstance(metadata, dict):
        return "unattested", ""
    grade = str(metadata.get("attestation") or "").strip().lower()
    posture = str(metadata.get("posture") or "").strip().lower()
    if grade not in _INPUT_ATTESTATION_GRADES or posture not in _INPUT_POSTURES:
        return "unattested", ""
    if grade == "unattested":
        return "unattested", ""
    if grade == "attested_dev":
        if posture == "development":
            return "attested_dev", "development"
        return "unattested", ""
    if posture in {"sealed_flash", "hardware_key"}:
        return "attested", posture
    return "unattested", ""


def _input_firmware_freshness(context: Any) -> tuple[str, int, int]:
    """Layer 1 source freshness identity for atomic evidence attestation.

    These fields are receiver-derived from an already-accepted firmware
    reading. Missing or malformed values become the empty tuple, which
    forces the evidence path to use the normal runtime-only append.
    """
    event = getattr(context, "event", None)
    reading = getattr(event, "reading", None)
    metadata = getattr(reading, "metadata", None)
    if not isinstance(metadata, dict):
        return "", 0, 0
    if str(metadata.get("source") or "").strip().lower() != "firmware":
        return "", 0, 0
    firmware_device_id = str(metadata.get("firmware_device_id") or "").strip()
    try:
        boot_id = int(metadata.get("boot_id", 0))
        seq = int(metadata.get("seq", 0))
    except (TypeError, ValueError):
        return "", 0, 0
    if not firmware_device_id or boot_id <= 0 or seq <= 0:
        return "", 0, 0
    return firmware_device_id, boot_id, seq


def _record_label(action_result: ActionResult) -> str:
    """Identify an action row well enough to be named if it is lost."""
    return (
        f"action_log action={action_result.action_name} tier={action_result.tier} "
        f"executed={action_result.executed} approved={action_result.approved} "
        f"proposal_id={action_result.proposal_id or '-'} "
        f"taken={action_result.action_taken or '-'}"
    )


def _proposed_act_executed(result: Any) -> bool:
    """Whether the act the gate admitted ran, as a joined contributor reports it.

    After a NO, a timeout or any other end that is not an approval, `executed`
    says whether the non-actuating safe default ran. That is the holder's own
    record and never the proposed act: a contributor that joined the proposal
    must not report a physical act that did not happen.
    """
    return bool(getattr(result, "executed", False)) and not bool(
        getattr(result, "safe_default_used", False)
    )


def _stamp_correlation_id(action_result: ActionResult, context: Any) -> None:
    """Carry the event's correlation id onto a result that has none."""
    event = getattr(context, "event", None)
    if action_result.correlation_id or event is None:
        return
    raw = getattr(event, "context", None)
    event_context = raw if isinstance(raw, dict) else {}
    action_result.correlation_id = str(event_context.get("correlation_id") or "")


def _safe_int_or_none(value: Any) -> int | None:
    return value if type(value) is int and -(2**63) <= value < 2**63 else None


def _completed_at(context: Any) -> int:
    """Now, or the triggering event's time when the clock fails.

    Read only after the act, so no clock failure can keep an executor from running.
    """
    try:
        return now_ms()
    except Exception:
        at = getattr(getattr(context, "event", None), "timestamp", 0)
        return at if isinstance(at, int) else 0


def _cancelled_here(exc: BaseException) -> bool:
    """Whether *exc* is a cancellation of the running task itself, which must
    propagate. A CancelledError a listener raised of its own accord is a
    listener failure, like any other."""
    if not isinstance(exc, asyncio.CancelledError):
        return False
    task = asyncio.current_task()
    return task is None or task.cancelling() > 0


def _interrupted_result(
    exc: BaseException,
    action: str,
    tier: str,
    inner: asyncio.Task[ActionResult] | None,
) -> ActionResult:
    """What an interrupted dispatch records: the act that ran, or none.

    A Tier D executor that finished before the interruption reached its caller
    reports its own result; otherwise an exception may carry the act it ran.
    """
    if inner is not None and inner.done() and not inner.cancelled():
        if inner.exception() is None:
            return inner.result()
    acted = getattr(exc, "ori_acted", None)
    if isinstance(acted, ActionResult):
        return acted
    return ActionResult(
        action_name=action,
        tier=tier,
        executed=False,
        approved=None,
        action_taken="",
        timestamp=now_ms(),
    )


@dataclass
class _RecordMeta:
    """What one dispatch's action-log row records, fixed before it acts."""

    key: str
    kind: str = "dispatch"
    contributed_to: str | None = None


class _ApprovalProgress:
    """What an approval workflow has done so far, for its failure path."""

    def __init__(self) -> None:
        self.proposal_id: str | None = None
        self.acted: ActionResult | None = None
        # The decision `acted` carries out, and whether its record is queued:
        # a failure between the two must still leave the decision recorded.
        self.decision: str | None = None
        self.decision_queued = False
        self.started_at_ms: int | None = None
        self.approval_receipt: AlertSendReceipt | None = None


def _extract_structured_remote_command_text(
    response: str | None,
    *,
    channel: str,
    from_number: str,
) -> dict[str, Any] | None:
    """Return the command payload when a local approval reply is a command."""
    if response is None:
        return None
    payload = {"text": response}
    return extract_remote_command_payload(
        payload,
        channel=channel,
        from_number=from_number,
    )


def _tier_rank(tier: str) -> int:
    return _TIER_RANK.get(str(tier).upper(), 0)


class UngovernedActionError(RuntimeError):
    """Raised when an executor is registered for an action with no capability."""


def _holds_tier_d_authority(context: Any) -> bool:
    """Whether *context* carries proven first-party provenance.

    Tier D fires immediately with no approval and cannot be overridden, so it
    is granted rather than assumed. Only an explicit ``first_party is True`` on
    the skill counts: a missing attribute means the object did not come from
    ``SkillLoader`` and therefore never had its provenance established.
    """
    skill = getattr(context, "skill", None)
    if skill is None:
        return False
    return getattr(skill, "first_party", False) is True


class ActionDispatcher:
    """Routes reasoning results to execution paths based on action tier.

    Action executors (WhatsApp, SMS, relay, etc.) are registered via
    :meth:`register_executor`.  If no executor is registered for an action
    name, the action is logged as not-executed and the dispatcher moves on.

    Args:
        state_store: :class:`~ori.state.store.StateStore` for logging.
            Falls back to ``context.state_store`` at dispatch time if not set.
        alert_sender: Object with ``send(message: str, to_number: str) -> Awaitable``
            used to deliver approval messages. ``None`` disables the approval
            workflow (actions fall back to safe_default immediately).
        config: Dispatcher-level config dict.  Recognised keys:
            ``operator_contact`` (str), ``secondary_contact`` (str),
            ``approval_timeout_seconds`` (int), ``primary_alert_channel`` (str).
    """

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
        scoped_replies = self._config.get("approval_require_scoped_replies", True)
        self._approval_require_scoped_replies = is_truthy(scoped_replies)
        self._policy: DevicePolicy | None = DevicePolicy.unrestricted()
        self._capability_posture: CapabilityPosture | None = None
        self._status_indicator = status_indicator
        self._logger_action = LoggerAction()
        self._inflight_tier_d_tasks: set[asyncio.Task[Any]] = set()
        # Records of acts, written after the act and never ahead of the next
        # one. The writer keeps them landing in the order the acts settled.
        self._records = DeferredWriter(
            "ActionDispatcher records", ceiling=_RECORD_QUEUE_CEILING
        )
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

    # ── Public API ────────────────────────────────────────────────────────────

    def bind_resource_gate(self, gate: Any, binding: Any = None) -> None:
        """Admit physical acts through *gate*, resolved against *binding*."""
        self._resource_gate = gate
        self._binding_view = binding

    def register_resource_resolver(self, action: str, resolver: Any) -> None:
        """Say what *action* drives on this device, resolved per dispatch.

        An action whose target is chosen at dispatch time — a CoAP command named
        by the event, a process named by a hook — cannot have its resource read
        from static configuration. The resolver is registered beside the
        executor so one resolution answers both what will be driven and what was
        admitted; a second, independent guess is how every configured CoAP
        command came to be treated as one act.
        """
        self._resource_resolvers[action] = resolver

    def _resource_for(self, action: str, context: Any) -> Any:
        """What *action* drives here, or None when it drives nothing."""
        if self._resource_gate is None:
            return None
        binding = self._binding_view
        parts: dict[str, Any] = {}
        resolver = self._resource_resolvers.get(action)
        if resolver is not None:
            try:
                resolved = resolver(context)
            except Exception:
                logger.exception(
                    "ActionDispatcher: resource resolver failed for action=%r", action
                )
                resolved = None
            if isinstance(resolved, dict):
                parts = resolved
        return resource_identity(
            action,
            zone_identity_key=getattr(binding, "zone_identity_key", None),
            binding_revision=str(getattr(binding, "binding_revision", "") or ""),
            target=str(parts.get("target", "") or ""),
            coap_uri=str(parts.get("coap_uri", "") or ""),
            coap_parameters=tuple(parts.get("coap_parameters", ()) or ()),
        )

    def register_executor(self, action_name: str, executor: Any) -> None:
        """Register a callable for *action_name*.

        The callable must be an async function with signature::

            async def execute(action: str, context: SkillContext) -> None

        Registration is refused for an action with no entry in
        :data:`~ori.reasoning.action_registry.ACTION_REGISTRY`. Registering an
        executor is what makes an action capable of doing something, so it is
        also the moment the action must become governed. Leaving the two in
        step as a review convention would put a human where a check belongs:
        an ungoverned action has no tier floor and is treated as eligible to be
        a Tier C safe default, so a forgotten registry entry silently produces
        exactly the authority gap this registry exists to close.

        Args:
            action_name: The action identifier (e.g. ``'alert_whatsapp'``).
            executor: Async callable invoked when the action fires.

        Raises:
            UngovernedActionError: If *action_name* has no registry entry.
        """
        if capability(action_name) is None:
            raise UngovernedActionError(
                f"cannot register an executor for {action_name!r}: it has no "
                "entry in ori/reasoning/action_registry.py. Add one declaring "
                "its minimum tier, whether it actuates physically, and whether "
                "it may be a safe default — an executable action must be "
                "governed before it can run."
            )
        self._executors[action_name] = executor

    def update_policy(self, policy: DevicePolicy | None) -> None:
        """Update the active DevicePolicy.

        ``None`` resets to unrestricted self-hosted behaviour.
        """
        self._policy = policy if policy is not None else DevicePolicy.unrestricted()
        self._sync_policy_led_state()

    def update_capability_posture(self, posture: CapabilityPosture | None) -> None:
        self._capability_posture = posture

    def current_policy_version(self) -> int | None:
        if self._policy is None:
            return None
        return int(self._policy.policy_version)

    def get_policy_state_snapshot(self) -> dict[str, Any]:
        """Return current in-memory DevicePolicy state for diagnostics."""
        if self._policy is None:
            return {
                "available": False,
                "policy_version": None,
                "tier": None,
                "relay_b_enabled": None,
                "relay_c_enabled": None,
                "cloud_llm_enabled": None,
                "alert_sms_monthly_cap": None,
                "alert_whatsapp_monthly_cap": None,
                "valid_until": None,
                "issued_at": None,
                "is_expired": None,
            }
        return {
            "available": True,
            "policy_version": int(self._policy.policy_version),
            "tier": str(self._policy.tier),
            "relay_b_enabled": bool(self._policy.relay_b_enabled),
            "relay_c_enabled": bool(self._policy.relay_c_enabled),
            "cloud_llm_enabled": bool(self._policy.cloud_llm_enabled),
            "alert_sms_monthly_cap": self._policy.alert_sms_monthly_cap,
            "alert_whatsapp_monthly_cap": self._policy.alert_whatsapp_monthly_cap,
            "valid_until": int(self._policy.valid_until),
            "issued_at": int(self._policy.issued_at),
            "is_expired": bool(self._policy.is_expired),
        }

    def permits_relay_action(self, action_tier: str) -> bool:
        """Check if a relay action is permitted for the given tier based on DevicePolicy and config."""
        if action_tier == ActionTier.SAFETY_CRITICAL:
            return True  # Invariant 10: Tier D is never blocked
        if action_tier == ActionTier.INFORMATIONAL:
            return True  # Tier A informational always permitted
        active_policy = (
            self._policy if self._policy is not None else DevicePolicy.unrestricted()
        )
        return self._relay_b_c_enabled and active_policy.permits_action(action_tier)

    def permits_external_alert(
        self,
        *,
        channel: str,
        action_tier: str,
        current_month_count: int,
    ) -> bool:
        active_policy = (
            self._policy if self._policy is not None else DevicePolicy.unrestricted()
        )
        return active_policy.permits_external_alert(
            channel=channel,
            action_tier=str(action_tier).upper(),
            current_month_count=current_month_count,
        )

    def permits_alert_class(
        self, alert_class: str | None, *, action_tier: str = "A"
    ) -> bool:
        """Whether a customer preference leaves this alert class switched on."""
        active_policy = (
            self._policy if self._policy is not None else DevicePolicy.unrestricted()
        )
        return active_policy.permits_alert_class(
            alert_class, action_tier=str(action_tier).upper()
        )

    def get_inflight_tier_d_tasks(self) -> set[asyncio.Task[Any]]:
        """Return currently running Tier D execution tasks."""
        return {task for task in self._inflight_tier_d_tasks if not task.done()}

    def _track_tier_d_task(self, task: asyncio.Task[Any]) -> None:
        self._inflight_tier_d_tasks.add(task)
        task.add_done_callback(self._inflight_tier_d_tasks.discard)

    def pending_record_count(self) -> int:
        """Records not yet written: queued, or waiting on an act to settle."""
        return self._records.pending + self._records_awaiting

    def record_backlog(self) -> dict[str, int]:
        """What is waiting for the store, how long, what was lost, the ceiling."""
        return {
            "pending": self._records.pending,
            "unsettled": self._records_awaiting,
            "oldest_pending_age_ms": self._records.oldest_pending_age_ms(),
            "lost": self._records.lost,
            "unknown": self._records.unknown,
            "ceiling": self._records.ceiling,
        }

    def decision_records_lost(self) -> int:
        """Operator decisions whose record the store never took."""
        return self._decision_records_lost

    def _note_decision_lost(self) -> None:
        self._decision_records_lost += 1

    async def drain_records(self, timeout: float = 5.0) -> None:
        """Wait for deferred records to be written, for shutdown and tests.

        A record whose act has not settled — an approval still waiting on its
        operator — is not the store's to finish and is not waited for. One loop
        turn lets an act that has just returned hand its record over first.
        """
        await asyncio.sleep(0)
        await self._records.drain(timeout=timeout)

    async def abandon_records(self) -> int:
        """Stop writing; count records the store never took, and name the rest.

        Records of acts that have not settled are reported apart: nothing was
        lost by the store there, and when such an act settles later its record
        is reported once, not counted a second time.
        """
        unsettled = self._records_awaiting
        self._unsettled_at_close = unsettled
        if unsettled:
            logger.critical(
                "ActionDispatcher: %d act(s) had not settled at shutdown — an "
                "approval still open or an executor still driving — and were not "
                "recorded",
                unsettled,
            )
        lost = await self._records.close()
        if lost:
            logger.critical(
                "ActionDispatcher: %d action record(s) were never written — the "
                "store did not accept them before shutdown",
                lost,
            )
        return lost

    def _defer_record(
        self,
        write: Callable[[], Awaitable[None]],
        *,
        after: asyncio.Future[Any] | None = None,
        label: Callable[[], str] | str = "",
        report: bool = False,
        on_lost: Callable[[], None] | None = None,
    ) -> None:
        """Write a record after *after* settles, off the path of every act.

        Opened before the act runs, so the shutdown drain already counts it
        while the executor is still driving. One writer takes records in the
        order they became writable and retries a store that is busy or locked,
        so a record that cannot land yet holds the ones behind it rather than
        being overtaken. *label* names the record if it is lost; with *report*
        every such loss is logged with it.
        """

        def name() -> str:
            return label() if callable(label) else label

        if after is None:
            self._records.submit(write, label=name(), report=report, on_lost=on_lost)
            return
        self._records_awaiting += 1

        def settled(future: asyncio.Future[Any]) -> None:
            if self._records_awaiting > 0:
                self._records_awaiting -= 1
            if future.cancelled():
                return
            if self._records.closed and self._unsettled_at_close > 0:
                # Already reported as unsettled at shutdown: said once, not
                # counted again as a store loss.
                self._unsettled_at_close -= 1
                logger.critical(
                    "ActionDispatcher: an act settled after shutdown and was not "
                    "recorded (%s)",
                    name(),
                )
                return
            self._records.submit(write, label=name(), report=report, on_lost=on_lost)

        after.add_done_callback(settled)

    async def _record(
        self,
        action_result: ActionResult,
        context: SkillContext,
        pending: asyncio.Future[ActionResult] | None,
    ) -> None:
        """Log *action_result* now, or hand it to its deferred record."""
        if pending is None:
            await self._log_action(action_result, context)
            return
        _stamp_correlation_id(action_result, context)
        if not pending.done():
            pending.set_result(action_result)

    def _record_after_holder(
        self,
        joined: ActionResult,
        context: SkillContext,
        record: asyncio.Future[ActionResult] | None,
        holder: Any,
    ) -> None:
        """Hand a contributor's row to the writer once its holder's row is handed over.

        The writer takes records in the order they become writable, so the
        holder's row is written first, and a holder still deciding or still
        driving its executor never appears missing. The joiner itself does not
        wait: it has already returned.
        """
        if record is None:
            return
        _stamp_correlation_id(joined, context)
        holder_record = (
            holder.contributors[0].record_future
            if holder is not None and holder.contributors
            else None
        )
        if not isinstance(holder_record, asyncio.Future) or holder_record.done():
            if not record.done():
                record.set_result(joined)
            return
        self._held_by_executor.add(id(record))

        def settle(_finished: Any) -> None:
            self._held_by_executor.discard(id(record))
            if not record.done():
                record.set_result(joined)

        holder_record.add_done_callback(settle)

    async def _log_tier_d_override_for(
        self, meta: _RecordMeta, action: str, context: SkillContext
    ) -> None:
        """The override entry of an autonomous Tier D dispatch, never a contributor's.

        Read when written, after the act settles: a request that joined an act
        another dispatch held dispatched nothing autonomously.
        """
        if meta.kind == "dispatch":
            await self._log_tier_d_override(action, context)

    async def _log_tier_d_override(self, action: str, context: SkillContext) -> None:
        """Record an autonomous Tier D dispatch in the override log."""
        store = self._resolve_state_store(context)
        if store is None or not hasattr(store, "log_override"):
            return
        await store.log_override(
            trigger_name=context.event.sensor_id if context.event else "",
            action=action,
            reason="autonomous_tier_d_safety_action",
            operator_response=None,
            override_type="autonomous_tier_d",
            device_id=context.event.device_id if context.event else "unknown",
        )

    def _vet_safe_default(self, safe_default_action: str) -> str:
        """Return a safe default that is actually safe.

        The safe default executes with no approval when a Tier C proposal is
        refused or times out. An actuating action in that slot inverts the
        approval workflow: saying NO would perform the physical action. Any
        ineligible name is replaced with the informational default rather than
        refused outright, so a Tier C rejection still records an outcome.
        """
        if is_safe_default_eligible(safe_default_action):
            return safe_default_action
        logger.error(
            "ActionDispatcher: %r is not eligible as a safe default — it can "
            "actuate, and a safe default runs without approval. Falling back "
            "to %r.",
            safe_default_action,
            _DEFAULT_SAFE_DEFAULT_ACTION,
        )
        return _DEFAULT_SAFE_DEFAULT_ACTION

    async def dispatch(
        self,
        action: str,
        tier: str,
        context: SkillContext,
        result: ReasoningResult,
        safe_default_action: str = _DEFAULT_SAFE_DEFAULT_ACTION,
        approval_timeout: int | None = None,
        approval_timeout_seconds: int | None = None,
    ) -> ActionResult:
        """Route *action* to the correct execution path for *tier*.

        Tier routing:

        - **D**: :meth:`_execute_immediately` — no approval, immediate.
        - **A**: :meth:`_execute_immediately`.
        - **B**: :meth:`_execute_immediately`, unless
          :meth:`_tier_b_requires_approval` holds for the matched trigger, in
          which case :meth:`_approval_workflow`.
        - **C**: :meth:`_approval_workflow` — always, no exception.

        All exceptions are caught.  An :class:`~ori.network.events.ActionResult`
        is always returned and logged.

        Args:
            action: Action name (e.g. ``'alert_whatsapp'``).
            tier: Action tier — ``'A'`` | ``'B'`` | ``'C'`` | ``'D'``.
            context: :class:`~ori.reasoning.elevator.SkillContext` carrying
                the skill, event, and state_store.
            result: The :class:`~ori.network.events.ReasoningResult` from
                the Intelligence Elevator.
            safe_default_action: Action to execute on Tier C approval timeout
                or NO response.  Overrides the dispatcher default.
            approval_timeout: Seconds to wait for operator approval before
                executing *safe_default_action*.
            approval_timeout_seconds: Backward-compatible alias for
                ``approval_timeout``.

        Returns:
            :class:`~ori.network.events.ActionResult` describing what happened.
        """
        # Normalise before any tier comparison. Case is not authority: a
        # lowercase 'd' must route to the safety-critical path, not fall
        # through the tier branches to be treated as something weaker.
        tier = str(tier).upper()

        # Refused before anything else looks at the tier. Both the skill
        # declaration guardrail and the registry floor rank an unrecognised
        # tier as 0, so either one would happily "raise" it to a real tier and
        # carry on — turning an unparseable value into an executable one. An
        # unknown tier is not a weak tier; it is an absence of authority.
        if not is_valid_tier(tier):
            logger.error(
                "ActionDispatcher: refusing action %r — unknown action tier %r. "
                "Valid tiers are A, B, C, D.",
                action,
                tier,
            )
            refusal = ActionResult(
                action_name=action,
                tier=str(tier),
                executed=False,
                approved=None,
                action_taken="refused_unknown_tier",
                timestamp=now_ms(),
                operator_response=None,
            )
            await self._log_action(refusal, context)
            return refusal

        # Tier D from a skill the runtime did not ship. The loader refuses these
        # at load, so reaching here means a Skill object was built some other
        # way; the tier is lowered into the approval workflow rather than
        # executed autonomously.
        #
        # Absence of the attribute is treated as absence of the grant. An
        # earlier version defaulted this to True so test doubles kept Tier D,
        # which made every skill-like object without the field trusted — test
        # convenience is not a reason to pick the permissive production default.
        # `Skill.first_party` already defaults to False and the loader sets it
        # explicitly for packaged skills, so anything that cannot prove
        # provenance simply does not have it.
        if tier == ActionTier.SAFETY_CRITICAL and not _holds_tier_d_authority(context):
            logger.error(
                "ActionDispatcher: lowering Tier D to Tier C for action %r — "
                "skill %r has no first-party provenance and cannot hold "
                "autonomous safety-critical authority",
                action,
                getattr(getattr(context, "skill", None), "name", "unknown"),
            )
            tier = ActionTier.HARD_PHYSICAL

        # Double-check against skill action capability tiers.
        # This is an escalation-only guardrail: it may raise a tier, never lower it.
        if context and hasattr(context, "skill") and hasattr(context.skill, "actions"):
            if "available" in context.skill.actions:
                for avail_action in context.skill.actions["available"]:
                    if avail_action.get("name") == action and avail_action.get("tier"):
                        defined_tier = str(avail_action["tier"]).upper()
                        if tier == ActionTier.SAFETY_CRITICAL:
                            break
                        incoming_rank = _tier_rank(tier)
                        defined_rank = _tier_rank(defined_tier)
                        if defined_tier == ActionTier.SAFETY_CRITICAL:
                            # Escalation into Tier D is not a safety measure —
                            # Tier D removes the approval workflow and fires
                            # immediately. Allowing the skill's action list to
                            # reach it turned "declare the relay as Tier D" into
                            # a way past the same approval the Tier A path was
                            # caught trying to skip. Tier D comes from the
                            # trigger, evaluated by the rule engine, and nowhere
                            # else. Capped at Tier C: still an escalation, still
                            # more operator authority, but inside the workflow.
                            defined_tier = ActionTier.HARD_PHYSICAL
                            defined_rank = _tier_rank(defined_tier)
                        if defined_rank > incoming_rank:
                            logger.debug(
                                "ActionDispatcher: escalating action %r from Tier %s to Tier %s "
                                "based on skill capability declaration",
                                action,
                                tier,
                                defined_tier,
                            )
                            tier = defined_tier
                        elif 0 < defined_rank < incoming_rank:
                            logger.warning(
                                "ActionDispatcher: refusing to downgrade action %r from Tier %s "
                                "to Tier %s from capability declaration",
                                action,
                                tier,
                                defined_tier,
                            )
                        break

        # The skill's own declaration has now been consulted. It is untrusted:
        # it arrives in the file this dispatcher exists to constrain. The
        # runtime-owned registry is applied afterwards so it always wins, and
        # it can only raise a tier — a skill declaring a relay action as Tier A
        # reaches the approval workflow anyway.
        registry_tier = enforce_minimum_tier(action, tier)
        if registry_tier != tier:
            logger.warning(
                "ActionDispatcher: raising action %r from Tier %s to Tier %s — "
                "the runtime action registry sets a minimum tier for this action, "
                "and the skill declaration does not override it",
                action,
                tier,
                registry_tier,
            )
            tier = registry_tier

        # A safe default runs without approval by definition — it is what
        # happens when the operator says NO or says nothing. Anything that can
        # actuate is therefore disqualified from the role.
        safe_default_action = self._vet_safe_default(safe_default_action)

        # Log autonomous Tier D dispatch to override_log before execution —
        # a safety-critical action firing without operator approval is itself
        # an override event that must be auditable.
        timeout_value = approval_timeout
        if timeout_value is None:
            timeout_value = (
                approval_timeout_seconds
                if approval_timeout_seconds is not None
                else _DEFAULT_APPROVAL_TIMEOUT
            )
        try:
            timeout_value = int(timeout_value)
        except (TypeError, ValueError):
            timeout_value = _DEFAULT_APPROVAL_TIMEOUT

        # Tier D Bypass and Policy restrictions for B/C relay actions
        # Decided by what the action drives, never by its name: every action
        # resolving to a protected-circuit outcome is the relay's, whatever a
        # skill calls it.
        if governed_outcome(action) is not None and tier in (
            ActionTier.SOFT_PHYSICAL,
            ActionTier.HARD_PHYSICAL,
        ):
            if not self.permits_relay_action(tier):
                # Persist explicit suppression audit before fallback rewrite so
                # the original attempted relay action is preserved in action_log.
                suppression_result = ActionResult(
                    action_name=action,
                    tier=tier,
                    executed=False,
                    approved=None,
                    action_taken=SUPPRESSED,
                    timestamp=now_ms(),
                    operator_response="policy_suppression",
                )
                await self._log_action(suppression_result, context)
                logger.warning(
                    "ActionDispatcher: %r suppressed for Tier %s due to relay.enabled or DevicePolicy restriction. Downgrading to safe default.",
                    action,
                    tier,
                )

                action = safe_default_action
                tier = ActionTier.INFORMATIONAL

        # Nothing that records an act runs ahead of it, or ahead of the next
        # one: a busy store or a signer that never returns would otherwise hold
        # a trip, and rows awaited inline queue on the store's write lock ahead
        # of the commit an approval waits on. Every act's records — for a
        # Tier D act the override entry an autonomous dispatch is, and for
        # every act its row — are opened here, before the act, so the shutdown
        # drain holds them while the executor is still driving; one bounded
        # writer writes them once there is something to write, and retries a
        # store that is busy or locked rather than losing them.
        opened: asyncio.Future[ActionResult] = (
            asyncio.get_running_loop().create_future()
        )
        record = opened
        meta = _RecordMeta(key=uuid.uuid4().hex)
        if tier == ActionTier.SAFETY_CRITICAL:
            # Deferred on the same settled result as the row, and registered
            # first, so it is written after the act and ahead of the row:
            # a record submitted now would race the executor for the store.
            self._defer_record(
                lambda: self._log_tier_d_override_for(meta, action, context),
                after=opened,
                label=f"override_log autonomous_tier_d action={action}",
            )
        self._defer_record(
            lambda: self._log_action(opened.result(), context, durable=True, meta=meta),
            after=opened,
            label=lambda: _record_label(opened.result()),
            report=True,
        )
        try:
            return await self._admit_and_run(
                action,
                tier,
                context,
                result,
                safe_default_action,
                timeout_value,
                record,
                meta,
            )
        finally:
            # A path that left without a result has nothing to record, as when
            # the dispatch is cancelled before it reached the gate.
            if (
                record is not None
                and not record.done()
                and id(record) not in self._held_by_executor
            ):
                record.cancel()

    async def _admit_and_run(
        self,
        action: str,
        tier: str,
        context: SkillContext,
        result: ReasoningResult,
        safe_default_action: str,
        timeout_value: int,
        record: asyncio.Future[ActionResult] | None,
        meta: _RecordMeta,
    ) -> ActionResult:
        """Admit *action* against its resource, run it, and record the attempt.

        A cancellation of the calling task during the attempt is re-raised once
        it is recorded, unless a Tier D executor is still driving.
        """
        # The task's own cancellation count, not the exception, decides: a
        # workflow may consume one to finish its records, and an executor may
        # raise CancelledError of its own accord without the task being cancelled.
        running = asyncio.current_task()
        baseline = running.cancelling() if running is not None else 0
        # Resource admission. Contention is decided on the resource an action
        # drives, never on its name: two names can be one act, and one name can
        # be two acts on different zones.
        identity = self._resource_for(action, context)
        gate = self._resource_gate
        if identity is None and gate is not None and not plan_is_informational(action):
            # The gate is configured and this action's resource could not be
            # established. Executing anyway is the one shape of failure this
            # boundary exists to prevent: an action that looks arbitrated and is
            # not. Only an action the registry proves inert legitimately has no
            # resource.
            logger.error(
                "ActionDispatcher: refusing action=%r at Tier %s — its resource "
                "could not be resolved, so it cannot be admitted against one",
                action,
                tier,
            )
            unresolved = ActionResult(
                action_name=action,
                tier=tier,
                executed=False,
                approved=None,
                action_taken="refused_unresolved_resource",
                timestamp=now_ms(),
            )
            await self._record(unresolved, context, record)
            return unresolved

        gate_token: Any = None
        # Bound before the branch that sets it: it is read below under a
        # `gate_token is not None` guard that happens to short-circuit today,
        # and a reader should not have to prove that to know this is safe.
        awaits_operator = False
        if identity is not None and gate is not None:
            contributor = Contributor(
                skill_name=str(
                    getattr(getattr(context, "skill", None), "name", "") or ""
                ),
                trigger_name=str(getattr(context, "trigger_name", "") or ""),
                action=action,
                dispatch_tier=tier,
                correlation_id=str(getattr(result, "correlation_id", "") or ""),
                tier_d_granted=tier == ActionTier.SAFETY_CRITICAL,
                record_key=meta.key,
                record_future=record,
            )
            awaits_operator = tier == ActionTier.HARD_PHYSICAL or (
                tier == ActionTier.SOFT_PHYSICAL
                and self._tier_b_requires_approval(context)
            )
            decision = await gate.request(
                identity, tier, contributor, awaits_operator=awaits_operator
            )

            if decision.admission == Admission.JOINED:
                # One physical act stands for several contributors. Execution is
                # merged; authority never is. This request performed nothing and
                # holds no licence, so it is recorded as a contributor naming the
                # holder it joined, never attested, and returns without waiting
                # on the holder's outcome, which is the holder's to record.
                holder = decision.token
                holder_key = (
                    holder.contributors[0].record_key
                    if holder is not None and holder.contributors
                    else ""
                )
                joined = ActionResult(
                    action_name=action,
                    tier=tier,
                    executed=False,
                    approved=None,
                    action_taken=COALESCED,
                    timestamp=now_ms(),
                )
                if holder_key:
                    meta.kind = "contributor"
                    meta.contributed_to = holder_key
                    self._record_after_holder(joined, context, record, holder)
                else:
                    # Every dispatch reserves a key, so this is unreachable; if it
                    # were not, nothing truthful could be written for the join.
                    logger.error(
                        "ActionDispatcher: action=%r joined a holder with no "
                        "record key; its contributor record is not written",
                        action,
                    )
                return joined

            if not decision.may_execute:
                if decision.safety_conflict:
                    # Nothing acts, so nothing is protected. Reported as its own
                    # condition rather than as a routine refusal, which would let
                    # a device that protects nothing look like one that decided.
                    logger.critical(
                        "ActionDispatcher: unresolved safety conflict on the "
                        "resource driven by action=%r — opposing Tier D outcomes "
                        "and neither can act",
                        action,
                    )
                else:
                    logger.warning(
                        "ActionDispatcher: refusing action=%r at Tier %s — %s",
                        action,
                        tier,
                        decision.reason,
                    )
                refusal = ActionResult(
                    action_name=action,
                    tier=tier,
                    executed=False,
                    approved=None,
                    action_taken=f"refused_{decision.reason}",
                    timestamp=now_ms(),
                )
                await self._record(refusal, context, record)
                return refusal

            gate_token = decision.token

        inner_task: asyncio.Task[ActionResult] | None = None
        try:
            if gate is not None and gate_token is not None and not awaits_operator:
                await gate.mark_running(gate_token)

            if tier == ActionTier.SAFETY_CRITICAL:
                if self._status_indicator is not None:
                    self._status_indicator.set_tier_d_firing()
                # Track Tier D work explicitly so runtime shutdown can drain it
                # without relying on fragile task attribute mutation.
                inner_task = asyncio.create_task(
                    self._execute_immediately(action, tier, context)
                )
                self._track_tier_d_task(inner_task)
                action_result = await asyncio.shield(inner_task)
                if self._status_indicator is not None:
                    self._status_indicator.clear_tier_d_firing()

            elif tier == ActionTier.INFORMATIONAL:
                action_result = await self._execute_immediately(action, tier, context)

            elif tier == ActionTier.SOFT_PHYSICAL:
                requires_approval = self._tier_b_requires_approval(context)
                if requires_approval:
                    action_result = await self._approval_workflow(
                        action,
                        tier,
                        context,
                        result,
                        safe_default_action,
                        timeout_value,
                        gate_token=gate_token,
                    )
                else:
                    action_result = await self._execute_immediately(
                        action, tier, context
                    )

            elif tier == ActionTier.HARD_PHYSICAL:
                # Always approval workflow — no exception, no config override.
                # A physical action is admitted under tier-c-approval/v1 on its
                # commissioned zone; a host-state action stays on the existing
                # workflow.
                if is_physical(action):
                    action_result = await self._governed_approval_workflow(
                        action,
                        context,
                        result,
                        safe_default_action,
                        timeout_value,
                        gate_token,
                    )
                else:
                    action_result = await self._approval_workflow(
                        action,
                        tier,
                        context,
                        result,
                        safe_default_action,
                        timeout_value,
                        gate_token=gate_token,
                    )

            else:
                if self._log_action_decisions:
                    logger.warning(
                        "ActionDispatcher: unknown action tier %r for action=%r — "
                        "treating as Tier A",
                        tier,
                        action,
                    )
                action_result = await self._execute_immediately(action, tier, context)

        except (Exception, asyncio.CancelledError) as exc:
            # asyncio.CancelledError is BaseException, not Exception.
            # We must catch it explicitly here so that a runtime shutdown
            # during a Tier D dispatch does not silently abandon the action.
            # For Tier D specifically, log at CRITICAL level.
            if tier == ActionTier.SAFETY_CRITICAL:
                logger.critical(
                    "ActionDispatcher: Tier D action=%r was interrupted "
                    "(%s) — physical safety action may not have executed. "
                    "Manual intervention may be required.",
                    action,
                    type(exc).__name__,
                )
            else:
                logger.exception(
                    "ActionDispatcher: unhandled exception dispatching "
                    "action=%r tier=%r",
                    action,
                    tier,
                )
            action_result = _interrupted_result(exc, action, tier, inner_task)
            if (
                tier == ActionTier.SAFETY_CRITICAL
                and self._status_indicator is not None
            ):
                self._status_indicator.clear_tier_d_firing()

        if gate is not None and gate_token is not None:
            if inner_task is not None and not inner_task.done():
                # The await was cancelled and the executor was shielded, so it
                # is still driving. Retiring here would free the resource while
                # a command is in flight, and the next arrival could issue the
                # opposite command to the same actuator. The command is
                # uncertain — not accepted, not failed — which is the state that
                # keeps an opposing outcome out until the driver reports.
                await gate.mark_uncertain(gate_token)
                inner_task.add_done_callback(
                    lambda finished: self._retire_when_settled(gate_token, finished)
                )
            else:
                await gate.retire(gate_token, _proposed_act_executed(action_result))

        if record is not None and inner_task is not None and not inner_task.done():
            self._record_when_executor_reports(
                record, inner_task, action_result, context
            )
            return action_result  # still driving: answered, never re-raised

        await self._record(action_result, context, record)
        if running is not None and running.cancelling() > baseline:
            raise asyncio.CancelledError  # recorded, then handed back to the canceller
        return action_result

    def _record_when_executor_reports(
        self,
        record: asyncio.Future[ActionResult],
        inner_task: asyncio.Task[ActionResult],
        interrupted: ActionResult,
        context: SkillContext,
    ) -> None:
        """Hold the row for a still-driving executor and record what it reports.

        What the dispatch can say now -- that it was interrupted -- is not what
        happened, so the row waits for the executor.
        """
        self._held_by_executor.add(id(record))

        def settle(finished: asyncio.Task[ActionResult]) -> None:
            self._held_by_executor.discard(id(record))
            if record.done():
                return
            settled = interrupted
            if not finished.cancelled() and finished.exception() is None:
                settled = finished.result()
            _stamp_correlation_id(settled, context)
            record.set_result(settled)

        inner_task.add_done_callback(settle)

    def _report_missing_executor(self, action: str, tier: str) -> None:
        if tier == ActionTier.SAFETY_CRITICAL:
            logger.critical(
                "ActionDispatcher: Tier D executor is not registered for action=%r. "
                "No physical safety action was taken.",
                action,
            )
        elif capability(action) is not None:
            # A governed action names something the runtime is supposed to be
            # able to do. Reaching dispatch without an executor is a capability
            # the deployment advertises and does not have, which DEBUG is the
            # wrong level to say.
            logger.error(
                "ActionDispatcher: no executor registered for governed "
                "action=%r (tier=%s) — nothing was executed",
                action,
                tier,
            )
        elif self._log_action_decisions:
            logger.info(
                "ActionDispatcher: no executor registered for action=%r — "
                "intent recorded, nothing executed",
                action,
            )

    async def _ask_operator(
        self,
        approval_alert: Any,
        recipients: str | tuple[str, ...],
        has_comms: bool,
        action: str,
        gate_token: Any,
        proposal_id: str,
    ) -> tuple[AlertSendReceipt, bool]:
        """Send the ask; return its receipt and whether a console listens.

        Accepted for delivery, or a listening console, counts as asked at the gate.
        """
        channel = str(self._config.get("primary_alert_channel", "sms"))
        receipt = AlertSendReceipt.refused(
            channel=channel, error="approval_not_submitted"
        )
        if isinstance(recipients, str):
            recipients = (recipients,) if recipients else ()
        sender = self._alert_sender if has_comms else None
        for to_number in recipients:
            if sender is None:
                break
            try:
                sent = coerce_alert_send_receipt(
                    await sender.send(alert=approval_alert, to_number=to_number),
                    fallback_channel=channel,
                )
            except Exception:
                logger.exception(
                    "ActionDispatcher: failed to send approval request for action=%r",
                    action,
                )
                sent = AlertSendReceipt.refused(channel=channel, error="sender_raised")
            receipt = receipt if receipt.accepted else sent
        console = bool(not has_comms and self._local_console_enabled)
        if (
            gate_token is not None
            and self._resource_gate is not None
            and (console or receipt.accepted)
        ):
            await self._resource_gate.mark_proposal(gate_token, proposal_id)
        return receipt, console

    def _retire_when_settled(self, token: Any, finished: Any) -> None:
        """Clear an uncertain command once its shielded executor finally reports."""
        if self._resource_gate is None:
            return
        # A cancelled executor reports nothing, which is not acceptance.
        accepted = (
            not finished.cancelled()
            and finished.exception() is None
            and _proposed_act_executed(finished.result())
        )
        task = asyncio.ensure_future(
            self._resource_gate.resolve_uncertain(token, accepted)
        )
        self._track_tier_d_task(task)

    @staticmethod
    def _tier_b_requires_approval(context: Any) -> bool:
        """Return True when the matched Tier B trigger explicitly requires approval."""
        trigger_name = str(getattr(context, "trigger_name", "") or "")
        skill = getattr(context, "skill", None)
        if skill is not None and trigger_name:
            for trigger in getattr(skill, "triggers", []):
                name = (
                    trigger.get("name")
                    if isinstance(trigger, dict)
                    else getattr(trigger, "name", None)
                )
                if name != trigger_name:
                    continue
                return bool(
                    trigger.get("requires_approval", False)
                    if isinstance(trigger, dict)
                    else getattr(trigger, "requires_approval", False)
                )

        if hasattr(context, "skill") and hasattr(context.skill, "config"):
            return bool(context.skill.config.get("requires_approval", False))
        return False

    # ── Built-in executors ────────────────────────────────────────────────────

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

    # ── Execution paths ───────────────────────────────────────────────────────

    async def _execute_immediately(
        self,
        action: str,
        tier: str,
        context: SkillContext,
    ) -> ActionResult:
        """Execute *action* without any approval step.

        If an executor is registered for *action*, it is called. A missing
        executor is a non-execution at every tier: the intent is recorded and
        nothing is reported as taken, because there was nothing to attempt.
        Tier D additionally fails loudly and escalates — a missing safety
        executor means the physical safety action did not happen.

        Args:
            action: Action name to execute.
            tier: Action tier (passed through to the result).
            context: Skill execution context.

        Returns:
            :class:`~ori.network.events.ActionResult`. ``executed`` is true only
            when an executor ran and returned something other than ``False``;
            ``action_taken`` names the action when it did, and otherwise says
            which kind of non-execution occurred — a deliberate suppression, a
            missing executor, or an executor that ran and failed.
        """
        # Tier D provenance, enforced independently of dispatch. This method is
        # the one that actually invokes executors, and it is reachable directly,
        # so it must not rely on dispatch having checked. Refusal rather than
        # downgrade: by this point there is no approval workflow left to fall
        # into, and executing a safety-critical actuation on behalf of a skill
        # that cannot prove the grant is the outcome being prevented. A
        # runtime-owned emergency path, if one is ever needed, belongs in a
        # distinct API rather than as a hole in this one.
        if tier == ActionTier.SAFETY_CRITICAL and not _holds_tier_d_authority(context):
            logger.critical(
                "ActionDispatcher: refusing Tier D execution of %r — no "
                "first-party provenance on skill %r. No physical safety action "
                "was taken.",
                action,
                getattr(getattr(context, "skill", None), "name", "unknown"),
            )
            refusal = ActionResult(
                action_name=action,
                tier=tier,
                executed=False,
                approved=None,
                action_taken="refused_tier_d_without_provenance",
                timestamp=now_ms(),
                operator_response=None,
            )
            await self._log_action(refusal, context)
            return refusal

        # Final gate before an executor runs. Dispatch already applied the
        # registry, but this is the only method that actually invokes physical
        # executors and every path converges here — approval, safe default,
        # Tier D, and direct callers. It refuses rather than raising the tier:
        # by this point the approval workflow has been passed or skipped, so
        # escalating would execute the action with the authority still missing.
        floor = enforce_minimum_tier(action, tier)
        if floor != tier:
            logger.error(
                "ActionDispatcher: refusing to execute %r at Tier %s — the "
                "runtime action registry requires at least Tier %s and the "
                "approval path for that tier was not taken",
                action,
                tier,
                floor,
            )
            refusal = ActionResult(
                action_name=action,
                tier=tier,
                executed=False,
                approved=None,
                action_taken="refused_below_minimum_tier",
                timestamp=now_ms(),
                operator_response=None,
            )
            await self._log_action(refusal, context)
            return refusal

        # False until an executor runs and reports success: a missing executor
        # must never report the action taken, or an approved Tier C action with
        # none seals an attestation that a circuit opened while nothing was driven.
        executed = False
        suppressed = False
        missing_executor = False
        not_performed = False
        try:
            executor = self._executors.get(action)
            if executor is not None:
                if self._log_action_decisions:
                    logger.info(
                        "ActionDispatcher: executing action %r (tier=%s)", action, tier
                    )
                maybe_ok = await executor(action, context)
                if maybe_ok == SUPPRESSED:
                    # Deliberate non-action: nothing was attempted and nothing
                    # went wrong, which is not what a bare False records.
                    suppressed = True
                elif maybe_ok == NOT_PERFORMED:
                    not_performed = True
                elif maybe_ok is not False:
                    executed = True
            else:
                missing_executor = True
                self._report_missing_executor(action, tier)
        except (Exception, asyncio.CancelledError) as exc:
            if tier == ActionTier.SAFETY_CRITICAL:
                logger.critical(
                    "ActionDispatcher: Tier D executor failed for action=%r — %s: %s",
                    action,
                    type(exc).__name__,
                    exc,
                )
            else:
                logger.exception(
                    "ActionDispatcher: executor raised for action=%r", action
                )
            executed = False

        if suppressed and tier == ActionTier.SAFETY_CRITICAL:
            # Unreachable by construction, since the preference gate exempts
            # Tier D at three layers, and refused here as well: a Tier D action
            # reporting itself suppressed would otherwise skip the escalation.
            logger.critical(
                "ActionDispatcher: action=%r reported itself suppressed at Tier D; "
                "treating it as a failure",
                action,
            )
            suppressed = False

        if not executed and not suppressed and tier == ActionTier.SAFETY_CRITICAL:
            logger.critical(
                "TIER D ACTION FAILED: action=%r could not execute. "
                "Physical safety action was not taken. "
                "Manual intervention required immediately.",
                action,
            )
            device_id = (
                getattr(context.event, "device_id", "unknown")
                if context and context.event
                else "unknown"
            )
            # Sent beside the next act, never ahead of it: a channel that does
            # not answer must not hold another trip. Tracked with Tier D work so
            # shutdown waits for it; `_emergency_sms` reports its own failure.
            self._track_tier_d_task(
                asyncio.get_running_loop().create_task(
                    self._emergency_sms(action, device_id),
                    name="tier-d-emergency-notice",
                )
            )

        return ActionResult(
            action_name=action,
            tier=tier,
            executed=executed,
            approved=None,  # no approval step for A/B/D
            action_taken=(
                NOT_PERFORMED
                if not_performed
                else _action_taken(
                    action,
                    executed=executed,
                    suppressed=suppressed,
                    missing_executor=missing_executor,
                )
            ),
            timestamp=_completed_at(context),
        )

    async def _approval_workflow(
        self,
        action: str,
        tier: str,
        context: SkillContext,
        result: ReasoningResult,
        safe_default_action: str,
        approval_timeout_seconds: int,
        gate_token: Any = None,
    ) -> ActionResult:
        """Run the approval workflow; whatever fails inside it, the proposal
        resolves. An act that already ran is reported as it ran; otherwise the
        safe default runs and nothing is approved."""
        progress = _ApprovalProgress()
        try:
            return await self._run_approval_workflow(
                action,
                tier,
                context,
                result,
                safe_default_action,
                approval_timeout_seconds,
                gate_token,
                progress=progress,
            )
        except (Exception, asyncio.CancelledError) as exc:
            if _cancelled_here(exc):
                if progress.acted is not None:
                    # The act already ran: its decision is recorded, or counted
                    # lost, before the cancellation leaves, and the act itself
                    # travels with it so the row says what happened.
                    if not progress.decision_queued:
                        self._record_decision_after_failure(
                            context=context,
                            result=result,
                            action=action,
                            progress=progress,
                            approval_timeout_seconds=approval_timeout_seconds,
                            safe_default_action=self._vet_safe_default(
                                safe_default_action
                            ),
                        )
                    setattr(exc, "ori_acted", progress.acted)  # noqa: B010
                raise
            logger.exception(
                "ActionDispatcher: approval workflow failed for action=%r "
                "proposal_id=%s; resolving it",
                action,
                progress.proposal_id,
            )
            if progress.acted is not None:
                if not progress.decision_queued:
                    self._record_decision_after_failure(
                        context=context,
                        result=result,
                        action=action,
                        progress=progress,
                        approval_timeout_seconds=approval_timeout_seconds,
                        safe_default_action=self._vet_safe_default(safe_default_action),
                    )
                return progress.acted
            resolved = await self._resolve_failed_approval(
                action,
                tier,
                context,
                self._vet_safe_default(safe_default_action),
                progress.proposal_id,
            )
            self._defer_tier_c_decision(
                store=self._resolve_state_store(context),
                context=context,
                result=result,
                action=action,
                action_result=resolved,
                operator_decision="approval_error",
                approval_started_at=progress.started_at_ms,
                approval_timeout_seconds=approval_timeout_seconds,
                safe_default_action=self._vet_safe_default(safe_default_action),
                approval_receipt=progress.approval_receipt,
            )
            return resolved

    def _record_decision_after_failure(
        self,
        *,
        context: SkillContext,
        result: ReasoningResult,
        action: str,
        progress: _ApprovalProgress,
        approval_timeout_seconds: int,
        safe_default_action: str,
    ) -> None:
        """Queue the decision an act already carried out, or count it lost."""
        assert progress.acted is not None
        try:
            self._defer_tier_c_decision(
                store=self._resolve_state_store(context),
                context=context,
                result=result,
                action=action,
                action_result=progress.acted,
                operator_decision=progress.decision or "approval_error",
                approval_started_at=progress.started_at_ms,
                approval_timeout_seconds=approval_timeout_seconds,
                safe_default_action=safe_default_action,
                approval_receipt=progress.approval_receipt,
            )
        except Exception:
            logger.exception(
                "ActionDispatcher: the decision for action=%r proposal_id=%s "
                "could not be queued; counted lost",
                action,
                progress.proposal_id,
            )
            self._note_decision_lost()
        progress.decision_queued = True

    def _defer_tier_c_decision(
        self,
        *,
        store: Any,
        context: SkillContext,
        result: ReasoningResult,
        action: str,
        action_result: ActionResult,
        operator_decision: str,
        approval_started_at: int | None,
        approval_timeout_seconds: int,
        safe_default_action: str,
        approval_receipt: AlertSendReceipt | None = None,
    ) -> None:
        """Queue the decision-log record of a Tier C end no operator decided."""
        channel = str(self._config.get("primary_alert_channel", "sms"))
        completed_at = now_ms()
        started_at = (
            completed_at if approval_started_at is None else approval_started_at
        )
        receipt = approval_receipt or AlertSendReceipt.refused(
            channel=channel, error="approval_not_submitted"
        )
        self._defer_record(
            lambda: self._log_tier_c_decision(
                store=store,
                context=context,
                result=result,
                action=action,
                action_result=action_result,
                operator_decision=operator_decision,
                approval_started_at=started_at,
                completed_at=completed_at,
                approval_timeout_seconds=approval_timeout_seconds,
                safe_default_action=safe_default_action,
                safe_default_used=bool(action_result.safe_default_used),
                approval_receipt=receipt,
                escalation_receipt=AlertSendReceipt.refused(
                    channel=channel, error="escalation_not_required"
                ),
                inbound_response=None,
                durable=True,
            ),
            label=(
                f"tier_c_decision action={action} "
                f"proposal_id={action_result.proposal_id or '-'} "
                f"decision={operator_decision}"
            ),
            report=True,
            on_lost=self._note_decision_lost,
        )

    async def _resolve_failed_approval(
        self,
        action: str,
        tier: str,
        context: SkillContext,
        safe_default_action: str,
        proposal_id: str | None,
    ) -> ActionResult:
        """Run the safe default for a proposal no decision was reached for."""
        # Naming the safe default claims it was taken; until it reports, the
        # row says what a failed executor's says.
        action_taken = ""
        executed = False
        try:
            inner = await self._execute_immediately(safe_default_action, tier, context)
            action_taken = inner.action_taken
            executed = inner.executed
        except Exception:
            logger.exception(
                "ActionDispatcher: safe default %r failed for proposal_id=%s",
                safe_default_action,
                proposal_id,
            )
        return ActionResult(
            action_name=action,
            tier=tier,
            executed=executed,
            approved=False,
            action_taken=action_taken,
            timestamp=now_ms(),
            operator_response="approval_error",
            proposal_id=proposal_id,
            safe_default_used=executed,
        )

    # ── Governed Tier C approval (tier-c-approval/v1) ─────────────────────────

    def action_records(self) -> dict[str, int | None]:
        """Tier C outcome records as runtime-health/v3 reports them.

        ``pending`` counts approved dispatches whose outcome is not yet durably
        recorded, ``outcome_unknown`` and ``dispatch_unproven`` the unresolved
        uncertain dispatches by state, ``lost`` their total, ``unknown_live``
        the outcomes this process could neither append nor claim durable, and
        ``ceiling`` the bound the admission commit reserves against.
        """
        oldest: int | None = None
        if self._pending_outcomes:
            oldest = int(
                (time.monotonic() - min(self._pending_outcomes.values())) * 1000
            )
        unknown = sum(
            1 for s in self._uncertain.values() if s == DISPATCH_OUTCOME_UNKNOWN
        )
        unproven = sum(1 for s in self._uncertain.values() if s == DISPATCH_NOT_PROVEN)
        return {
            "pending": len(self._pending_outcomes),
            "outcome_unknown": unknown,
            "dispatch_unproven": unproven,
            "lost": unknown + unproven,
            "ceiling": self._pending_ceiling,
            "unknown_live": len(self._unknown_live),
            "oldest_pending_age_ms": oldest,
        }

    def action_records_degrade_health(self) -> bool:
        """Whether the Tier C outcome records make the snapshot degraded."""
        records = self.action_records()
        return bool(
            (records["lost"] or 0) > 0
            or (records["unknown_live"] or 0) > 0
            or (records["pending"] or 0) >= self._pending_ceiling
            or self._tier_c_recovery_failed
        )

    def mark_tier_c_recovery_failed(self, reason: str) -> None:
        """Tier C recovery did not complete: no governed proposal is raised."""
        self._tier_c_recovery_failed = reason or "recovery_failed"
        logger.critical(
            "ActionDispatcher: Tier C recovery at start failed (%s); no physical "
            "Tier C proposal is raised until a start settles the previous "
            "process's proposals. Tier D is unaffected.",
            self._tier_c_recovery_failed,
        )

    def tier_c_outcome_held_live(self, zone_id: str, outcome: str) -> bool:
        """Whether this process holds an unappended outcome for *outcome* on *zone_id*.

        A live unknown, or an outcome the store has refused at least once,
        blocks a later proposal at creation as a durable uncertainty does.
        """
        held = set(self._unknown_live.values()) | set(self._append_failed.values())
        return (zone_id, outcome) in held

    def _governed_facts(self, zone_id: str | None = None) -> Any:
        """The commissioned facts a governed proposal binds, or None.

        With *zone_id*, the facts for that zone or None when it is not this
        device's; without, the zone a new proposal would bind.
        """
        if self._authority_facts is None:
            return None
        try:
            return self._authority_facts(zone_id)
        except Exception:
            logger.exception("ActionDispatcher: authority facts could not be read")
            return None

    def _authority_now(self, action: str, facts: Any) -> tuple[bytes, str] | None:
        """The current authority snapshot bytes and binding digest, or None."""
        outcome = governed_outcome(action)
        if facts is None or outcome is None:
            return None
        resource = str(getattr(facts, "resource_for", {}).get(outcome, "") or "")
        try:
            snapshot = build_snapshot(
                AuthorityInputs(
                    action=action,
                    outcome=outcome,
                    resource=resource,
                    zone_id=str(facts.zone_id),
                    zone_document=facts.zone_document,
                    binding_canonical_hash=str(facts.binding_digest),
                    safety_profile_digest=str(facts.safety_profile_digest or ""),
                    policy_inputs={
                        "release": {
                            "max_proposal_lifetime_s": MAX_PROPOSAL_LIFETIME_S,
                            "pending_outcome_ceiling": _PENDING_OUTCOME_CEILING,
                        },
                        "device_policy": self._policy_inputs(),
                        "deployment": dict(facts.deployment_inputs or {}),
                    },
                )
            )
        except MalformedSnapshotError:
            logger.exception(
                "ActionDispatcher: no authority snapshot can be built for %r", action
            )
            return None
        return snapshot_bytes(snapshot), snapshot["binding_digest"]

    def _policy_inputs(self) -> dict[str, Any]:
        policy = (
            self._policy if self._policy is not None else DevicePolicy.unrestricted()
        )
        return {
            "tier": policy.tier,
            "relay_c_enabled": bool(policy.relay_c_enabled),
            "policy_version": int(policy.policy_version),
            "relay_enabled": bool(self._relay_b_c_enabled),
        }

    def _governed_notify(self, action: str, context: Any, what: str) -> None:
        """Tell the operator what became of their proposal, beside the act."""
        contact = str(self._config.get("operator_contact", "") or "")
        if self._alert_sender is None or not contact:
            return
        device_id = str(getattr(getattr(context, "event", None), "device_id", "") or "")
        alert = build_outbound_alert(
            intent=AlertIntent.TIER_A_ALERT,
            sms_body=f"ORI: {what} (action {action}, device {device_id or 'unknown'}).",
            template_variables=(
                action,
                self._config.get("device_location") or device_id or "device",
                what,
            ),
        )
        sender = self._alert_sender

        async def send() -> None:
            try:
                await sender.send(alert=alert, to_number=contact)
            except Exception:
                logger.exception(
                    "ActionDispatcher: could not tell the operator: %s", what
                )

        self._track_tier_d_task(
            asyncio.get_running_loop().create_task(send(), name="approval-notice")
        )

    async def _close_now(
        self,
        store: Any,
        proposal_id: str,
        state: str,
        *,
        from_states: tuple[str, ...],
        reason: str = "",
        safe_default_action: str | None = None,
        outcome_json: dict[str, Any] | None = None,
        if_still_open: bool = False,
        closed_elsewhere: list[str] | None = None,
    ) -> bool:
        """Move the proposal row forward before the decision is reported.

        A terminal decision that precedes no act is awaited, with the safe-default
        intent in the same transaction, so the live result never says what the
        durable row does not. A store that stays busy is retried briefly; a
        close it will not take is a lost decision record, reported CRITICAL and
        counted for health, and the row is left for the next start to settle.
        With *if_still_open*, a row already moved on needed no close: not lost.
        A row recovery closed under the caller is recorded, its state put in
        *closed_elsewhere*.
        """
        if store is None or not hasattr(store, "advance_tier_c_proposal"):
            self._note_decision_lost()
            return False
        encoded = (
            json.dumps(outcome_json, sort_keys=True)
            if outcome_json is not None
            else None
        )
        delay = 0.05
        for attempt in range(6):
            try:
                moved = bool(
                    await store.advance_tier_c_proposal(
                        proposal_id,
                        state,
                        from_states=from_states,
                        reason=reason,
                        outcome_json=encoded,
                        safe_default_action=safe_default_action,
                    )
                )
                if moved:
                    return True
                # Refused: the row was elsewhere. Already holding the state is
                # the same decision recorded once; anything else is a decision
                # this process cannot claim.
                held = None
                if hasattr(store, "get_tier_c_proposal"):
                    row = await store.get_tier_c_proposal(proposal_id)
                    held = str(row["decision_state"]) if row is not None else None
                if held == state:
                    return True
                if if_still_open and held is not None:
                    return False
                if closed_elsewhere is not None and held == APPROVAL_BINDING_CHANGED:
                    closed_elsewhere.append(held)
                    return True
                logger.critical(
                    "ActionDispatcher: the decision %s of proposal %s was not recorded; "
                    "the row holds %s",
                    state,
                    proposal_id,
                    held,
                )
                self._note_decision_lost()
                return False
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if attempt == 5:
                    logger.critical(
                        "ActionDispatcher: the decision %s of proposal %s could not be "
                        "recorded (%s); the row is left for the next start to settle",
                        state,
                        proposal_id,
                        exc,
                    )
                    self._note_decision_lost()
                    return False
                await asyncio.sleep(delay)
                delay = min(delay * 2, 0.5)
        return False

    async def _close_unapproved(
        self,
        store: Any,
        proposal_id: str,
        state: str,
        reason: str,
        safe_default_action: str,
    ) -> tuple[str, bool]:
        """Record a rejection or expiry; the state the row holds, and whether
        it is recorded. A row recovery closed first keeps recovery's close."""
        if state not in (REJECTED, PROPOSAL_EXPIRED):
            return state, True
        elsewhere: list[str] = []
        recorded = await self._close_now(
            store,
            proposal_id,
            state,
            from_states=(PROPOSED,),
            reason=reason,
            safe_default_action=safe_default_action,
            closed_elsewhere=elsewhere,
        )
        return (elsewhere[0] if elsewhere else state), recorded

    async def _safe_default_intent(
        self,
        store: Any,
        proposal_id: str,
        safe_default_action: str,
        context: SkillContext,
        *,
        reason: str,
    ) -> ActionResult | None:
        """The proposal's one non-actuating safe default, attempted while pending.

        The intent row is the obligation: created here when the close did not
        create it, and attempted whenever it is still ``pending``, so a process
        that died between the row and the attempt leaves work the next start
        finishes rather than a record that says it was done. Returns what the
        safe default did, or None when this proposal's attempt was already made.
        """
        outcome = "pending"
        if store is not None and hasattr(store, "ensure_tier_c_safe_default_intent"):
            try:
                outcome = str(
                    await store.ensure_tier_c_safe_default_intent(
                        proposal_id, safe_default_action, reason=reason
                    )
                )
            except Exception:
                logger.exception(
                    "ActionDispatcher: the safe-default intent of proposal %s could "
                    "not be recorded; the safe default is attempted and not claimed "
                    "durable",
                    proposal_id,
                )
        if outcome != "pending":
            return None
        # Every attempt of the safe default names its proposal: the alert text
        # and the event context carry the identifier, so an alert and a log
        # record can be tied back to the decision they follow.
        event = getattr(context, "event", None)
        if event is not None:
            named = dataclasses.replace(
                event,
                context={
                    **(dict(event.context) if isinstance(event.context, dict) else {}),
                    "proposal_id": proposal_id,
                    "operator_message": (
                        f"ORI: proposal {proposal_id} {reason.replace('_', ' ')}; "
                        f"safe default {safe_default_action}."
                    ),
                },
            )
            context = dataclasses.replace(context, event=named)
        inner = await self._execute_immediately(
            safe_default_action, ActionTier.INFORMATIONAL, context
        )
        if store is not None and hasattr(store, "mark_tier_c_safe_default_intent"):
            done = "executed" if inner.executed else "failed"
            try:
                await store.mark_tier_c_safe_default_intent(proposal_id, done)
            except Exception:
                # Left pending: the next start attempts it again, which for an
                # alert is a duplicate the contract permits.
                logger.exception(
                    "ActionDispatcher: the safe default of proposal %s ran but its "
                    "intent could not be marked %s",
                    proposal_id,
                    done,
                )
        return inner

    async def _governed_approval_workflow(
        self,
        action: str,
        context: SkillContext,
        result: ReasoningResult,
        safe_default_action: str,
        approval_timeout_seconds: int,
        gate_token: Any,
    ) -> ActionResult:
        """Propose a physical Tier C act and admit the operator's reply to it.

        The proposal row is committed before the operator is asked. A reply
        becomes an approval only inside one store transaction that matches the
        binding and authority bytes, checks the same-outcome block, reserves the
        terminal record and claims any token; dispatch follows in this live
        attempt with nothing written ahead of the executor, and the outcome is
        appended afterwards. Expiry is decided on this process's monotonic
        clock. Whatever fails, the proposal resolves and nothing actuates
        without a committed approval.
        """
        tier = ActionTier.HARD_PHYSICAL
        store = self._resolve_state_store(context)
        device_id = context.event.device_id if context.event else "unknown"
        facts = self._governed_facts()
        outcome = governed_outcome(action)
        authority = self._authority_now(action, facts)
        if facts is None or outcome is None or authority is None:
            # A physical Tier C action with no commissioned zone is refused as a
            # proposal: no row, no ask, and only the informational default.
            logger.critical(
                "ActionDispatcher: refusing a Tier C proposal for %r — no commissioned "
                "zone and outcome to bind it to",
                action,
            )
            inner = await self._execute_immediately(
                safe_default_action, ActionTier.INFORMATIONAL, context
            )
            refusal = ActionResult(
                action_name=action,
                tier=tier,
                executed=False,
                approved=None,
                action_taken="refused_uncommissioned",
                timestamp=now_ms(),
                operator_response=None,
                safe_default_used=inner.executed,
            )
            self._defer_tier_c_decision(
                store=store,
                context=context,
                result=result,
                action=action,
                action_result=refusal,
                operator_decision="refused_uncommissioned",
                approval_started_at=None,
                approval_timeout_seconds=int(approval_timeout_seconds),
                safe_default_action=safe_default_action,
            )
            return refusal
        snapshot_now, binding_digest = authority
        if self._tier_c_recovery_failed:
            # The previous process's proposals were never read: a new proposal
            # could approve an outcome an unresolved one already commands.
            logger.critical(
                "ActionDispatcher: refusing a Tier C proposal for %r — Tier C recovery "
                "at start did not complete (%s)",
                action,
                self._tier_c_recovery_failed,
            )
            inner = await self._execute_immediately(
                safe_default_action, ActionTier.INFORMATIONAL, context
            )
            self._governed_notify(
                action,
                context,
                "no Tier C proposal can be raised: the runtime could not settle the "
                "previous process's proposals at start",
            )
            refusal = ActionResult(
                action_name=action,
                tier=tier,
                executed=False,
                approved=None,
                action_taken="refused_recovery_incomplete",
                timestamp=now_ms(),
                operator_response=None,
                safe_default_used=inner.executed,
            )
            self._defer_tier_c_decision(
                store=store,
                context=context,
                result=result,
                action=action,
                action_result=refusal,
                operator_decision="refused_recovery_incomplete",
                approval_started_at=None,
                approval_timeout_seconds=int(approval_timeout_seconds),
                safe_default_action=safe_default_action,
            )
            return refusal
        if not self.permits_relay_action(tier):
            # The deployment or the device policy withholds Tier C relay use.
            # Dispatch refused this already by class; this layer fails closed
            # on its own, before any proposal row exists.
            logger.warning(
                "ActionDispatcher: refusing a Tier C proposal for %r — relay use at "
                "Tier C is not permitted by relay.enabled or the device policy",
                action,
            )
            inner = await self._execute_immediately(
                safe_default_action, ActionTier.INFORMATIONAL, context
            )
            refusal = ActionResult(
                action_name=action,
                tier=tier,
                executed=False,
                approved=None,
                action_taken="refused_policy",
                timestamp=now_ms(),
                operator_response=None,
                safe_default_used=inner.executed,
            )
            self._defer_tier_c_decision(
                store=store,
                context=context,
                result=result,
                action=action,
                action_result=refusal,
                operator_decision="refused_policy",
                approval_started_at=None,
                approval_timeout_seconds=int(approval_timeout_seconds),
                safe_default_action=safe_default_action,
            )
            return refusal
        if not safe_default_admitted(safe_default_action):
            logger.error(
                "ActionDispatcher: %r cannot stand as a Tier C safe default; the "
                "proposal carries %r",
                safe_default_action,
                _DEFAULT_SAFE_DEFAULT_ACTION,
            )
            safe_default_action = _DEFAULT_SAFE_DEFAULT_ACTION

        lifetime_s = max(1, min(int(approval_timeout_seconds), MAX_PROPOSAL_LIFETIME_S))
        proposal_id = _generate_proposal_id()
        created_at_ms = now_ms()
        expires_at_ms = created_at_ms + lifetime_s * 1000
        deadline = self._clock() + lifetime_s
        self._proposal_deadlines[proposal_id] = deadline
        target = str(getattr(facts, "resource_for", {}).get(outcome, "") or "")
        skill_name = str(getattr(getattr(context, "skill", None), "name", "") or "")
        trigger_name = str(getattr(context, "trigger_name", "") or "")
        row = {
            "proposal_id": proposal_id,
            "device_id": device_id,
            "action": action,
            "target": target,
            "zone_id": str(facts.zone_id),
            "outcome": outcome,
            "event_id": str(getattr(context.event, "event_id", "") or ""),
            "skill_name": skill_name,
            "trigger_name": trigger_name,
            "safe_default_action": safe_default_action,
            "binding_digest": binding_digest,
            "authority_json": snapshot_now.decode("utf-8"),
            "created_at_ms": created_at_ms,
            "expires_at_ms": expires_at_ms,
        }
        if self._status_indicator is not None:
            self._status_indicator.set_tier_c_pending(
                has_comms=self._tier_c_comms_available()
            )
        try:
            return await self._run_governed_workflow(
                action,
                context,
                result,
                safe_default_action,
                lifetime_s,
                gate_token,
                store,
                row,
                deadline,
            )
        finally:
            self._proposal_deadlines.pop(proposal_id, None)
            if self._status_indicator is not None:
                try:
                    self._status_indicator.clear_tier_c_pending()
                except Exception:
                    logger.exception(
                        "ActionDispatcher: status indicator failed to clear Tier C pending"
                    )

    async def _run_governed_workflow(
        self,
        action: str,
        context: SkillContext,
        result: ReasoningResult,
        safe_default_action: str,
        lifetime_s: int,
        gate_token: Any,
        store: Any,
        row: dict[str, Any],
        deadline: float,
    ) -> ActionResult:
        tier = ActionTier.HARD_PHYSICAL
        proposal_id = str(row["proposal_id"])
        device_id = str(row["device_id"])
        zone_id = str(row["zone_id"])
        outcome = str(row["outcome"])
        created_at_ms = int(row["created_at_ms"])

        def resolved(
            *,
            executed: bool,
            approved: bool | None,
            action_taken: str,
            operator_response: str | None,
            safe_default_used: bool,
        ) -> ActionResult:
            return ActionResult(
                action_name=action,
                tier=tier,
                executed=executed,
                approved=approved,
                action_taken=action_taken,
                timestamp=now_ms(),
                operator_response=operator_response,
                proposal_id=proposal_id,
                safe_default_used=safe_default_used,
            )

        # 1. The proposal row, committed before anyone is asked. An outcome this
        #    process could not append or hold blocks it as a durable uncertainty
        #    would; one merely in flight is caught when the reply is admitted.
        creation, row = await self._commit_governed_proposal(
            action, store, row, deadline
        )
        proposal_id = str(row["proposal_id"])
        if creation != "committed":
            if creation == "blocked":
                logger.critical(
                    "ActionDispatcher: refusing a Tier C proposal for %r — an earlier "
                    "approved dispatch of %s on zone %s has an unresolved outcome",
                    action,
                    outcome,
                    zone_id,
                )
                self._governed_notify(
                    action,
                    context,
                    "proposal refused: an earlier outcome is unresolved",
                )
                taken = "refused_outcome_uncertain"
            else:
                logger.critical(
                    "ActionDispatcher: no Tier C proposal exists for %r — the store did "
                    "not commit it (%s); the safe default is attempted and nothing is "
                    "claimed durable",
                    action,
                    creation,
                )
                self._governed_notify(action, context, "proposal could not be recorded")
                taken = PROPOSAL_NOT_COMMITTED
            inner = await self._execute_immediately(
                safe_default_action, ActionTier.INFORMATIONAL, context
            )
            # No proposal was created, so no decision record exists for it
            # either: only the result and its action log row report the end.
            # A proposal the store could not commit makes no positive claim about
            # its safe default: the attempt is made and its outcome is unproven.
            return resolved(
                executed=False,
                approved=None,
                action_taken=taken,
                operator_response=None,
                safe_default_used=inner.executed if creation == "blocked" else False,
            )

        acted: ActionResult | None = None
        try:
            # 2. Ask the operator.
            has_comms = self._tier_c_comms_available()
            approvers = await self._approvers_asked(store, action, context, proposal_id)
            approval_alert = self._governed_approval_alert(
                context, result, action, device_id, proposal_id, lifetime_s
            )
            approval_receipt, local_console_mode = await self._ask_operator(
                approval_alert,
                approvers,
                has_comms,
                action,
                gate_token,
                proposal_id,
            )

            # 3. Listen, and admit.
            inbound: InboundApprovalResponse | None = None
            operator_response: str | None = None
            approval_end = ""
            decision_state = ""
            state_reason = ""
            replies = 0
            while True:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    approval_end = approval_end or APPROVAL_WINDOW_ELAPSED
                    break
                if replies >= _MAX_REPLIES_PER_PROPOSAL:
                    # A channel answering with noise cannot retire the proposal: it
                    # stays open to its deadline, listened to no faster than once a
                    # second.
                    if replies == _MAX_REPLIES_PER_PROPOSAL:
                        logger.warning(
                            "ActionDispatcher: proposal %s heard %d replies without a "
                            "decision; listening slows to one a second until it expires",
                            proposal_id,
                            replies,
                        )
                    await asyncio.sleep(1.0)
                window = max(1, int(remaining))
                reply, inbound, ended = await self._governed_listen(
                    store,
                    (approvers, int(row["created_at_ms"])),
                    window,
                    proposal_id,
                    local_console_mode,
                    approval_receipt,
                )
                if reply is None:
                    approval_end = ended
                    break
                replies += 1
                # Yield once per reply, so a channel that answers at once cannot
                # keep the loop from the rest of the runtime.
                await asyncio.sleep(0)
                operator_response = storable_reply(reply)
                if local_console_mode and operator_response is not None:
                    operator_response = f"LOCAL:{operator_response}"
                classified = classifiable_reply(reply)
                try:
                    kind = classify_approval_response(
                        classified,
                        proposal_id=proposal_id,
                        allow_offline_token=local_console_mode,
                        require_scoped=self._approval_require_scoped_replies,
                    )
                except Exception:
                    kind = "invalid"
                token_id = ""
                if kind == "token":
                    token_value = str(classified or "").split(":", 1)[1].strip()
                    verdict = TokenVerificationResult(False, "verifier_unavailable")
                    if self._offline_token_verifier is not None:
                        try:
                            verdict = self._offline_token_verifier.verify_tier_c_token(
                                token_value,
                                proposal=ProposalClaims(
                                    proposal_id=proposal_id,
                                    device_id=device_id,
                                    action=action,
                                    target=str(row["target"]),
                                    zone_id=zone_id,
                                ),
                            )
                        except Exception:
                            logger.exception(
                                "ActionDispatcher: offline token verification failed for %r",
                                action,
                            )
                    if store is not None and hasattr(
                        store, "log_offline_token_attempt"
                    ):
                        audit_store = store
                        audit_id = verdict.token_id
                        audit_ok = bool(verdict.approved)
                        audit_reason = verdict.reason
                        self._defer_record(
                            lambda: audit_store.log_offline_token_attempt(
                                token_id=audit_id,
                                device_id=device_id,
                                action=action,
                                approved=audit_ok,
                                reason=audit_reason,
                            ),
                            label=f"offline_token_audit token_id={audit_id}",
                        )
                    if not verdict.approved:
                        logger.warning(
                            "ActionDispatcher: offline token refused for proposal %s (%s)",
                            proposal_id,
                            verdict.reason,
                        )
                        self._governed_notify(
                            action,
                            context,
                            f"token refused for proposal {proposal_id} ({verdict.reason})",
                        )
                        operator_response = f"LOCAL:TOKEN_REJECTED:{verdict.reason}"
                        continue
                    kind = "approve"
                    token_id = verdict.token_id
                    operator_response = f"LOCAL:TOKEN_APPROVED:{token_id}"
                if kind == "invalid":
                    logger.warning(
                        "ActionDispatcher: invalid Tier C approval response for proposal %s",
                        proposal_id,
                    )
                    continue
                if kind == "reject":
                    decision_state = REJECTED
                    break
                # An affirmative reply: expiry, then admission, in one transaction.
                if self._clock() > deadline:
                    decision_state = PROPOSAL_EXPIRED
                    self._governed_notify(
                        action,
                        context,
                        f"proposal {proposal_id} had expired; not approved",
                    )
                    break
                # The proposal's own zone: the facts are re-read for it, so the
                # binding and authority in force are compared for that zone.
                authority = self._authority_now(action, self._governed_facts(zone_id))
                snapshot_now, binding_now = (
                    authority if authority is not None else (b"", "")
                )
                admission = "store_unavailable"
                if store is not None and hasattr(store, "admit_tier_c_approval"):
                    try:
                        admission = str(
                            await store.admit_tier_c_approval(
                                proposal_id,
                                binding_digest=binding_now,
                                authority_json=snapshot_now.decode("utf-8"),
                                reservation_ceiling=self._pending_ceiling,
                                ingress_channel=(
                                    inbound.channel
                                    if inbound is not None
                                    else (
                                        "local_console"
                                        if local_console_mode
                                        else "reply"
                                    )
                                ),
                                ingress_from=(
                                    inbound.from_number if inbound is not None else ""
                                ),
                                ingress_message_id=(
                                    inbound.provider_message_id
                                    if inbound is not None
                                    else ""
                                ),
                                operator_response=str(operator_response or ""),
                                offline_token_id=token_id,
                                **admitted_as(self._approvers, inbound),
                            )
                        )
                    except Exception:
                        logger.exception(
                            "ActionDispatcher: the approval of proposal %s could not be "
                            "committed; the reply is not an approval",
                            proposal_id,
                        )
                if admission == "committed":
                    acted = await self._dispatch_admitted(
                        action,
                        context,
                        store,
                        row,
                        gate_token,
                        deadline,
                        operator_response,
                    )
                    break
                if admission == "binding_changed":
                    decision_state = APPROVAL_BINDING_CHANGED
                    logger.critical(
                        "ActionDispatcher: proposal %s was answered under a changed binding "
                        "or authority; not approved, no physical action",
                        proposal_id,
                    )
                    self._governed_notify(
                        action,
                        context,
                        f"proposal {proposal_id} refused: the commissioned binding or "
                        "authority changed; a fresh proposal is required",
                    )
                    break
                if admission == "blocked":
                    decision_state = PROPOSAL_BLOCKED_UNCERTAIN_OUTCOME
                    logger.critical(
                        "ActionDispatcher: proposal %s refused at admission — an earlier "
                        "dispatch of %s on zone %s has an unresolved outcome",
                        proposal_id,
                        outcome,
                        zone_id,
                    )
                    self._governed_notify(
                        action,
                        context,
                        f"proposal {proposal_id} refused: an earlier outcome is unresolved",
                    )
                    break
                if admission == "duplicate" or admission.startswith("refused:"):
                    # Already admitted, or refused: either way it approves nothing.
                    logger.info("ActionDispatcher: %s reply %s", proposal_id, admission)
                    continue
                if admission == "token_replayed":
                    self._governed_notify(
                        action,
                        context,
                        f"token already used for proposal {proposal_id}",
                    )
                    operator_response = "LOCAL:TOKEN_REJECTED:replay_detected"
                    continue
                if admission.startswith("closed:"):
                    decision_state = admission.split(":", 1)[1]
                    break
                # reservation_unavailable or store_unavailable: the proposal stays
                # open and the operator is told to reply again while it lasts.
                logger.error(
                    "ActionDispatcher: the approval of proposal %s was not committed (%s); "
                    "it is not an approval",
                    proposal_id,
                    admission,
                )
                self._governed_notify(
                    action,
                    context,
                    f"approval {proposal_id} could not be recorded; reply again to approve",
                )
                state_reason = admission

            # 4. Resolve what did not dispatch.
            if acted is not None:
                action_result = acted
                operator_decision = "approved"
            else:
                if not decision_state:
                    decision_state = PROPOSAL_EXPIRED
                    if not approval_end:
                        approval_end = APPROVAL_WINDOW_ELAPSED
                decision_state, recorded = await self._close_unapproved(
                    store,
                    proposal_id,
                    decision_state,
                    state_reason or _APPROVAL_END_DECISION.get(approval_end, "")
                    if decision_state == PROPOSAL_EXPIRED
                    else state_reason,
                    safe_default_action,
                )
                safe = await self._safe_default_intent(
                    store,
                    proposal_id,
                    safe_default_action,
                    context,
                    reason=decision_state,
                )
                if decision_state == PROPOSAL_EXPIRED and approval_end:
                    await self._escalate_to_secondary(
                        action,
                        context,
                        result,
                        proposal_id=proposal_id,
                        safe_default_action=safe_default_action,
                        safe_default_executed=bool(safe is not None and safe.executed),
                        approval_end=approval_end,
                    )
                action_result = resolved(
                    executed=bool(safe is not None and safe.executed),
                    approved=False,
                    # An intent another attempt made is not this row's to claim.
                    action_taken=safe.action_taken if safe is not None else "",
                    operator_response=operator_response,
                    safe_default_used=bool(safe is not None and safe.executed),
                )
                operator_decision = (
                    "rejected"
                    if decision_state == REJECTED
                    else _APPROVAL_END_DECISION.get(approval_end, decision_state)
                    if decision_state == PROPOSAL_EXPIRED
                    else decision_state
                )
                if not recorded:
                    # The row does not hold this decision, so nothing reports it as
                    # durable: the safe default ran and the loss is counted.
                    operator_decision = f"{operator_decision}_unrecorded"
                    action_result = dataclasses.replace(
                        action_result,
                        action_taken=f"{decision_state}{UNRECORDED_SUFFIX}",
                    )
                if decision_state == REJECTED and operator_response is not None:
                    rejected_with = operator_response
                    self._defer_record(
                        lambda: self._store_rejection_pattern(
                            store=store,
                            action=action,
                            context=context,
                            operator_response=rejected_with,
                            durable=True,
                        ),
                        label=f"rejection_pattern action={action} proposal_id={proposal_id}",
                    )

            completed_at = now_ms()
            self._defer_record(
                lambda: self._log_tier_c_decision(
                    store=store,
                    context=context,
                    result=result,
                    action=action,
                    action_result=action_result,
                    operator_decision=operator_decision,
                    approval_started_at=created_at_ms,
                    completed_at=completed_at,
                    approval_timeout_seconds=lifetime_s,
                    safe_default_action=safe_default_action,
                    safe_default_used=bool(action_result.safe_default_used),
                    approval_receipt=approval_receipt,
                    escalation_receipt=AlertSendReceipt.refused(
                        channel=str(self._config.get("primary_alert_channel", "sms")),
                        error="escalation_not_required",
                    ),
                    inbound_response=inbound,
                    durable=True,
                ),
                label=(
                    f"tier_c_decision action={action} proposal_id={proposal_id} "
                    f"decision={operator_decision}"
                ),
                report=True,
                on_lost=self._note_decision_lost,
            )
            return action_result
        except Exception as exc:
            return await kept_after(self, store, row, exc, acted)
        finally:
            self._proposal_deadlines.pop(proposal_id, None)

    async def _commit_governed_proposal(
        self, action: str, store: Any, row: dict[str, Any], deadline: float
    ) -> tuple[str, dict[str, Any]]:
        """Whether the proposal row committed, and the row as last offered."""
        proposal_id = str(row["proposal_id"])
        zone_id = str(row["zone_id"])
        outcome = str(row["outcome"])
        creation = "store_unavailable"
        try:
            if self.tier_c_outcome_held_live(zone_id, outcome):
                creation = "blocked"
            elif store is not None and hasattr(store, "create_tier_c_proposal"):
                for _attempt in range(3):
                    try:
                        creation = str(
                            await store.create_tier_c_proposal(
                                registry=approver_registry(self._approvers), **row
                            )
                        )
                    except Exception:
                        logger.exception(
                            "ActionDispatcher: the proposal row for %r could not be committed",
                            action,
                        )
                        creation = "store_unavailable"
                        break
                    if creation != "duplicate":
                        break
                    # An identifier already in use: a fresh one, never the old row.
                    self._proposal_deadlines.pop(proposal_id, None)
                    proposal_id = _generate_proposal_id()
                    row = {**row, "proposal_id": proposal_id}
                    self._proposal_deadlines[proposal_id] = deadline
        finally:  # A cancellation too: only a committed row keeps its deadline.
            if creation != "committed":
                self._proposal_deadlines.pop(proposal_id, None)
        return creation, row

    async def _approvers_asked(
        self, store: Any, action: str, context: SkillContext, proposal_id: str
    ) -> tuple[str, ...]:
        """Every enrolled SMS approver; with none, the operator is told so."""
        approvers = await sms_approvers(store, self._approvers)
        if not approvers and self._tier_c_comms_available():
            self._governed_notify(
                action, context, f"no approver is enrolled for proposal {proposal_id}"
            )
        return approvers

    def _governed_approval_alert(
        self,
        context: SkillContext,
        result: ReasoningResult,
        action: str,
        device_id: str,
        proposal_id: str,
        lifetime_s: int,
    ) -> OutboundAlert:
        """The approval request for a committed governed proposal."""
        detected_at_ms = event_received_at_ms(context.event)
        message = self._format_approval_message(
            device_id=device_id,
            timestamp_ms=context.event.timestamp if context.event else detected_at_ms,
            result=result,
            action=action,
            timeout_seconds=lifetime_s,
            device_timezone=self._config.get("device_timezone", "Africa/Lagos"),
            proposal_id=proposal_id,
            received_at_ms=detected_at_ms,
            reading=context.event.reading if context.event else None,
        )
        approval_alert = build_outbound_alert(
            intent=AlertIntent.TIER_C_APPROVAL,
            sms_body=message,
            template_variables=(
                action,
                self._config.get("device_location") or device_id,
                self._format_local_time(
                    detected_at_ms,
                    self._config.get("device_timezone", "Africa/Lagos"),
                ),
                proposal_id,
                lifetime_s,
            ),
        )
        return approval_alert

    async def _governed_listen(
        self,
        store: Any,
        approvers: tuple[tuple[str, ...], int],
        window_seconds: int,
        proposal_id: str,
        local_console_mode: bool,
        approval_receipt: AlertSendReceipt,
    ) -> tuple[str | None, InboundApprovalResponse | None, str]:
        """One reply, or None with why the wait ended: from the local console,
        or from an enrolled approver (*approvers*: who, and since when)."""
        listen_started = time.monotonic()
        if local_console_mode:
            try:
                contact = str(self._config.get("operator_contact", "") or "")
                reply = await self._listen_for_local_console_response(
                    store=store,
                    from_number=contact or "local-operator",
                    timeout_seconds=window_seconds,
                    proposal_id=proposal_id,
                )
            except (Exception, asyncio.CancelledError) as exc:
                if _cancelled_here(exc):
                    raise
                logger.exception("ActionDispatcher: local console listener raised")
                reply = None
            if reply is None:
                return (
                    None,
                    None,
                    self._unanswered_approval_end(listen_started, window_seconds),
                )
            return reply, None, ""
        listen_task = asyncio.create_task(
            next_approver_reply(store, *approvers, window_seconds, self._clock),
            name=f"approval:{proposal_id}",
        )
        try:
            raw = await asyncio.wait_for(
                listen_task, timeout=float(window_seconds) + 1.0
            )
        except asyncio.TimeoutError:
            if not listen_task.done():
                listen_task.cancel()
            return None, None, APPROVAL_WINDOW_ELAPSED
        except (Exception, asyncio.CancelledError) as exc:
            if _cancelled_here(exc):
                raise
            logger.exception("ActionDispatcher: approval reply listener raised")
            return None, None, APPROVAL_LISTENER_ENDED
        if raw is None:
            if not approval_receipt.accepted:
                return None, None, APPROVAL_UNDELIVERED
            return (
                None,
                None,
                self._unanswered_approval_end(listen_started, window_seconds),
            )
        if isinstance(raw, InboundApprovalResponse):
            return raw.body, raw, ""
        return str(raw), None, ""

    async def _dispatch_admitted(
        self,
        action: str,
        context: SkillContext,
        store: Any,
        row: dict[str, Any],
        gate_token: Any,
        deadline: float,
        operator_response: str | None,
    ) -> ActionResult:
        """Dispatch a committed approval now, with nothing written ahead of it."""
        tier = ActionTier.HARD_PHYSICAL
        proposal_id = str(row["proposal_id"])

        def resolved(
            executed: bool, taken: str, safe_default_used: bool, at: int | None = None
        ) -> ActionResult:
            return ActionResult(
                action_name=action,
                tier=tier,
                executed=executed,
                approved=True,
                action_taken=taken,
                timestamp=now_ms() if at is None else at,
                operator_response=operator_response,
                proposal_id=proposal_id,
                safe_default_used=safe_default_used,
            )

        try:
            refused = await refuse_before_act(
                self, action, context, store, row, gate_token, deadline, resolved
            )
            if refused is not None:
                return refused
            schedule_dispatch_marker(self, store, proposal_id)
        except Exception:
            # The executor was never invoked: the row is settled now, as a
            # restart would settle it, and the operator told.
            return await settle_undispatched(
                self, action, context, store, row, resolved
            )
        try:
            inner = await self._execute_immediately(action, tier, context)
        except (Exception, asyncio.CancelledError) as exc:
            if _cancelled_here(exc):
                # The executor may still be driving; the outcome is unknown.
                try:
                    self._record_outcome(
                        store, row, DISPATCH_OUTCOME_UNKNOWN, {"interrupted": True}
                    )
                except Exception:
                    logger.exception(
                        "ActionDispatcher: the outcome of cancelled proposal %s "
                        "could not be recorded",
                        proposal_id,
                    )
                raise
            logger.exception(
                "ActionDispatcher: executor raised for proposal %s", proposal_id
            )
            try:
                self._record_outcome(
                    store, row, DISPATCH_OUTCOME_UNKNOWN, {"raised": type(exc).__name__}
                )
            except Exception:
                logger.exception(
                    "ActionDispatcher: the outcome of proposal %s could not be "
                    "recorded; the result is kept",
                    proposal_id,
                )
            return resolved(
                False, DISPATCH_OUTCOME_UNKNOWN, False, _completed_at(context)
            )
        if inner.executed:
            state = EXECUTED
        elif inner.action_taken == NOT_PERFORMED:
            state = DISPATCH_FAILED
        else:
            state = DISPATCH_OUTCOME_UNKNOWN
        # Built from the executor's own result before anything else can fail, so
        # no later failure turns an act that ran into a non-execution. An
        # unknown outcome is named, never reported as a quiet non-execution.
        kept = dataclasses.replace(
            inner,
            approved=True,
            action_taken=DISPATCH_OUTCOME_UNKNOWN
            if state == DISPATCH_OUTCOME_UNKNOWN
            else inner.action_taken,
            operator_response=operator_response,
            proposal_id=proposal_id,
            safe_default_used=False,
        )
        try:
            self._record_outcome(
                store,
                row,
                state,
                {"executed": inner.executed, "action_taken": inner.action_taken},
            )
            if state != EXECUTED:
                logger.critical(
                    "ActionDispatcher: approved proposal %s dispatched and its "
                    "outcome is %s",
                    proposal_id,
                    state,
                )
                self._governed_notify(
                    action,
                    context,
                    f"approval {proposal_id} dispatched: outcome {state}",
                )
        except Exception:
            # The act ran; its result is reported whatever befell the record.
            logger.exception(
                "ActionDispatcher: approved proposal %s acted, and its outcome record "
                "or notice failed; the act's result is kept",
                proposal_id,
            )
        return kept

    def _record_outcome(
        self,
        store: Any,
        row: dict[str, Any],
        state: str,
        outcome: dict[str, Any],
    ) -> None:
        """Append the outcome after the act; retried while live, never claimed early.

        The approval commit reserved this record, so an outcome the store will
        not take yet stays `pending` and is retried until it lands or the
        process stops; a restart then resolves it from the durable marker. Only
        a pending structure already at its ceiling leaves a live unknown, which
        is diagnostic and never a durable `dispatch_outcome_unknown`. Either
        blocks a later proposal for the same outcome on the same zone at
        creation.
        """
        proposal_id = str(row["proposal_id"])
        commanded = (str(row.get("zone_id", "")), str(row.get("outcome", "")))

        def cannot_hold() -> None:
            self._pending_outcomes.pop(proposal_id, None)
            self._unknown_live[proposal_id] = commanded
            logger.critical(
                "ActionDispatcher: the outcome of approved proposal %s cannot be held; "
                "it is unknown until reconciled and is not claimed durable",
                proposal_id,
            )

        if (
            len(self._pending_outcomes) > self._pending_ceiling
            or store is None
            or not hasattr(store, "advance_tier_c_proposal")
        ):
            cannot_hold()
            return
        try:
            outcome_json = json.dumps(outcome, sort_keys=True)
        except (TypeError, ValueError):
            cannot_hold()
            return

        async def append() -> None:
            delay = 0.05
            while True:
                try:
                    await store.advance_tier_c_proposal(
                        proposal_id,
                        state,
                        from_states=(APPROVED_PENDING_DISPATCH, DISPATCH_STARTED),
                        outcome_json=outcome_json,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    if proposal_id not in self._append_failed:
                        self._append_failed[proposal_id] = commanded
                        logger.critical(
                            "ActionDispatcher: the outcome of approved proposal %s could "
                            "not be appended (%s); it stays pending and is retried, and "
                            "is not claimed durable",
                            proposal_id,
                            exc,
                        )
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, 2.0)
                    continue
                self._pending_outcomes.pop(proposal_id, None)
                self._append_failed.pop(proposal_id, None)
                self._unknown_live.pop(proposal_id, None)
                if state in UNCERTAIN_STATES:
                    self._uncertain[proposal_id] = state
                return

        pending = append()
        try:
            task = asyncio.get_running_loop().create_task(
                pending, name=f"tier-c-outcome:{proposal_id}"
            )
        except Exception:
            pending.close()
            cannot_hold()
            return
        # Held in the drained set before anything else can fail: the append
        # stays the row's only writer, and a stop waits for it.
        self._track_tier_d_task(task)

    async def recover_tier_c_at_start(self, store: Any) -> dict[str, int]:
        """Settle proposals a previous process left; never replay an approval.

        An open proposal has no monotonic deadline any more and is closed
        `proposal_aborted_restart` with its one safe default. An approval with
        a durable dispatch marker and no outcome is `dispatch_outcome_unknown`;
        one with neither is `dispatch_not_proven`, since absence of the marker
        does not prove dispatch never began. Both raise a CRITICAL event and
        block the same outcome on the same zone until reconciled.
        """
        counts = {
            "aborted_proposals": 0,
            "outcome_unknown": 0,
            "dispatch_unproven": 0,
            "safe_defaults_resumed": 0,
        }
        if store is None or not hasattr(store, "get_tier_c_proposals"):
            return counts
        rows = await store.get_tier_c_proposals(
            PROPOSED,
            APPROVED_PENDING_DISPATCH,
            DISPATCH_STARTED,
            DISPATCH_OUTCOME_UNKNOWN,
            DISPATCH_NOT_PROVEN,
        )
        for row in rows:
            proposal_id = str(row["proposal_id"])
            state = str(row["decision_state"])
            if state == PROPOSED:
                await self._abort_open_proposal(store, row, reason="runtime_restart")
                counts["aborted_proposals"] += 1
                continue
            if state == APPROVED_PENDING_DISPATCH:
                await store.advance_tier_c_proposal(
                    proposal_id,
                    DISPATCH_NOT_PROVEN,
                    from_states=(APPROVED_PENDING_DISPATCH,),
                    reason="runtime_restart",
                )
                state = DISPATCH_NOT_PROVEN
                counts["dispatch_unproven"] += 1
                logger.critical(
                    "ActionDispatcher: approved proposal %s (%s) has no durable "
                    "outcome and no proof that dispatch never began; recorded "
                    "dispatch_not_proven, never replayed, and %s on zone %s is blocked "
                    "until reconciled",
                    proposal_id,
                    row["action"],
                    row["outcome"],
                    row["zone_id"],
                )
            elif state == DISPATCH_STARTED:
                await store.advance_tier_c_proposal(
                    proposal_id,
                    DISPATCH_OUTCOME_UNKNOWN,
                    from_states=(DISPATCH_STARTED,),
                    reason="runtime_restart",
                )
                state = DISPATCH_OUTCOME_UNKNOWN
                counts["outcome_unknown"] += 1
                logger.critical(
                    "ActionDispatcher: approved proposal %s (%s) began dispatch with "
                    "no recorded outcome; recorded dispatch_outcome_unknown, never "
                    "replayed, and %s on zone %s is blocked until reconciled",
                    proposal_id,
                    row["action"],
                    row["outcome"],
                    row["zone_id"],
                )
            if state in UNCERTAIN_STATES:
                self._uncertain[proposal_id] = state
                # The contract's operator event beside the audit record the
                # move appended: the operator learns the act may have run.
                self._governed_notify(
                    str(row["action"]),
                    self._recovery_context(store, row, "tier_c.dispatch_uncertain"),
                    f"approved proposal {proposal_id} has no recorded outcome after a "
                    f"restart ({state.replace('_', ' ')}); {row['outcome']} on zone "
                    f"{row['zone_id']} is blocked until an operator reconciles it",
                )
        # Safe defaults a previous process committed to and never reported
        # done: the intent is the obligation, so each is attempted now.
        if hasattr(store, "get_pending_tier_c_safe_default_intents"):
            for intent in await store.get_pending_tier_c_safe_default_intents():
                safe_default = str(intent["safe_default_action"])
                if not safe_default_admitted(safe_default):
                    safe_default = _DEFAULT_SAFE_DEFAULT_ACTION
                ran = await self._safe_default_intent(
                    store,
                    str(intent["proposal_id"]),
                    safe_default,
                    self._recovery_context(
                        store, intent, "tier_c.safe_default_resumed"
                    ),
                    reason=str(intent.get("reason") or "runtime_restart"),
                )
                if ran is not None:
                    counts["safe_defaults_resumed"] += 1
        return counts

    def _recovery_context(
        self, store: Any, row: dict[str, Any], event_type: str
    ) -> SkillContext:
        """A context for a proposal read back from the store, with no live event."""
        return SkillContext(
            skill=None,
            event=OriEvent(
                event_id=str(row.get("event_id") or row.get("proposal_id") or ""),
                event_type=event_type,
                device_id=str(row.get("device_id") or ""),
                sensor_id="",
                timestamp=now_ms(),
                reading=None,
            ),
            state_store=store,
            trigger_name=str(row.get("trigger_name") or ""),
        )

    async def _abort_open_proposal(
        self, store: Any, row: dict[str, Any], *, reason: str
    ) -> None:
        proposal_id = str(row["proposal_id"])
        action = str(row["action"])
        safe_default = str(
            row.get("safe_default_action") or _DEFAULT_SAFE_DEFAULT_ACTION
        )
        if not safe_default_admitted(safe_default):
            safe_default = _DEFAULT_SAFE_DEFAULT_ACTION
        moved = await self._close_now(
            store,
            proposal_id,
            PROPOSAL_ABORTED_RESTART,
            from_states=(PROPOSED,),
            reason=reason,
            safe_default_action=safe_default,
            if_still_open=True,
        )
        if not moved:
            return
        logger.warning(
            "ActionDispatcher: open proposal %s (%s) closed (%s); a fresh proposal is "
            "required if the condition persists",
            proposal_id,
            action,
            reason,
        )
        context = self._recovery_context(store, row, "tier_c.proposal_aborted")
        await self._safe_default_intent(
            store, proposal_id, safe_default, context, reason=reason
        )
        self._governed_notify(
            action,
            context,
            f"proposal {proposal_id} closed: {reason.replace('_', ' ')}",
        )

    async def close_open_proposals(self, store: Any, *, reason: str) -> int:
        """Close every open proposal at a graceful stop; nothing is approved."""
        if store is None or not hasattr(store, "get_tier_c_proposals"):
            return 0
        rows = await store.get_tier_c_proposals(PROPOSED)
        for row in rows:
            await self._abort_open_proposal(store, row, reason=reason)
        return len(rows)

    async def reconcile_tier_c(
        self,
        store: Any,
        *,
        proposal_id: str,
        device_id: str,
        runtime_device_id: str,
        zone_id: str,
        outcome: str,
        reason: str,
        note: str | None,
        principal_uid: int | None,
        principal_account: str | None,
        principal_login_uid: int | None,
        entry_point: str = "local_operator_socket",
    ) -> dict[str, Any]:
        """Record an authenticated operator's observation of an uncertain dispatch.

        Authentication is the caller's: this decides `invalid_arguments` and
        then the store's semantic refusals in the contract's order. It
        commands nothing.
        """
        if outcome not in ("executed", "not-executed"):
            return {"ok": False, "error": "invalid_arguments"}
        if reason not in RECONCILE_REASONS:
            return {"ok": False, "error": "invalid_arguments"}
        if note is not None:
            if len(note.encode("utf-8")) > 280 or any(
                ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in note
            ):
                return {"ok": False, "error": "invalid_arguments"}
        if store is None or not hasattr(store, "reconcile_tier_c"):
            return {"ok": False, "error": "runtime_store_unavailable"}
        answer = await store.reconcile_tier_c(
            proposal_id=proposal_id,
            device_id=device_id,
            runtime_device_id=runtime_device_id,
            zone_id=zone_id,
            outcome=outcome,
            reason=reason,
            note=note,
            source="operator_local",
            entry_point=entry_point,
            principal_uid=principal_uid,
            principal_account=principal_account,
            principal_login_uid=principal_login_uid,
        )
        if answer.get("ok"):
            self._uncertain.pop(proposal_id, None)
            self._unknown_live.pop(proposal_id, None)
        return dict(answer)

    async def reconcile_from_commissioned_feedback(
        self, store: Any, *, zone_id: str, outcome_observed: bool, mapping_proves: bool
    ) -> list[str]:
        """Reconcile the zone's uncertain dispatches from commissioned feedback.

        Only feedback whose commissioned mapping proves the commanded outcome
        reconciles anything; an uncommissioned observation reconciles nothing.
        Returns the proposals reconciled.
        """
        if not mapping_proves or store is None:
            return []
        reconciled: list[str] = []
        for proposal_id, _state in list(self._uncertain.items()):
            row = await store.get_tier_c_proposal(proposal_id)
            if row is None or str(row["zone_id"]) != zone_id:
                continue
            answer = await store.reconcile_tier_c(
                proposal_id=proposal_id,
                device_id=str(row["device_id"]),
                runtime_device_id=str(row["device_id"]),
                zone_id=zone_id,
                outcome="executed" if outcome_observed else "not-executed",
                reason="actuator_position_observed",
                note=None,
                source="commissioned_feedback",
                entry_point=FEEDBACK_ENTRY_POINT,
                principal_uid=None,
                principal_account=None,
                principal_login_uid=None,
            )
            if answer.get("ok"):
                self._uncertain.pop(proposal_id, None)
                self._unknown_live.pop(proposal_id, None)
                reconciled.append(proposal_id)
        return reconciled

    async def _run_approval_workflow(
        self,
        action: str,
        tier: str,
        context: SkillContext,
        result: ReasoningResult,
        safe_default_action: str,
        approval_timeout_seconds: int,
        gate_token: Any = None,
        *,
        progress: _ApprovalProgress,
    ) -> ActionResult:
        """Send an approval request and wait for YES/NO from the operator.

        Flow:

        1. Format and send the approval message via ``_alert_sender``.
        2. Await :meth:`_listen_for_response` with *approval_timeout_seconds*.
        3. Parse the response:
           - YES/approve → :meth:`_execute_immediately` with original *action*.
           - NO/cancel or ``None`` → :meth:`_execute_immediately` with
             *safe_default_action*.
        4. On timeout: execute *safe_default_action*; escalate to secondary
           contact if configured.

        Args:
            action: The proposed action awaiting approval.
            tier: Action tier.
            context: Skill execution context.
            result: Reasoning result for message formatting.
            safe_default_action: Fallback action on timeout/NO.
            approval_timeout_seconds: Approval wait window.

        Returns:
            :class:`~ori.network.events.ActionResult` with ``approved`` set to
            ``True`` / ``False`` based on the operator response.
        """
        # Vetted again here rather than trusted from the caller. This is the
        # method that actually runs the fallback without approval, so it
        # enforces the rule itself instead of assuming dispatch already did.
        safe_default_action = self._vet_safe_default(safe_default_action)

        approval_started_at = now_ms()
        progress.started_at_ms = approval_started_at
        proposal_id = _generate_proposal_id()
        progress.proposal_id = proposal_id
        if self._log_approval_workflow:
            logger.info(
                "ActionDispatcher: triggering Tier C approval workflow for action=%r proposal_id=%s",
                action,
                proposal_id,
            )
        has_comms = self._tier_c_comms_available()
        if self._status_indicator is not None:
            self._status_indicator.set_tier_c_pending(has_comms=has_comms)
        try:
            device_id = context.event.device_id if context.event else "unknown"
            detected_at_ms = event_received_at_ms(context.event)
            event_ts = context.event.timestamp if context.event else detected_at_ms
            message = self._format_approval_message(
                device_id=device_id,
                timestamp_ms=event_ts,
                result=result,
                action=action,
                timeout_seconds=approval_timeout_seconds,
                device_timezone=self._config.get("device_timezone", "Africa/Lagos"),
                proposal_id=proposal_id,
                received_at_ms=detected_at_ms,
                reading=context.event.reading if context.event else None,
            )
            # The provider template reads "Ori proposes {action} at {time}": the
            # time Ori proposed it, which is the runtime's own clock, never the
            # device's account of when the reading was measured.
            formatted_time = self._format_local_time(
                detected_at_ms,
                self._config.get("device_timezone", "Africa/Lagos"),
            )
            approval_alert = build_outbound_alert(
                intent=AlertIntent.TIER_C_APPROVAL,
                sms_body=message,
                template_variables=(
                    action,
                    self._config.get("device_location") or device_id,
                    formatted_time,
                    proposal_id,
                    approval_timeout_seconds,
                ),
            )

            # Send approval request (best-effort only when comms are available).
            store = self._resolve_state_store(context)
            asked = await approval_contacts(tier, self._config, store, self._approvers)
            approval_receipt, local_console_mode = await self._ask_operator(
                approval_alert, asked, has_comms, action, gate_token, proposal_id
            )
            progress.approval_receipt = approval_receipt

            # Wait for response
            operator_response: str | None = None
            parsed_operator_response: str | None = None
            inbound_response: InboundApprovalResponse | None = None
            timed_out = False
            # Why an unanswered approval ended, for every record and message that
            # reports it: only a window that ran out is a timeout.
            approval_end = ""
            if local_console_mode:
                local_from_number = (
                    self._config.get("operator_contact") or "local-operator"
                )
                listen_started = time.monotonic()
                try:
                    operator_response = await self._listen_for_local_console_response(
                        store=store,
                        from_number=local_from_number,
                        timeout_seconds=approval_timeout_seconds,
                        proposal_id=proposal_id,
                    )
                except (Exception, asyncio.CancelledError) as exc:
                    if _cancelled_here(exc):
                        raise
                    # A listener that fails has heard nothing; the proposal still
                    # resolves to its safe default below.
                    logger.exception(
                        "ActionDispatcher: local console approval listener raised "
                        "for action=%r proposal_id=%s",
                        action,
                        proposal_id,
                    )
                    operator_response = None
                parsed_operator_response = operator_response
                if operator_response is not None:
                    operator_response = f"LOCAL:{operator_response}"
                else:
                    timed_out = True
                    approval_end = self._unanswered_approval_end(
                        listen_started, approval_timeout_seconds
                    )
                    logger.warning(
                        "ActionDispatcher: local console approval for action=%r "
                        "proposal_id=%s ended without a reply (%s) — executing "
                        "safe_default=%r",
                        action,
                        proposal_id,
                        approval_end,
                        safe_default_action,
                    )
            else:
                listen_coro = self._listen_for_response(
                    from_number=asked,
                    timeout_seconds=approval_timeout_seconds,
                    store=store,
                )
                listen_started = time.monotonic()
                listen_task = asyncio.create_task(
                    listen_coro,
                    name=f"approval:{action}",
                )
                try:
                    raw_operator_response = await asyncio.wait_for(
                        listen_task,
                        # Keep a small guard margin around provider-side timeout logic.
                        timeout=float(approval_timeout_seconds) + 1.0,
                    )
                    if isinstance(raw_operator_response, InboundApprovalResponse):
                        inbound_response = raw_operator_response
                        operator_response = raw_operator_response.body
                    else:
                        operator_response = raw_operator_response
                    parsed_operator_response = operator_response
                except asyncio.TimeoutError:
                    timed_out = True
                    approval_end = APPROVAL_WINDOW_ELAPSED
                    if not listen_task.done():
                        listen_task.cancel()
                    logger.warning(
                        "ActionDispatcher: approval timeout for action=%r after %ds — "
                        "executing safe_default=%r",
                        action,
                        approval_timeout_seconds,
                        safe_default_action,
                    )
                except (Exception, asyncio.CancelledError) as exc:
                    if _cancelled_here(exc):
                        raise
                    # A listener that fails has heard nothing; the proposal still
                    # resolves to its safe default below.
                    timed_out = True
                    approval_end = APPROVAL_LISTENER_ENDED
                    operator_response = None
                    parsed_operator_response = None
                    logger.exception(
                        "ActionDispatcher: approval reply listener raised for "
                        "action=%r proposal_id=%s — executing safe_default=%r",
                        action,
                        proposal_id,
                        safe_default_action,
                    )
                else:
                    if operator_response is None:
                        timed_out = True
                        if not approval_receipt.accepted:
                            approval_end = APPROVAL_UNDELIVERED
                            logger.warning(
                                "ActionDispatcher: approval request for action=%r "
                                "proposal_id=%s was not delivered (%s) — executing "
                                "safe_default=%r",
                                action,
                                proposal_id,
                                approval_receipt.error or "not accepted by any channel",
                                safe_default_action,
                            )
                        else:
                            approval_end = self._unanswered_approval_end(
                                listen_started, approval_timeout_seconds
                            )
                        if approval_end == APPROVAL_LISTENER_ENDED:
                            logger.warning(
                                "ActionDispatcher: the approval reply listener for "
                                "action=%r proposal_id=%s ended without a reply "
                                "before its %ds window — executing safe_default=%r",
                                action,
                                proposal_id,
                                approval_timeout_seconds,
                                safe_default_action,
                            )
                        elif approval_end == APPROVAL_WINDOW_ELAPSED:
                            logger.warning(
                                "ActionDispatcher: no approval response for action=%r within %ds — "
                                "executing safe_default=%r",
                                action,
                                approval_timeout_seconds,
                                safe_default_action,
                            )

            # A reply that is not text is no reply. One UTF-8 cannot carry is not a
            # decision, and is classified as such; only its stored and reported
            # form is escaped, so escaping can never turn it into a valid reply.
            operator_response = storable_reply(operator_response)
            parsed_operator_response = classifiable_reply(parsed_operator_response)

            # Parse response
            try:
                response_kind = classify_approval_response(
                    parsed_operator_response,
                    proposal_id=proposal_id,
                    allow_offline_token=local_console_mode,
                    require_scoped=self._approval_require_scoped_replies,
                )
            except Exception:
                logger.exception(
                    "ActionDispatcher: approval reply for proposal_id=%s could not "
                    "be classified; treating it as invalid",
                    proposal_id,
                )
                response_kind = "invalid"
            if response_kind == "invalid" and parsed_operator_response is not None:
                logger.warning(
                    "ActionDispatcher: invalid Tier C approval response for "
                    "proposal_id=%s action=%r response=%r",
                    proposal_id,
                    action,
                    parsed_operator_response,
                )
            approved = response_kind == "approve" and await may_approve(
                tier, local_console_mode, inbound_response, self._approvers, store
            )
            if (
                local_console_mode
                and parsed_operator_response is not None
                and response_kind == "token"
            ):
                token_value = parsed_operator_response.split(":", 1)[1].strip()
                if is_physical(action) or tier == ActionTier.HARD_PHYSICAL:
                    # A v1 token names no proposal, target or zone. It approves
                    # no physical action at any tier and no Tier C action; the
                    # governed path takes a v2 token bound to its proposal.
                    approved = False
                    operator_response = "LOCAL:TOKEN_REJECTED:v1_token_is_not_approval"
                    logger.warning(
                        "ActionDispatcher: a v1 offline token approves neither a "
                        "physical action nor a Tier C action (action=%r tier=%s)",
                        action,
                        tier,
                    )
                elif self._offline_token_verifier is None:
                    approved = False
                    logger.warning(
                        "ActionDispatcher: offline token provided but verifier is disabled"
                    )
                else:
                    try:
                        verify_result = await self._offline_token_verifier.verify_token(
                            token_value,
                            expected_device_id=device_id,
                            expected_action=action,
                            state_store=store,
                        )
                    except Exception:
                        # A token the verifier cannot judge approves nothing,
                        # and the proposal still resolves to its safe default.
                        logger.exception(
                            "ActionDispatcher: offline token verification failed "
                            "for action=%r; treating the token as refused",
                            action,
                        )
                        verify_result = TokenVerificationResult(
                            approved=False, reason="verifier_error"
                        )
                    approved = bool(verify_result.approved)
                    if approved:
                        operator_response = (
                            f"LOCAL:TOKEN_APPROVED:{verify_result.token_id}"
                        )
                    else:
                        operator_response = (
                            f"LOCAL:TOKEN_REJECTED:{verify_result.reason}"
                        )
                        logger.warning(
                            "ActionDispatcher: offline token rejected for action=%r reason=%s",
                            action,
                            verify_result.reason,
                        )

            escalation_receipt = AlertSendReceipt.refused(
                channel=str(self._config.get("primary_alert_channel", "sms")),
                error="escalation_not_required",
            )
            refused_late = False
            if approved and gate_token is not None and self._resource_gate is not None:
                if not await self._resource_gate.reply_admitted(gate_token):
                    # A higher authority took this resource while the operator
                    # was deciding. Acting now would undo the act that displaced
                    # this proposal, which for a Tier D trip means closing a
                    # circuit a safety condition had just opened.
                    logger.warning(
                        "ActionDispatcher: refusing a late approval for action=%r "
                        "proposal=%s — the resource is no longer this proposal's "
                        "to drive",
                        action,
                        proposal_id,
                    )
                    refused_late = True

            # True only where the safe default below executed.
            safe_default_used = False
            if refused_late:
                # The operator approved; the act did not run. `approved` records
                # the authority given, `executed` what happened.
                action_taken = "refused_late_approval"
                executed = False
                progress.decision = "approved"
                progress.acted = ActionResult(
                    action_name=action,
                    tier=tier,
                    executed=False,
                    approved=True,
                    action_taken=action_taken,
                    timestamp=now_ms(),
                    operator_response=operator_response,
                    proposal_id=proposal_id,
                    safe_default_used=safe_default_used,
                )
            elif approved:
                inner = await self._execute_immediately(action, tier, context)
                action_taken = inner.action_taken
                executed = inner.executed
                progress.decision = "approved"
                progress.acted = ActionResult(
                    action_name=action,
                    tier=tier,
                    executed=executed,
                    approved=True,
                    action_taken=action_taken,
                    timestamp=now_ms(),
                    operator_response=operator_response,
                    proposal_id=proposal_id,
                    safe_default_used=safe_default_used,
                )
            else:
                # NO, None, or timeout → safe default
                inner = await self._execute_immediately(
                    safe_default_action, tier, context
                )
                action_taken = inner.action_taken
                executed = inner.executed
                safe_default_used = inner.executed
                progress.decision = (
                    _APPROVAL_END_DECISION[approval_end] if timed_out else "rejected"
                )
                progress.acted = ActionResult(
                    action_name=action,
                    tier=tier,
                    executed=executed,
                    approved=False,
                    action_taken=action_taken,
                    timestamp=now_ms(),
                    operator_response=operator_response,
                    proposal_id=proposal_id,
                    safe_default_used=safe_default_used,
                )
                if timed_out:
                    escalation_receipt = await self._escalate_to_secondary(
                        action,
                        context,
                        result,
                        proposal_id=proposal_id,
                        safe_default_action=safe_default_action,
                        safe_default_executed=executed,
                        approval_end=approval_end,
                    )
                # The operator's refusal, or the window ending, is a decision
                # the record keeps: written off this path, and retried until
                # the store takes it.
                if store is not None and hasattr(store, "log_override"):
                    rejection_store = store
                    rejection_response = operator_response
                    rejection_reason = (
                        _APPROVAL_END_DECISION[approval_end]
                        if timed_out
                        else "operator_rejection"
                    )
                    self._defer_record(
                        lambda: rejection_store.log_override(
                            trigger_name=(
                                context.event.sensor_id if context.event else ""
                            ),
                            action=action,
                            reason=rejection_reason,
                            operator_response=rejection_response,
                            override_type="rejection",
                            device_id=(
                                context.event.device_id if context.event else "unknown"
                            ),
                        ),
                        label=(
                            f"override_log rejection action={action} "
                            f"proposal_id={proposal_id} reason={rejection_reason}"
                        ),
                        report=True,
                        on_lost=self._note_decision_lost,
                    )
                if not timed_out and operator_response is not None:
                    rejected_with = operator_response
                    self._defer_record(
                        lambda: self._store_rejection_pattern(
                            store=store,
                            action=action,
                            context=context,
                            operator_response=rejected_with,
                            durable=True,
                        ),
                        label=(
                            f"rejection_pattern action={action} "
                            f"proposal_id={proposal_id}"
                        ),
                    )

            completed_at = now_ms()
            action_result = ActionResult(
                action_name=action,
                tier=tier,
                executed=executed,
                approved=approved,
                action_taken=action_taken,
                timestamp=completed_at,
                operator_response=operator_response,
                proposal_id=proposal_id,
                safe_default_used=safe_default_used,
            )
            operator_decision = (
                "approved"
                if approved
                else _APPROVAL_END_DECISION[approval_end]
                if timed_out
                else "rejected"
            )
            # The decision record is written off the act's path and retried
            # until the store takes it: a busy store must not drop what the
            # operator decided.
            self._defer_record(
                lambda: self._log_tier_c_decision(
                    store=store,
                    context=context,
                    result=result,
                    action=action,
                    action_result=action_result,
                    operator_decision=operator_decision,
                    approval_started_at=approval_started_at,
                    completed_at=completed_at,
                    approval_timeout_seconds=approval_timeout_seconds,
                    safe_default_action=safe_default_action,
                    safe_default_used=safe_default_used,
                    approval_receipt=approval_receipt,
                    escalation_receipt=escalation_receipt,
                    inbound_response=inbound_response,
                    durable=True,
                ),
                label=(
                    f"tier_c_decision action={action} proposal_id={proposal_id} "
                    f"decision={operator_decision} "
                    f"operator_response={operator_response!r} "
                    f"taken={action_taken}"
                ),
                report=True,
                on_lost=self._note_decision_lost,
            )
            progress.decision_queued = True
            return action_result
        finally:
            if self._status_indicator is not None:
                try:
                    self._status_indicator.clear_tier_c_pending()
                except Exception:
                    # An indicator fault is not a decision; it must not
                    # re-enter the failure path and change what is reported.
                    logger.exception(
                        "ActionDispatcher: status indicator failed to clear "
                        "Tier C pending"
                    )

    async def _log_tier_c_decision(
        self,
        *,
        store: Any,
        context: SkillContext,
        result: ReasoningResult,
        action: str,
        action_result: ActionResult,
        operator_decision: str,
        approval_started_at: int,
        completed_at: int,
        approval_timeout_seconds: int,
        safe_default_action: str,
        safe_default_used: bool,
        approval_receipt: AlertSendReceipt,
        escalation_receipt: AlertSendReceipt,
        inbound_response: InboundApprovalResponse | None,
        durable: bool = False,
    ) -> None:
        """Persist the rich Tier C proposal/decision record if supported.

        With *durable*, a store that is busy or failing is raised to the
        caller, which retries, rather than the decision being dropped.
        """
        if store is None or not hasattr(store, "log_tier_c_decision"):
            return

        event = context.event if context else None
        reading = event.reading if event is not None else None
        event_context = (
            event.context
            if event is not None and isinstance(event.context, dict)
            else {}
        )
        skill = context.skill if context else None
        skill_name = str(getattr(skill, "name", "") or "")
        trigger_name = str(getattr(context, "trigger_name", "") or "")
        if not trigger_name and event is not None:
            trigger_name = event.sensor_id

        history_window = (
            event_context.get("history_window")
            or event_context.get("history")
            or event_context.get("readings_window")
        )
        prompt_context_summary = result.prompt or result.reasoning or result.text
        if len(prompt_context_summary) > 4000:
            prompt_context_summary = prompt_context_summary[:4000]

        try:
            await store.log_tier_c_decision(
                device_id=event.device_id if event is not None else "unknown",
                site_type=event_context.get("site_type", ""),
                location=event_context.get("location", ""),
                timezone=event_context.get(
                    "device_timezone", self._config.get("device_timezone", "")
                ),
                sensor_id=reading.sensor_id if reading is not None else "",
                sensor_type=reading.sensor_type if reading is not None else "",
                reading_value=reading.value if reading is not None else None,
                reading_unit=reading.unit if reading is not None else "",
                reading_timestamp=reading.timestamp if reading is not None else None,
                history_window=history_window,
                skill_name=skill_name,
                trigger_name=trigger_name,
                proposed_action=action,
                confidence=result.confidence,
                reasoning_tier=result.tier,
                reasoning_model=result.model,
                prompt_context_summary=prompt_context_summary,
                operator_decision=operator_decision,
                operator_response=action_result.operator_response,
                operator_response_channel=(
                    inbound_response.channel if inbound_response is not None else ""
                ),
                operator_response_provider_message_id=(
                    inbound_response.provider_message_id
                    if inbound_response is not None
                    else ""
                ),
                operator_response_from_number=(
                    inbound_response.from_number if inbound_response is not None else ""
                ),
                operator_response_received_at_ms=(
                    inbound_response.received_at_ms
                    if inbound_response is not None
                    else None
                ),
                decision_latency_ms=max(0, completed_at - approval_started_at),
                approval_timeout_seconds=approval_timeout_seconds,
                safe_default_action=safe_default_action,
                safe_default_used=safe_default_used,
                action_taken=action_result.action_taken,
                action_executed=action_result.executed,
                final_action_result={
                    "action_name": action_result.action_name,
                    "tier": action_result.tier,
                    "executed": action_result.executed,
                    "approved": action_result.approved,
                    "action_taken": action_result.action_taken,
                    "operator_response": action_result.operator_response,
                    "operator_response_channel": (
                        inbound_response.channel if inbound_response is not None else ""
                    ),
                    "operator_response_provider_message_id": (
                        inbound_response.provider_message_id
                        if inbound_response is not None
                        else ""
                    ),
                    "operator_response_received_at_ms": (
                        inbound_response.received_at_ms
                        if inbound_response is not None
                        else None
                    ),
                    "proposal_id": action_result.proposal_id,
                    "timestamp": action_result.timestamp,
                    "approval_delivery": receipt_audit_fields(approval_receipt),
                    "escalation_delivery": receipt_audit_fields(escalation_receipt),
                },
                proposal_id=action_result.proposal_id,
                later_outcome=None,
                created_at=completed_at,
            )
        except Exception:
            # A durable record is the writer's to retry or count lost; any
            # failure swallowed here would read to it as a record written.
            if durable:
                raise
            logger.exception(
                "ActionDispatcher: failed to log Tier C decision for action=%r",
                action,
            )

    async def _listen_for_local_console_response(
        self,
        *,
        store: Any,
        from_number: str,
        timeout_seconds: int,
        proposal_id: str,
    ) -> str | None:
        """Poll local inbound channel for Tier C approval replies."""
        if store is None or not hasattr(store, "consume_incoming_message"):
            return None

        timeout_ms = max(0, int(timeout_seconds) * 1000)
        since_ms = now_ms()
        deadline_ms = since_ms + timeout_ms
        channel = self._local_console_channel_id
        poll_s = self._local_console_poll_interval_ms / 1000.0
        while True:
            try:
                response = await store.consume_incoming_message(
                    channel=channel,
                    from_number=from_number,
                    since_ms=since_ms,
                )
            except Exception:
                logger.exception(
                    "ActionDispatcher: local console approval listener failed"
                )
                return None
            if response is not None:
                command_payload = _extract_structured_remote_command_text(
                    response,
                    channel=channel,
                    from_number=from_number,
                )
                if command_payload is not None:
                    await self._audit_ignored_local_console_command(
                        store=store,
                        command_payload=command_payload,
                    )
                    logger.warning(
                        "ActionDispatcher: ignored structured remote command "
                        "on local console approval channel"
                    )
                    if now_ms() >= deadline_ms:
                        return None
                    continue
                response_kind = classify_approval_response(
                    response,
                    proposal_id=proposal_id,
                    allow_offline_token=True,
                    require_scoped=self._approval_require_scoped_replies,
                )
                if response_kind == "invalid":
                    logger.warning(
                        "ActionDispatcher: unrecognised local console approval "
                        "input for proposal_id=%s: %r. Reply YES-%s or NO-%s.",
                        proposal_id,
                        response,
                        proposal_id,
                        proposal_id,
                    )
                    if now_ms() >= deadline_ms:
                        return None
                    continue
                return str(response) if response is not None else None
            if now_ms() >= deadline_ms:
                return None
            await asyncio.sleep(poll_s)

    async def _audit_ignored_local_console_command(
        self,
        *,
        store: Any,
        command_payload: dict[str, Any],
    ) -> None:
        """Durably audit command payloads rejected from local approval input."""
        if store is None or not hasattr(store, "log_remote_command_attempt"):
            return
        try:
            await store.log_remote_command_attempt(
                command_id=str(command_payload.get("command_id", "") or ""),
                channel=str(command_payload.get("channel", "") or "local_console"),
                from_number=str(command_payload.get("from_number", "") or ""),
                command=str(command_payload.get("command", "") or ""),
                accepted=False,
                reason="local_console_command_not_supported",
                issued_at_ms=_safe_int_or_none(command_payload.get("issued_at_ms")),
            )
        except Exception:
            logger.exception(
                "ActionDispatcher: failed to audit ignored local console command"
            )

    async def _store_rejection_pattern(
        self,
        store: Any,
        action: str,
        context: SkillContext,
        operator_response: str,
        durable: bool = False,
    ) -> None:
        """Persist a rejected Tier C pattern for future informational capping.

        With *durable*, a busy or locked store is raised to the caller, which
        retries, rather than the pattern being dropped.
        """
        if store is None:
            return
        if not hasattr(type(store), "store_rejection") or not hasattr(
            type(store), "_build_rejection_pattern_key"
        ):
            return
        store_rejection = getattr(store, "store_rejection", None)
        key_builder = getattr(store, "_build_rejection_pattern_key", None)
        if not callable(store_rejection) or not callable(key_builder):
            return
        if context is None or context.event is None or context.event.reading is None:
            return

        reading = context.event.reading
        evt = context.event
        trigger_name = ""
        if isinstance(getattr(evt, "context", None), dict):
            trigger_name = str(evt.context.get("__handler_trigger_name") or "")
        if not trigger_name:
            trigger_name = str(evt.sensor_id or "unknown_trigger")

        try:
            # A reading or timestamp outside what these buckets can represent
            # records no pattern; the rejection itself has already resolved.
            value_bucket = round(float(reading.value) * 2.0) / 2.0
            dt = datetime.datetime.fromtimestamp(
                evt.timestamp / 1000.0, tz=datetime.timezone.utc
            )
            hour_bucket = (dt.hour // 2) * 2
            day_of_week = dt.weekday()
            pattern_key = key_builder(
                reading.sensor_type,
                trigger_name,
                action,
                float(reading.value),
                int(evt.timestamp),
            )
            maybe_coro = store_rejection(
                pattern_key=pattern_key,
                trigger_name=trigger_name,
                proposed_action=action,
                operator_response=operator_response,
                device_id=str(evt.device_id or "unknown"),
                sensor_type=str(reading.sensor_type or ""),
                value_bucket=value_bucket,
                time_of_day_hour=hour_bucket,
                day_of_week=day_of_week,
                expiry_days=int(self._config.get("rejection_expiry_days", 30)),
            )
            if asyncio.iscoroutine(maybe_coro):
                await maybe_coro
            logger.info(
                "Rejection stored for pattern %s — future identical patterns capped at Tier A",
                pattern_key,
            )
        except Exception:
            # A durable record is the writer's to retry or count lost; any
            # failure swallowed here would read to it as a record written.
            if durable:
                raise
            logger.exception(
                "ActionDispatcher: failed to persist rejection pattern for action=%r",
                action,
            )

    async def _listen_for_response(
        self,
        from_number: str | tuple[str, ...],
        timeout_seconds: int,
        store: Any = None,
    ) -> str | InboundApprovalResponse | None:
        """A reply, or None: from the enrolled approvers when *from_number* is
        theirs (a Tier C ask), else through the configured alert sender."""
        if isinstance(from_number, tuple):
            held = store or self._state_store
            return await next_approver_reply(
                held, from_number, now_ms(), timeout_seconds, self._clock
            )
        listener = getattr(self._alert_sender, "listen_for_response", None)
        if not from_number or listener is None:
            return None
        try:
            try:
                response = await listener(
                    from_number=from_number, timeout_seconds=timeout_seconds
                )
            except TypeError:  # a listener taking positional arguments only
                response = await listener(from_number, timeout_seconds)
        except Exception:
            logger.exception(
                "ActionDispatcher: failed while listening for operator response"
            )
            return None
        if isinstance(response, (str, InboundApprovalResponse)):
            return response
        return str(response) if response is not None else None

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _format_approval_message(
        self,
        device_id: str,
        timestamp_ms: int,
        result: ReasoningResult,
        action: str,
        timeout_seconds: int,
        device_timezone: str = "Africa/Lagos",
        proposal_id: str | None = None,
        received_at_ms: int | None = None,
        reading: Any = None,
    ) -> str:
        """Format the WhatsApp/SMS approval request message.

        Args:
            device_id: The device that triggered the action.
            timestamp_ms: The reading's own time, as the device reported it.
                Not shown where the runtime's ``measured_time`` states otherwise.
            reading: The triggering reading, handed to ``measured_time``.
            received_at_ms: The runtime's clock when it saw the reading; now
                when not given. Shown beside the measured time, under its own
                name, so a device clock that runs ahead is visible rather
                than corrected.
            result: The reasoning result with text and confidence.
            action: The proposed action name.
            timeout_seconds: Auto-cancel window.
            device_timezone: IANA timezone name for local time display
                (e.g. ``"Africa/Lagos"``).  Defaults to WAT so operators in
                Nigeria see their local time, not UTC.
            proposal_id: Short identifier operators can include in scoped
                replies such as ``YES-AB12CD34``.

        Returns:
            Formatted approval message string matching the README template.
        """
        measured_time = self._measured_line(reading, timestamp_ms, device_timezone)
        detected_time = self._format_local_time(
            received_at_ms if received_at_ms and received_at_ms > 0 else now_ms(),
            device_timezone,
        )

        observation = result.text
        reasoning = result.reasoning if result.reasoning else result.text
        proposal_line = ""
        reply_line = "Reply YES to approve  |  Reply NO to cancel"
        if proposal_id:
            proposal_line = f"Proposal ID: {proposal_id}\n"
            reply_line = (
                f"Reply YES-{proposal_id} to approve  |  "
                f"Reply NO-{proposal_id} to cancel"
            )

        return (
            f"ORI ALERT — Action Required\n"
            f"Device: {device_id}\n"
            f"{proposal_line}"
            f"Measured: {measured_time}\n"
            f"Detected: {detected_time}\n"
            f"\n"
            f"OBSERVATION:\n"
            f"{observation}\n"
            f"\n"
            f"REASONING:\n"
            f"{reasoning}\n"
            f"\n"
            f"PROPOSED ACTION:\n"
            f"{action}\n"
            f"\n"
            f"CONFIDENCE: {result.confidence:.0%}\n"
            f"\n"
            f"{reply_line}\n"
            f"Bare YES/NO is accepted only for the active pending proposal.\n"
            f"Auto-cancel in {timeout_seconds} seconds if no response."
        )

    def _measured_line(
        self, reading: Any, timestamp_ms: int, device_timezone: str
    ) -> str:
        """The reading's own time, unless the runtime says what else Measured may claim."""
        if self._measured_time is not None:
            try:
                stated = self._measured_time(reading, device_timezone)
            except Exception:
                # A statement that cannot be composed claims no time at all,
                # rather than falling back to a timestamp it may not describe.
                logger.exception("ActionDispatcher: could not state the measured time")
                return "unavailable"
            if stated is not None:
                return stated
        # gateway-api/v2 Producer Time: only a reported time is a measurement.
        basis = read_producer_time(getattr(reading, "producer_time", None))
        if basis == NOT_REPORTED:
            return "not reported by device"
        if basis == UNKNOWN:
            return "not stated"
        return self._format_local_time(timestamp_ms, device_timezone)

    @staticmethod
    def _format_local_time(timestamp_ms: int, device_timezone: str) -> str:
        from zoneinfo import ZoneInfo

        timezone = ZoneInfo(device_timezone or "Africa/Lagos")
        local = datetime.datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone)
        return local.strftime("%A %H:%M")

    @staticmethod
    def _unanswered_approval_end(listen_started: float, window_seconds: int) -> str:
        waited = time.monotonic() - listen_started
        if waited < window_seconds:
            return APPROVAL_LISTENER_ENDED
        return APPROVAL_WINDOW_ELAPSED

    async def _escalate_to_secondary(
        self,
        action: str,
        context: SkillContext,
        result: ReasoningResult,
        *,
        proposal_id: str,
        safe_default_action: str,
        safe_default_executed: bool,
        approval_end: str,
    ) -> AlertSendReceipt:
        """Notify the secondary contact when a Tier C approval ends unanswered.

        No-op if no secondary contact is configured or alert_sender is absent.

        Args:
            action: The action that timed out.
            context: Skill execution context.
            result: Reasoning result for message context.
        """
        secondary = self._config.get("secondary_contact", "")
        if not secondary or self._alert_sender is None:
            return AlertSendReceipt.refused(
                channel=str(self._config.get("primary_alert_channel", "sms")),
                error="secondary_contact_unavailable",
            )
        device_id = context.event.device_id if context.event else "unknown"
        timestamp_ms = now_ms()
        formatted_time = self._format_local_time(
            timestamp_ms,
            self._config.get("device_timezone", "Africa/Lagos"),
        )
        outcome = "completed" if safe_default_executed else "failed"
        message = (
            f"ORI ESCALATION — {_APPROVAL_END_HEADLINE[approval_end]}\n"
            f"Device: {device_id}\n"
            f"Proposal ID: {proposal_id}\n"
            f"Action: {action}\n"
            f"Safe default: {safe_default_action} ({outcome}).\n"
            f"Observation: {result.text}"
        )
        alert = build_outbound_alert(
            intent=AlertIntent.TIER_C_ESCALATION,
            sms_body=message,
            template_variables=(
                proposal_id,
                self._config.get("device_location") or device_id,
                formatted_time,
                outcome,
            ),
        )
        try:
            return coerce_alert_send_receipt(
                await self._alert_sender.send(alert=alert, to_number=secondary),
                fallback_channel=str(self._config.get("primary_alert_channel", "sms")),
            )
        except Exception:
            logger.exception(
                "ActionDispatcher: failed to send escalation to secondary contact"
            )
            return AlertSendReceipt.refused(
                channel=str(self._config.get("primary_alert_channel", "sms")),
                error="sender_raised",
            )

    async def _emergency_sms(self, action: str, device_id: str) -> None:
        """Notify the operator that a Tier D act failed. Never raises.

        Through the runtime's route when one is wired (the alert outbox, with
        the direct SMS as its last resort); otherwise the direct SMS alone.
        """
        try:
            if self._tier_d_failure_notice is not None:
                await self._tier_d_failure_notice(action, device_id)
                return
            contact = self._config.get("operator_contact", "")
            await direct_failure_notice(None, contact, action, device_id)
        except Exception:
            logger.exception(
                "ActionDispatcher: the notice that action=%r failed was not sent",
                action,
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

    def _tier_c_comms_available(self) -> bool:
        if self._capability_posture is not None:
            return bool(
                self._capability_posture.sms_available
                or self._capability_posture.whatsapp_available
            )
        return bool(
            self._alert_sender is not None and self._config.get("operator_contact")
        )

    async def _log_action(
        self,
        action_result: ActionResult,
        context: SkillContext,
        *,
        durable: bool = False,
        meta: _RecordMeta | None = None,
    ) -> None:
        """Persist *action_result* to the ``action_log`` table.

        Uses ``context.state_store`` first; falls back to the dispatcher's own
        ``_state_store``.  Silently skips logging if no store is available.

        Args:
            action_result: The result to persist.
            context: Skill execution context (carries state_store).
            durable: Raise a store that is busy or failing to the caller, which
                retries, rather than dropping the row.
        """
        store = None
        if hasattr(context, "state_store") and context.state_store is not None:
            store = context.state_store
        elif self._state_store is not None:
            store = self._state_store

        if store is None:
            return

        _stamp_correlation_id(action_result, context)
        if meta is None:
            # Every row is named: a refusal or a suppression is a record a
            # contributor, a resolver or an export must be able to point at.
            meta = _RecordMeta(key=uuid.uuid4().hex)

        # The trigger that matched, kept apart from the sensor that reported.
        # `matched_trigger` is empty when no trigger name reached this dispatch,
        # and authority construction takes only that: a licence naming a sensor
        # id as its trigger would invent provenance from a different field,
        # which is the defect this path had. The legacy row/display value keeps
        # its historical fallback so nothing else changes shape.
        matched_trigger = str(getattr(context, "trigger_name", "") or "")
        trigger_name = matched_trigger or (
            str(context.event.sensor_id or "") if context.event is not None else ""
        )
        attest = bool(
            self._evidence_attestor is not None
            and tier_requires_attestation(action_result.tier)
        )
        action_row_id: int | None = None
        sensor_id = ""
        input_attestation_grade, input_posture = _input_attestation_evidence(context)
        (
            input_firmware_device_id,
            input_firmware_boot_id,
            input_firmware_seq,
        ) = _input_firmware_freshness(context)
        # Build the registration snapshot with approval provenance BEFORE
        # logging, so it lands in the same insert as the action row. A
        # follow-up write would leave a crash window in which a pending
        # action has no provenance and can never be reconciled.
        #
        # A store read failure here must not stop the action being logged:
        # the evidence gap should fail visibly (an unsigned or
        # provenance-less row a verifier can see) rather than silently
        # losing the action record itself.
        try:
            firmware_registration = await self._build_firmware_registration_snapshot(
                store, input_firmware_device_id
            )
        except sqlite3.OperationalError:
            if durable:
                # Retried whole, so the row still lands with its provenance.
                raise
            logger.exception(
                "ActionDispatcher: failed to build firmware registration "
                "snapshot for device=%r; logging action without it",
                input_firmware_device_id,
            )
            firmware_registration = None
        except Exception:
            logger.exception(
                "ActionDispatcher: failed to build firmware registration "
                "snapshot for device=%r; logging action without it",
                input_firmware_device_id,
            )
            firmware_registration = None
        firmware_registration_json = (
            json.dumps(firmware_registration, sort_keys=True)
            if firmware_registration is not None
            else ""
        )
        record_kind = meta.kind
        if record_kind != "dispatch":
            # A contributor performed nothing and holds no licence: it is not a
            # runtime_action and is never a candidate for attestation.
            attest = False
        authority_json = (
            authority_snapshot_json(
                action_result, context, trigger_name=matched_trigger
            )
            if record_kind == "dispatch"
            else None
        )
        binding_seq: int | None = None
        capability = ACTION_REGISTRY.get(action_result.action_name)
        if (
            capability is not None
            and capability.physical
            and self._binding_seq_in_force is not None
        ):
            try:
                binding_seq = self._binding_seq_in_force()
            except Exception:
                logger.exception(
                    "ActionDispatcher: binding lookup failed while logging action=%r",
                    action_result.action_name,
                )
        try:
            if hasattr(store, "log_action_for_event"):
                reading = context.event.reading if context.event else None
                sensor_id = reading.sensor_id if reading is not None else ""
                action_row_id = await store.log_action_for_event(
                    action_result,
                    trigger_name=trigger_name,
                    device_id=context.event.device_id if context.event else "",
                    sensor_id=sensor_id,
                    sensor_type=reading.sensor_type if reading is not None else "",
                    input_attestation_grade=input_attestation_grade,
                    input_posture=input_posture,
                    input_firmware_device_id=input_firmware_device_id,
                    input_firmware_boot_id=input_firmware_boot_id,
                    input_firmware_seq=input_firmware_seq,
                    input_firmware_registration=firmware_registration_json,
                    attestation_pending=attest,
                    binding_seq=binding_seq,
                    authority_json=authority_json,
                    record_kind=record_kind,
                    record_key=meta.key,
                    contributed_to=meta.contributed_to,
                )
            else:
                # This insert cannot store the licence with the row, so the row
                # is never marked for attestation: signing a licence the log
                # does not hold would leave reconciliation nothing to replay.
                attest = False
                action_row_id = await store.log_action(
                    action_result,
                    trigger_name,
                    record_kind=record_kind,
                    record_key=meta.key,
                    contributed_to=meta.contributed_to,
                )
        except Exception:
            # A durable record is the writer's to retry or count lost; any
            # failure swallowed here would read to it as a record written.
            if durable:
                raise
            logger.exception(
                "ActionDispatcher: failed to log action=%r to action_log",
                action_result.action_name,
            )
            return

        if attest and action_row_id:
            await self._attest_action(
                store,
                action_row_id,
                action_result,
                trigger_name,
                sensor_id,
                input_attestation_grade,
                input_posture,
                input_firmware_device_id,
                input_firmware_boot_id,
                input_firmware_seq,
                firmware_registration,
                authority_json=authority_json,
            )

    async def _build_firmware_registration_snapshot(
        self, store: Any, device_id: str
    ) -> dict | None:
        """The provisioning registration plus the approval provenance.

        Returns ``None`` when there is no firmware source or the store
        cannot supply one. The approval provenance is the actor and reason
        of the promotion that made the device's current anchor active --
        the SAME operator decision, resolved by the store, never invented
        here.
        """
        if not device_id or not hasattr(store, "get_firmware_device"):
            return None
        registration = await store.get_firmware_device(device_id)
        if registration is None:
            return None
        registration = dict(registration)
        if hasattr(store, "firmware_active_promotion_attribution"):
            attribution = await store.firmware_active_promotion_attribution(device_id)
            if attribution is not None:
                registration["approval_actor"] = attribution["actor"]
                registration["approval_reason"] = attribution["reason"]
        return registration

    async def _attest_action(
        self,
        store: Any,
        action_row_id: int,
        action_result: ActionResult,
        trigger_name: str,
        sensor_id: str,
        input_attestation_grade: str,
        input_posture: str,
        input_firmware_device_id: str,
        input_firmware_boot_id: int,
        input_firmware_seq: int,
        firmware_registration: dict | None = None,
        *,
        authority_json: str | None,
    ) -> None:
        """Sign a Tier C/D action into the evidence chain (append-after-log).

        Option B atomicity (DECISIONS.md 2026-07-10): the action_log row is
        committed first with ``attestation_status='pending'``; signing then
        moves it to ``signed`` or ``failed``. Failures never affect the
        action outcome and are repaired by startup reconciliation.
        """
        row = {
            "id": action_row_id,
            "action_name": action_result.action_name,
            "tier": action_result.tier,
            "executed": action_result.executed,
            "approved": action_result.approved,
            "action_taken": action_result.action_taken,
            "trigger_name": trigger_name,
            "proposal_id": action_result.proposal_id,
            "correlation_id": action_result.correlation_id,
            "sensor_id": sensor_id,
            "input_attestation_grade": input_attestation_grade,
            "input_posture": input_posture,
            "input_firmware_device_id": input_firmware_device_id,
            "input_firmware_boot_id": input_firmware_boot_id,
            "input_firmware_seq": input_firmware_seq,
            "timestamp": action_result.timestamp,
        }
        # The snapshot was built and stored in the action row's own insert
        # (see _log_action), so it is already durable. Reuse it here rather
        # than re-querying, so what is attested is exactly what was logged.
        row["input_firmware_registration"] = firmware_registration
        # The licence stored in the same insert, never rebuilt here: the
        # attestor replays it, and a row without it is refused terminally.
        row["authority_json"] = authority_json

        try:
            # Cross-store confirmation gate on the immediate signing path.
            # Firmware-sourced evidence is signed at emission only once the
            # source device's active epoch is confirmed in the evidence
            # store. A confirmation_pending or quarantined epoch -- or any
            # error reading that status -- leaves the row pending (already
            # logged as such) for later reconciliation, which runs the
            # coordinator; it is never signed here under unconfirmed
            # authority. The lookup lives inside this boundary so a transient
            # store failure cannot escape and disturb action processing.
            # Bounded, because this runs in the record writer: a signer or a
            # status read that never answers would otherwise hold every record
            # behind it. The row stays pending and reconciliation signs it,
            # idempotently on its event id should the late signature land.
            try:
                confirmed = await asyncio.wait_for(
                    self._firmware_source_confirmed(
                        store, input_firmware_device_id, firmware_registration
                    ),
                    _ATTESTATION_BOUND_S,
                )
                if not confirmed:
                    return
                seq = await asyncio.wait_for(
                    self._evidence_attestor.attest_action(row), _ATTESTATION_BOUND_S
                )
            except TimeoutError:
                logger.warning(
                    "ActionDispatcher: attestation of action_log id=%s did not "
                    "answer within %.0fs; the row stays pending for reconciliation",
                    action_row_id,
                    _ATTESTATION_BOUND_S,
                )
                return
            except AuthorityUnavailableError as exc:
                # Terminal, not transient. Retrying cannot recover a licence
                # that was never recorded, and re-selecting the row would log
                # once per reconciliation pass for the life of the device.
                logger.error(
                    "ActionDispatcher: refusing to attest action_log id=%s tier=%s: %s",
                    action_row_id,
                    row.get("tier"),
                    exc,
                )
                if hasattr(store, "set_action_attestation"):
                    await store.set_action_attestation(
                        action_row_id,
                        status="refused",
                        attestation_seq=None,
                        reason=AUTHORITY_UNAVAILABLE_REASON,
                    )
                return
            status = "signed" if seq is not None else "failed"
            if hasattr(store, "set_action_attestation"):
                await store.set_action_attestation(
                    action_row_id, status=status, attestation_seq=seq
                )
        except Exception:
            logger.exception(
                "ActionDispatcher: evidence attestation errored for action_log id=%s",
                action_row_id,
            )
            try:
                if hasattr(store, "set_action_attestation"):
                    await store.set_action_attestation(
                        action_row_id, status="failed", attestation_seq=None
                    )
            except Exception:
                logger.exception(
                    "ActionDispatcher: failed to mark attestation failure for id=%s",
                    action_row_id,
                )

    async def _firmware_source_confirmed(
        self, store: Any, device_id: str, registration: dict | None
    ) -> bool:
        """Whether a firmware-sourced action's epoch is cross-store confirmed.

        A non-firmware action has no anchor to confirm and always passes.
        For a firmware-sourced action, only a stored ``confirmed`` status
        permits immediate signing; anything else (pending, quarantined, a
        store that cannot answer, or an error reading the status) fails
        closed and leaves the row for reconciliation. This never raises, so
        a transient store failure cannot disturb action processing.
        """
        source_device_id = str(device_id or "").strip()
        if not source_device_id:
            return True
        if not hasattr(store, "get_firmware_confirmation_status"):
            return False
        epoch = ""
        if isinstance(registration, dict):
            epoch = str(registration.get("anchor_epoch_id", "") or "")
        if not epoch:
            return False
        try:
            status = await store.get_firmware_confirmation_status(
                source_device_id, epoch
            )
        except Exception:
            logger.exception(
                "ActionDispatcher: confirmation status lookup errored for "
                "device=%r; leaving firmware evidence pending",
                source_device_id,
            )
            return False
        return bool(status == "confirmed")

    def _resolve_state_store(self, context: SkillContext) -> Any:
        if hasattr(context, "state_store") and context.state_store is not None:
            return context.state_store
        return self._state_store
