# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The rich `tier_c_decision_log` record of one Tier C proposal's end."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from ori.actions.alert_delivery import (
    AlertSendReceipt,
    InboundApprovalResponse,
    receipt_audit_fields,
)
from ori.network.events import ActionResult, ReasoningResult
from ori.reasoning.reasoning_authority import requested_approval_timeout

if TYPE_CHECKING:
    from ori.reasoning.elevator import SkillContext

logger = logging.getLogger("ori.reasoning.action_dispatcher")


async def log_tier_c_decision(
    *,
    config: Mapping[str, Any],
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
        event.context if event is not None and isinstance(event.context, dict) else {}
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
                "device_timezone", config.get("device_timezone", "")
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
            requested_approval_timeout_seconds=requested_approval_timeout(context),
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
