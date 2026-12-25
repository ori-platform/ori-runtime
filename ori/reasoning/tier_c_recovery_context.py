# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The context a Tier C proposal's notices are sent under."""

from dataclasses import dataclass, fields
from typing import Any

from ori.actions.alert_delivery import NoticeDelivery
from ori.network.events import OriEvent
from ori.reasoning.elevator import SkillContext
from ori.utils.time_utils import now_ms


@dataclass(kw_only=True)
class ProposalContext(SkillContext):
    """A `SkillContext` a Tier C proposal's notices are sent under.

    *protection_degraded* marks a safe default's notice as that mandatory kind
    (alert-delivery/v3 *Notices*), and *safe_default* any workflow's safe
    default, whose notice is not its trigger's own; only the dispatcher sets
    them. *proposal_id* is the proposal whose safe default this is, by which a
    ``protection_degraded`` notice is held once: the live attempt and one
    resumed after a restart name the same one.
    """

    notice_delivery: NoticeDelivery = NoticeDelivery.SEND_NOW
    protection_degraded: bool = False
    safe_default: bool = False
    proposal_id: str = ""


def proposal_context(context: SkillContext) -> ProposalContext:
    """*context* as a `ProposalContext`, unchanged where it is one."""
    if isinstance(context, ProposalContext):
        return context
    return ProposalContext(
        **{f.name: getattr(context, f.name) for f in fields(SkillContext)}
    )


def recovery_context(
    store: object,
    row: dict[str, Any],
    event_type: str,
    *,
    delivery: NoticeDelivery = NoticeDelivery.SEND_NOW,
) -> ProposalContext:
    """A context for the proposal *row* names.

    Its event time is the proposal's creation time, so an optional notice first
    attempted under this context and attempted again after a restart has the
    same outbox identity. A ``protection_degraded`` one is held by its proposal.
    """
    at, received = now_ms(), 0
    created = row.get("created_at_ms")
    if isinstance(created, int) and created > 0:
        at = received = created
    return ProposalContext(
        skill=None,
        event=OriEvent(
            event_id=str(row.get("event_id") or row.get("proposal_id") or ""),
            event_type=event_type,
            device_id=str(row.get("device_id") or ""),
            sensor_id="",
            timestamp=at,
            reading=None,
            received_at_ms=received,
        ),
        state_store=store,
        trigger_name=str(row.get("trigger_name") or ""),
        notice_delivery=delivery,
    )


def notice_delivery(ctx: object) -> NoticeDelivery:
    """Queue-only for a recovered proposal's queue-only context; else send now."""
    if isinstance(ctx, ProposalContext):
        return ctx.notice_delivery
    return NoticeDelivery.SEND_NOW
