# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The context a Tier C proposal's notices are sent under."""

from dataclasses import dataclass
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
    them.
    """

    notice_delivery: NoticeDelivery = NoticeDelivery.SEND_NOW
    protection_degraded: bool = False
    safe_default: bool = False


def recovery_context(
    store: object,
    row: dict[str, Any],
    event_type: str,
    *,
    delivery: NoticeDelivery = NoticeDelivery.SEND_NOW,
) -> ProposalContext:
    """A context for the proposal *row* names.

    Its event time is the proposal's creation time, so a safe-default notice
    first attempted under this context and attempted again after a restart has
    the same outbox identity and is held once. One first attempted under the
    live event's own context has another.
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
