# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The context a proposal read back from the store is settled under."""

from dataclasses import dataclass
from typing import Any

from ori.actions.alert_delivery import NoticeDelivery
from ori.network.events import OriEvent
from ori.reasoning.elevator import SkillContext
from ori.utils.time_utils import now_ms


@dataclass(kw_only=True)
class RecoveredProposalContext(SkillContext):
    """A `SkillContext` with no live event, and how its notices are delivered."""

    notice_delivery: NoticeDelivery


def recovery_context(
    store: object,
    row: dict[str, Any],
    event_type: str,
    *,
    delivery: NoticeDelivery = NoticeDelivery.SEND_NOW,
) -> RecoveredProposalContext:
    """A context for the proposal *row* names.

    A queue-only notice takes the proposal's creation time, so the notice a
    restart attempts again has the same outbox identity and is held once.
    """
    at, received = now_ms(), 0
    if delivery is NoticeDelivery.QUEUE_ONLY:
        created = row.get("created_at_ms")
        if isinstance(created, int) and created > 0:
            at = received = created
    return RecoveredProposalContext(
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
    if isinstance(ctx, RecoveredProposalContext):
        return ctx.notice_delivery
    return NoticeDelivery.SEND_NOW
