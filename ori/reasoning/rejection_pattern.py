# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The pattern an operator's rejection records, which caps a like event at
Tier A for a while."""

from __future__ import annotations

import asyncio
import datetime
import logging
from typing import Any

from ori.reasoning.elevator import SkillContext

logger = logging.getLogger("ori.reasoning.action_dispatcher")


async def store_rejection_pattern(
    store: Any,
    action: str,
    context: SkillContext,
    operator_response: str | None,
    expiry_days: int,
) -> None:
    """Persist a rejected Tier C pattern for future informational capping.

    *operator_response* is None for a phone reply, so no reply code
    reaches the prompt the pattern later informs.

    A busy or locked store is raised to the caller, the durable writer, which
    retries rather than dropping the pattern.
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

    # A reading or timestamp these buckets cannot represent raises, and the
    # writer counts the pattern lost; the rejection itself has resolved.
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
        expiry_days=expiry_days,
    )
    if asyncio.iscoroutine(maybe_coro):
        await maybe_coro
    logger.info(
        "Rejection stored for pattern %s — future identical patterns capped at Tier A",
        pattern_key,
    )
