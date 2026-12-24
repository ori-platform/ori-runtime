# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""
Hooks for pc-system-health skill.
Computes derived metrics that cannot be expressed in YAML conditions alone.
"""

import re

from ori.actions.executor_targets import process_target_from_context

# What each notice states of its own reading, whether or not a model explains it.
_FACTS = {
    "high_cpu": "CPU load is {value:.0f}%.",
    "high_memory": "Memory is {value:.0f}% full.",
    "disk_almost_full": "The disk is {value:.0f}% full. Free some space soon.",
    "abnormal_disk_writes": "Something is writing to the disk unusually fast.",
    "excessive_sleep_drain": "The battery is losing {value:.0f}% per hour.",
    "sleep_blocked": "{value:.0f} program(s) are keeping this machine awake{names}.",
    "cpu_overheating": "The processor is at {value:.0f} C. It is hot and may slow down.",
}


def pre_trigger_eval(context):
    """
    Called before trigger condition evaluation.
    Computes write_rate_mb_per_min from cumulative disk_write_mb delta.
    Injects derived values into context so YAML conditions can use them.
    Sets terminate_target_resolved from the executor's own target resolution,
    so the Tier C trigger proposes only a termination that names a process.
    """
    # Each for its own sensor only: no trigger uses either for another.
    reading = context.reading
    sensor_type = getattr(reading, "sensor_type", "")
    if sensor_type == "sleep_blocking_process":
        pid, _name = process_target_from_context(context)
        context.derived["terminate_target_resolved"] = pid is not None
    elif sensor_type == "disk_write_mb":
        rate = _write_rate_mb_per_min(context, reading)
        if rate is not None:
            context.derived["write_rate_mb_per_min"] = rate
    return context


def _write_rate_mb_per_min(context, reading):
    """The rate since this sensor's previous reading, or None without one."""
    previous = context.history.fetch_history(reading.sensor_id, 1)
    # A quality of 0 is an unreadable counter stored as 0 MB: against it, every
    # byte written since boot would look like one interval's writes.
    if not previous or not reading.quality or not previous[0].get("quality"):
        return None
    # The span is between two of the runtime's own receipts: two producer
    # times need not share a clock, and a receipt is the one both ends have.
    last_received_ms = previous[0].get("received_at_ms")
    if not isinstance(last_received_ms, int) or last_received_ms <= 0:
        return None
    elapsed_min = (context.received_at_ms - last_received_ms) / 60_000
    if elapsed_min <= 0:
        return None
    return (reading.value - previous[0]["value"]) / elapsed_min


def post_reasoning(result, ctx):
    """Open a notice with its device and measured fact; keep a model's advice."""
    fact = _FACTS.get(ctx.trigger_name)
    reading = ctx.reading
    if fact is None or reading is None:
        return result
    text = fact.format(value=reading.value, names=_blocking_names(reading.metadata))
    # Without a model the text is only the rule's name or that none answered.
    if result.reasoning_source in ("local_model", "gateway_model"):
        text = f"{text} {result.text}"
    result.text = f"{ctx.event.device_id}: {text}"
    return result


def _blocking_names(metadata):
    """Up to three blocking programs, as ``: a, b``, or "" when none is named.

    A program picks its own name, so only letters and digits are shown and none
    can put a link or an instruction in an operator's message.
    """
    processes = metadata.get("processes") if isinstance(metadata, dict) else None
    if not isinstance(processes, list):
        return ""
    names = [
        re.sub(r"[^A-Za-z0-9]", "_", str(p.get("name") or ""))[:20]
        for p in processes
        if isinstance(p, dict)
    ]
    shown = [name for name in dict.fromkeys(names) if name.strip("_")][:3]
    return f": {', '.join(shown)}" if shown else ""
