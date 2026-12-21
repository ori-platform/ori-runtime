# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""
Hooks for pc-system-health skill.
Computes derived metrics that cannot be expressed in YAML conditions alone.
"""

from ori.actions.executor_targets import process_target_from_context


def pre_trigger_eval(context):
    """
    Called before trigger condition evaluation.
    Computes write_rate_mb_per_min from cumulative disk_write_mb delta.
    Injects derived values into context so YAML conditions can use them.
    Sets terminate_target_resolved from the executor's own target resolution,
    so the Tier C trigger proposes only a termination that names a process.
    """
    pid, _name = process_target_from_context(context)
    context.derived["terminate_target_resolved"] = pid is not None

    current_write_mb = context.readings.get("disk_write_mb", 0)
    previous = context.history.fetch_history("disk_write_mb", 1)
    last_write_mb = previous[0].get("value") if previous else None
    # The span is between two of the runtime's own receipts: two producer
    # times need not share a clock, and a receipt is the one both ends have.
    last_received_ms = previous[0].get("received_at_ms") if previous else None

    if (
        isinstance(last_write_mb, (int, float))
        and isinstance(last_received_ms, int)
        and last_received_ms > 0
    ):
        elapsed_min = (context.received_at_ms - last_received_ms) / 60_000
        if elapsed_min > 0:
            delta = current_write_mb - last_write_mb
            context.derived["write_rate_mb_per_min"] = delta / elapsed_min
            baseline = context.history.avg_hours("write_rate_mb_per_min", 1) or 1.0
            context.derived["write_rate_ratio"] = (
                context.derived["write_rate_mb_per_min"] / baseline
            )

    return context


def post_reasoning(result, ctx):
    """
    Enriches sleep_blocked reasoning with specific process names
    and actionable termination suggestion.
    """
    if ctx.trigger_name == "sleep_blocked":
        processes = ctx.readings.get("sleep_blocking_processes_metadata", {})
        process_list = processes.get("processes", [])

        if process_list:
            names = [p["name"] for p in process_list]
            result.metadata["blocking_process_names"] = ", ".join(names)
            result.metadata["blocking_pids"] = [p["pid"] for p in process_list]

            # Note for future Tier C action:
            # These PIDs can be terminated with psutil.Process(pid).terminate()
            # without root privileges, as they are user-owned processes.
            # Phase 2: implement process_manager action with approval workflow.

    return result
