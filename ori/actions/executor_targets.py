# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The target a host-state executor acts on, read from its skill context.

`terminate_process` and `reset_kernel_subsystem` each resolve one target
from the event that raised them; the dispatcher's resource resolvers use the
same functions, so the act that is admitted is the act that runs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ori.reasoning.elevator import SkillContext


def _process_target(entry: object) -> tuple[int, str] | None:
    """*entry*'s ``(pid, name)`` when it names a process that can exist.

    A pid is a positive integer, or a string of digits for one; a bool, zero
    or a negative number (an unparsed pid) names no process.
    """
    if not isinstance(entry, dict):
        return None
    pid = entry.get("pid")
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    if isinstance(pid, str) and pid.isascii() and pid.isdigit():
        pid = int(pid)
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    return pid, name.strip()


def process_target_from_context(ctx: object) -> tuple[int | None, str]:
    """Resolve a single process target for `terminate_process`.

    Resolution order:
    1. Explicit event context override: `event.context["terminate_process"]`
       with `{pid, name}`.
    2. `event.reading.metadata["recommended_process"]`.
    3. Exactly one process in `event.reading.metadata["processes"]`.

    *ctx* is anything with the event as `.event`: the dispatcher's skill
    context, or a hook's context when a trigger asks whether a target exists.
    """
    event = getattr(ctx, "event", None) if ctx else None
    if not event:
        return None, ""

    context = event.context if isinstance(event.context, dict) else {}
    override = _process_target(context.get("terminate_process"))
    if override is not None:
        return override

    reading = event.reading
    if reading is None:
        return None, ""
    metadata = reading.metadata if isinstance(reading.metadata, dict) else {}

    recommended = _process_target(metadata.get("recommended_process"))
    if recommended is not None:
        return recommended

    processes = metadata.get("processes", [])
    if not isinstance(processes, list):
        return None, ""
    valid = [t for t in map(_process_target, processes) if t is not None]
    if len(valid) == 1:
        return valid[0]
    return None, ""


def kernel_subsystem_from_context(ctx: SkillContext) -> str:
    """Resolve subsystem target for `reset_kernel_subsystem`.

    Resolution order:
    1. Explicit event context override:
       `event.context["reset_kernel_subsystem"]` as either
       `{"subsystem": "<name>"}` or `"<name>"`.
    2. Reading metadata keys: `kernel_subsystem` then `subsystem`.
    """
    if not ctx or not ctx.event:
        return ""

    raw = ctx.event.context.get("reset_kernel_subsystem", "")
    if isinstance(raw, dict):
        subsystem = raw.get("subsystem")
        if isinstance(subsystem, str) and subsystem.strip():
            return subsystem.strip()
    elif isinstance(raw, str) and raw.strip():
        return raw.strip()

    reading = ctx.event.reading
    if reading is None:
        return ""

    for key in ("kernel_subsystem", "subsystem"):
        value = reading.metadata.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""
