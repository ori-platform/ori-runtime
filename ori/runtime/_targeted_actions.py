# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The executors that act on a target the event chose, each beside the
resolver the dispatcher admits, asks and checks with.

An executor acts on the target its context carries, never on one it reads
from the event itself.
"""

from __future__ import annotations

import logging

from ori.actions.coap import CoAPAction, CoAPCommandTarget
from ori.actions.executor_targets import (
    kernel_subsystem_from_context,
    process_target_from_context,
)
from ori.actions.process_manager import ProcessManagerAction, ProcessTarget
from ori.actions.system_control import KernelSubsystemTarget, SystemControlAction
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_targets import target_of
from ori.reasoning.elevator import SkillContext
from ori.runtime._device_io import coap_command_from_context

logger = logging.getLogger(__name__)


def register_targeted_actions(
    dispatcher: ActionDispatcher,
    *,
    processes: ProcessManagerAction,
    system: SystemControlAction,
    coap: CoAPAction,
) -> None:
    """Register each targeted action's executor and resolver on *dispatcher*."""

    def process_target(ctx: SkillContext) -> ProcessTarget | None:
        pid, name = process_target_from_context(ctx)
        return None if pid is None else processes.resolve(pid, name)

    async def terminate_process(_action: str, ctx: SkillContext) -> bool:
        target = target_of(ctx)
        if not isinstance(target, ProcessTarget):
            return False
        return await processes.terminate_process(target)

    def subsystem_target(ctx: SkillContext) -> KernelSubsystemTarget | None:
        return system.resolve(kernel_subsystem_from_context(ctx))

    async def reset_kernel_subsystem(_action: str, ctx: SkillContext) -> bool:
        target = target_of(ctx)
        if not isinstance(target, KernelSubsystemTarget):
            return False
        return await system.reset_kernel_subsystem(target.subsystem)

    def coap_target(ctx: SkillContext) -> CoAPCommandTarget | None:
        name, payload_override = coap_command_from_context(ctx)
        if not name:
            logger.warning(
                "[runtime] coap_command requested but no command was resolved from "
                "trigger=%r (expected skill.config.coap.trigger_commands or event "
                "metadata coap_command)",
                getattr(ctx, "trigger_name", ""),
            )
            return None
        return coap.resolve(name, payload_override)

    async def coap_command(_action: str, ctx: SkillContext) -> bool | str:
        target = target_of(ctx)
        if not isinstance(target, CoAPCommandTarget):
            return False
        return await coap.execute_command(target)

    dispatcher.register_resource_resolver("terminate_process", process_target)
    dispatcher.register_executor("terminate_process", terminate_process)
    dispatcher.register_resource_resolver("reset_kernel_subsystem", subsystem_target)
    dispatcher.register_executor("reset_kernel_subsystem", reset_kernel_subsystem)
    dispatcher.register_resource_resolver("coap_command", coap_target)
    dispatcher.register_executor("coap_command", coap_command)
