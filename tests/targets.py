# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A fixed target for tests whose subject is not what an action acts on."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ori.reasoning.action_dispatcher import ActionDispatcher

TARGETED_ACTIONS = ("terminate_process", "reset_kernel_subsystem", "coap_command")


@dataclass(frozen=True)
class FixedTarget:
    """A target that never changes, admitted against *resource*."""

    shown: str = "pid 4242 (Zoom)"
    resource: dict[str, Any] = field(
        default_factory=lambda: {
            "target": "pid:4242",
            "coap_uri": "coap://192.0.2.1/valve",
        }
    )


@dataclass(frozen=True)
class ProcessHandle:
    """Stands in for psutil's handle on a process that does not exist."""

    pid: int
    started: float = 1.0

    def create_time(self) -> float:
        return self.started


class TargetedDispatcher(ActionDispatcher):
    """An `ActionDispatcher` on which every targeted action has a target.

    The runtime registers real resolvers
    (`ori/runtime/_targeted_actions.py`); with none, each such action is
    refused before any ask or act.
    """

    def __init__(self, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
        super().__init__(*args, **kwargs)
        for action in TARGETED_ACTIONS:
            self.register_resource_resolver(action, lambda _context: FixedTarget())
