# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Action Dispatcher — the agent's executor.

``ActionDispatcher`` is composed from one class per seam over
``DispatcherCore``, each in a private module under
``ori/reasoning/action_dispatcher/`` (``docs/DISPATCHER_SEAMS.md``). This module
only re-exports: patch a name where its caller reads it, in the private module.
"""

from ori.reasoning.action_dispatcher._dispatcher import (
    ActionDispatcher,
    ActionTier,
    SkillContext,
    UngovernedActionError,
)

__all__ = [
    "ActionDispatcher",
    "ActionTier",
    "SkillContext",
    "UngovernedActionError",
]
