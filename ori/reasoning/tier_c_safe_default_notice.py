# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A Tier C safe default, and whether its notice is protection_degraded.

alert-delivery/v3 *Notices*: every safe default's notice is, unless the
proposal's decision state is ``rejected``. An approver's refusal is the only
closure that leaves protection as the operator chose it.
"""

import dataclasses
import logging
from typing import Any, Protocol

from ori.network.events import ActionResult, ActionTier
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_admission import REJECTED
from ori.reasoning.tier_c_recovery_context import ProposalContext

logger = logging.getLogger(__name__)


class _Executes(Protocol):
    async def _execute_immediately(
        self, action: str, tier: str, context: SkillContext
    ) -> ActionResult: ...


def _safe_default(context: SkillContext, *, degraded: bool) -> ProposalContext:
    """*context*, marked as a safe default's, and ``protection_degraded`` if so."""
    if isinstance(context, ProposalContext):
        return dataclasses.replace(
            context, safe_default=True, protection_degraded=degraded
        )
    fields = {
        f.name: getattr(context, f.name) for f in dataclasses.fields(SkillContext)
    }
    return ProposalContext(**fields, safe_default=True, protection_degraded=degraded)


async def run_safe_default(
    dispatcher: _Executes,
    action: str,
    context: SkillContext,
    tier: str = ActionTier.INFORMATIONAL,
    rejected: bool = False,
) -> ActionResult:
    """*action* executed at *tier* as an approval's safe default.

    Its notice is ``protection_degraded`` unless the proposal was *rejected*,
    or *tier* is B: the Tier B workflow runs its safe default at B, every Tier
    C path at C or A, and alert-delivery/v3 names only Tier C's.
    """
    degraded = not rejected and tier != ActionTier.SOFT_PHYSICAL
    context = _safe_default(context, degraded=degraded)
    return await dispatcher._execute_immediately(action, tier, context)


def policy_fallback(
    safe_default: str, tier: str, context: SkillContext
) -> tuple[str, str, SkillContext]:
    """The Tier A safe default a device policy's suppression runs instead.

    A suppressed Tier C act's notice is ``protection_degraded``: no row
    exists, so nothing was rejected.
    """
    context = _safe_default(context, degraded=tier == ActionTier.HARD_PHYSICAL)
    return safe_default, ActionTier.INFORMATIONAL, context


async def proposal_rejected(store: object, proposal_id: str) -> bool:
    """Whether *proposal_id*'s stored decision state is ``rejected``.

    A state that cannot be read is not: the notice stays mandatory.
    """
    read = getattr(store, "get_tier_c_proposal", None)
    if read is None:
        return False
    try:
        row: Any = await read(proposal_id)
    except Exception:
        logger.exception(
            "tier_c_safe_default_notice: proposal %s could not be read; its "
            "safe-default notice is sent as protection_degraded",
            proposal_id,
        )
        return False
    return isinstance(row, dict) and row.get("decision_state") == REJECTED
