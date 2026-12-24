# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A governed Tier C approval from its commit to the act.

The admission of an affirmative reply, the two refusals that close an approval before it is dispatched, a
cancellation that leaves it to restart settlement, the marker that lands
beside the act, and the settlement of an approval whose workflow failed
before the executor was invoked: tier-c-approval/v1's
`dispatch_not_proven`, reached live under `state_reason` `workflow_failed`
rather than waiting for a restart.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import time
from collections.abc import Callable
from typing import Any, Literal

from ori.network.events import ActionResult, OriEvent
from ori.reasoning.action_taken import NOT_PERFORMED, UNRECORDED_SUFFIX
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_admission import (
    APPROVAL_EXPIRED_UNDISPATCHED,
    APPROVED_PENDING_DISPATCH,
    DISPATCH_NOT_PROVEN,
    DISPATCH_REFUSED_CONTENTION,
    DISPATCH_STARTED,
    UNCERTAIN_STATES,
)
from ori.reasoning.tier_c_approvers import admitted_as
from ori.reasoning.tier_c_recovery_context import proposal_context

# The dispatcher's own logger: these lines are its, moved here for room.
logger = logging.getLogger("ori.reasoning.action_dispatcher")

Resolved = Callable[..., ActionResult]


def _notify(d: Any, proposal_id: str, *args: Any) -> None:
    """The operator notice, which never undoes the act or refusal it reports."""
    try:
        d._governed_notify(*args)
    except Exception:
        logger.exception(
            "ActionDispatcher: the notice for proposal %s could not be sent",
            proposal_id,
        )


async def refuse_before_act(
    d: Any,
    action: str,
    context: SkillContext,
    store: Any,
    row: dict[str, Any],
    gate_token: Any,
    deadline: float,
    resolved: Resolved,
) -> ActionResult | None:
    """The result of an approval closed before dispatch, or None to dispatch."""
    proposal_id = str(row["proposal_id"])
    safe_default_action = str(row["safe_default_action"])
    if d._clock() > deadline:
        logger.critical(
            "ActionDispatcher: approved proposal %s expired before dispatch; not "
            "carried out, a fresh proposal is required",
            proposal_id,
        )
        recorded = await d._close_now(
            store,
            proposal_id,
            APPROVAL_EXPIRED_UNDISPATCHED,
            from_states=(APPROVED_PENDING_DISPATCH,),
            reason="expired",
            safe_default_action=safe_default_action,
        )
        safe = await d._safe_default_intent(
            store, proposal_id, safe_default_action, context, reason="expired"
        )
        _notify(
            d,
            proposal_id,
            action,
            context,
            f"approval {proposal_id} not carried out: expired",
        )
        return resolved(
            False,
            APPROVAL_EXPIRED_UNDISPATCHED
            if recorded
            else f"{APPROVAL_EXPIRED_UNDISPATCHED}{UNRECORDED_SUFFIX}",
            bool(safe is not None and safe.executed),
            _stamp(safe),
        )
    if (
        gate_token is not None
        and d._resource_gate is not None
        and not await d._resource_gate.reply_admitted(gate_token)
    ):
        logger.critical(
            "ActionDispatcher: approved proposal %s refused at dispatch — an "
            "opposing act holds its resource; not carried out",
            proposal_id,
        )
        recorded = await d._close_now(
            store,
            proposal_id,
            DISPATCH_REFUSED_CONTENTION,
            from_states=(APPROVED_PENDING_DISPATCH,),
            reason="resource_held",
            safe_default_action=safe_default_action,
        )
        safe = await d._safe_default_intent(
            store, proposal_id, safe_default_action, context, reason="contention"
        )
        _notify(
            d,
            proposal_id,
            action,
            context,
            f"approval {proposal_id} not carried out: the resource is held; "
            "a fresh evaluation is required",
        )
        return resolved(
            False,
            DISPATCH_REFUSED_CONTENTION
            if recorded
            else f"{DISPATCH_REFUSED_CONTENTION}{UNRECORDED_SUFFIX}",
            bool(safe is not None and safe.executed),
            _stamp(safe),
        )
    return None


def _retrieve(task: asyncio.Future[Any]) -> None:
    # A write nobody is left waiting on still has its failure read, not warned.
    if not task.cancelled():
        task.exception()


async def _answer(admission: asyncio.Future[Any], proposal_id: str) -> str:
    """The admission's own answer, however often its waiter is cancelled.

    Only the loop cancelling the write itself, at its own end, leaves none.
    """
    while True:
        try:
            return str(await asyncio.shield(admission))
        except asyncio.CancelledError:
            if admission.cancelled():
                return ""
        except Exception:
            logger.exception(
                "ActionDispatcher: the admission of proposal %s failed after a "
                "cancellation; its row is left unapproved",
                proposal_id,
            )
            return ""


async def admit_reply(
    d: Any,
    store: Any,
    proposal_id: str,
    authority: tuple[bytes, str] | None,
    inbound: Any,
    local_console_mode: bool,
    operator_response: str | None,
    token_id: str,
    resolved: Resolved,
    *,
    answer: Literal["yes", "no"],
) -> str:
    """Admit one reply giving *answer* and return the store's answer.

    A store that cannot answer, or a call that cannot be built, leaves the reply
    unapproved, and a `no` then ends nothing. The write is shielded, so no
    cancellation abandons it: the caller waits for the store's own answer and
    its row names the approval only if that answer is `committed`.
    """
    refusal = answer == "no"
    write = "refuse_tier_c_proposal" if refusal else "admit_tier_c_approval"
    if store is None or not hasattr(store, write):
        return "store_unavailable"
    snapshot, binding = authority if authority is not None else (b"", "")
    channel = "local_console" if local_console_mode else "reply"
    admission: asyncio.Future[Any] | None = None
    try:
        reply = {
            "ingress_channel": inbound.channel if inbound is not None else channel,
            "ingress_from": inbound.from_number if inbound is not None else "",
            "ingress_message_id": (
                inbound.provider_message_id if inbound is not None else ""
            ),
            "operator_response": str(operator_response or ""),
            **admitted_as(d._approvers, inbound),
        }
        started = asyncio.ensure_future(
            store.refuse_tier_c_proposal(proposal_id, **reply)
            if refusal
            else store.admit_tier_c_approval(
                proposal_id,
                binding_digest=binding,
                authority_json=snapshot.decode("utf-8"),
                reservation_ceiling=d._pending_ceiling,
                offline_token_id=token_id,
                **reply,
            )
        )
        admission = started
        started.add_done_callback(_retrieve)
        return str(await asyncio.shield(started))
    except asyncio.CancelledError as exc:
        stored = "" if admission is None else await _answer(admission, proposal_id)
        committed = stored == "committed"
        acted = resolved(
            executed=False,
            approved=True if committed else None,
            action_taken=NOT_PERFORMED if committed else "",
            operator_response=operator_response,
            safe_default_used=False,
        )
        setattr(exc, "ori_acted", acted)  # noqa: B010
        raise
    except Exception:
        logger.exception(
            "ActionDispatcher: the approval of proposal %s could not be committed; "
            "the reply is not an approval",
            proposal_id,
        )
        return "store_unavailable"


def retry_notice(proposal_id: str, refusal: bool) -> str:
    """What the operator is told when a reply could not be committed."""
    if refusal:
        return f"refusal {proposal_id} could not be recorded; reply NO again to refuse"
    return f"approval {proposal_id} could not be recorded; reply again to approve"


async def before_the_act(
    d: Any,
    action: str,
    context: SkillContext,
    store: Any,
    row: dict[str, Any],
    gate_token: Any,
    deadline: float,
    resolved: Resolved,
) -> ActionResult | None:
    """The result of an approval that ends before its executor, or None to act.

    A refusal or a failed check settles the row now; a cancellation leaves the
    proposal to restart settlement and carries a not-performed result that
    names the committed approval, so the caller's row is never unapproved.
    """
    try:
        try:
            refused = await refuse_before_act(
                d, action, context, store, row, gate_token, deadline, resolved
            )
            if refused is not None:
                return refused
            schedule_dispatch_marker(d, store, str(row["proposal_id"]))
        except Exception:
            return await settle_undispatched(d, action, context, store, row, resolved)
    except asyncio.CancelledError as exc:
        setattr(exc, "ori_acted", resolved(False, NOT_PERFORMED, False))  # noqa: B010
        raise
    return None


def named_context(
    context: SkillContext, proposal_id: str, reason: str, safe_default_action: str
) -> SkillContext:
    """*context* naming the proposal a safe default follows, as its event does.

    The alert text and the event context carry the identifier, so an alert and
    a log record can be tied back to the decision they follow.
    """
    context = dataclasses.replace(proposal_context(context), proposal_id=proposal_id)
    event: OriEvent | None = getattr(context, "event", None)
    if event is None:
        return context
    named = dataclasses.replace(
        event,
        context={
            **dict(event.context or {}),
            "proposal_id": proposal_id,
            "operator_message": (
                f"ORI: proposal {proposal_id} {reason.replace('_', ' ')}; "
                f"safe default {safe_default_action}."
            ),
        },
    )
    return dataclasses.replace(context, event=named)


def _stamp(safe: ActionResult | None) -> int | None:
    """A completed safe default's own time, so its result takes no later read."""
    return safe.timestamp if safe is not None else None


def schedule_dispatch_marker(d: Any, store: Any, proposal_id: str) -> None:
    """Mark the approval `dispatch_started` beside the act, never ahead of it."""
    d._pending_outcomes[proposal_id] = time.monotonic()
    if store is not None and hasattr(store, "advance_tier_c_proposal"):

        async def mark() -> None:
            try:
                await store.advance_tier_c_proposal(
                    proposal_id,
                    DISPATCH_STARTED,
                    from_states=(APPROVED_PENDING_DISPATCH,),
                )
            except Exception:
                logger.exception(
                    "ActionDispatcher: dispatch of proposal %s began and could not "
                    "be marked; a restart before its outcome lands records it "
                    "dispatch_not_proven rather than replaying it",
                    proposal_id,
                )

        d._track_tier_d_task(
            asyncio.get_running_loop().create_task(mark(), name="dispatch-started")
        )


async def settle_undispatched(
    d: Any,
    action: str,
    context: SkillContext,
    store: Any,
    row: dict[str, Any],
    resolved: Resolved,
) -> ActionResult:
    """Settle an approval whose workflow failed before the executor was invoked.

    The move to `dispatch_not_proven` is conditional on the row still being
    `approved_pending_dispatch`; the live result names that state only once the
    move is confirmed, and otherwise the state read back, or unrecorded when
    neither can be established. A raised write is never read as a rollback.
    The operator is told in every case.
    """
    proposal_id = str(row["proposal_id"])
    d._pending_outcomes.pop(proposal_id, None)
    moved: bool | None = None
    try:
        moved = bool(
            await store.advance_tier_c_proposal(
                proposal_id,
                DISPATCH_NOT_PROVEN,
                from_states=(APPROVED_PENDING_DISPATCH,),
                reason="workflow_failed",
            )
        )
    except Exception:
        logger.exception(
            "ActionDispatcher: approved proposal %s could not be settled after its "
            "workflow failed; a restart settles it",
            proposal_id,
        )
    state: str | None = DISPATCH_NOT_PROVEN if moved else None
    if not moved:
        try:
            held = await store.get_tier_c_proposal(proposal_id)
            state = str(held["decision_state"]) if held else None
        except Exception:
            state = None
    if state in UNCERTAIN_STATES:
        d._uncertain[proposal_id] = state
    taken = state if state is not None else f"{DISPATCH_NOT_PROVEN}{UNRECORDED_SUFFIX}"
    # Only an uncertain or unknown row holds the outcome until reconciled; a
    # refusal that had already closed the row before the failure does not.
    held = state is None or state in UNCERTAIN_STATES
    blocked = (
        f"; {row.get('outcome')} on zone {row.get('zone_id')} is blocked until an "
        "operator reconciles it"
        if held
        else ""
    )
    logger.critical(
        "ActionDispatcher: approved proposal %s (%s) failed before dispatch; never "
        "replayed, and the row holds %s%s",
        proposal_id,
        action,
        taken,
        blocked,
    )
    _notify(
        d,
        proposal_id,
        action,
        context,
        f"approval {proposal_id} was not carried out: its workflow failed before "
        f"dispatch ({taken.replace('_', ' ')}){blocked}",
    )
    return resolved(False, taken, False)


async def kept_after(
    d: Any, store: Any, row: dict[str, Any], exc: Exception, acted: ActionResult | None
) -> ActionResult:
    """Close a still-open proposal, then keep a dispatch result already obtained.

    Without one, *exc* propagates; a failed close never replaces it.
    """
    proposal_id = str(row["proposal_id"])
    try:
        await d._abort_open_proposal(store, row, reason="workflow_failed")
    except Exception:
        logger.exception(
            "ActionDispatcher: proposal %s could not be closed after its workflow "
            "failed",
            proposal_id,
        )
    if acted is None:
        raise exc
    logger.exception(
        "ActionDispatcher: governed workflow for proposal %s failed after its "
        "dispatch result was obtained; the result is kept",
        proposal_id,
        exc_info=exc,
    )
    return acted
