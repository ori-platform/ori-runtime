# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Attests a declined Tier C proposal once its safe default has settled.

Append-after-log: read back from the store after the intent is marked, never
ahead of it, and a failure to sign is logged and left for a later process. No
failure here reaches the decision or the safe default, both already durable.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Protocol

from ori.security.evidence.declined import DeclinedUnavailableError
from ori.security.evidence.first_party import (
    FirstPartyEvidenceAttestor,
    ForeignIdentityError,
)
from ori.security.evidence.policy import safe_failure_reason

logger = logging.getLogger(__name__)

ATTESTATION_BOUND_S = 10.0
#: The start's read of what earlier processes left, the only part it awaits.
SNAPSHOT_BOUND_S = 3.0


async def _attest(
    attestor: FirstPartyEvidenceAttestor,
    store: object,
    proposal_id: str,
    *,
    late: bool,
) -> list[str]:
    """Attest each settled declined proposal read; the refusals, one per proposal."""
    reader = getattr(store, "get_settled_declined_tier_c_proposals", None)
    if reader is None:
        return []
    rows = await reader(proposal_id, device_id=attestor.device_id)
    return await _sign(attestor, rows, late=late)


async def _sign(
    attestor: FirstPartyEvidenceAttestor,
    rows: list[dict[str, object]],
    *,
    late: bool,
) -> list[str]:
    """Attest each row; the refusals, one per proposal."""
    refused: list[str] = []
    for row in rows:
        try:
            await attestor.attest_tier_c_declined(row, late=late)
        except (DeclinedUnavailableError, ForeignIdentityError) as exc:
            refused.append(f"{row.get('proposal_id')}: {exc}")
    return refused


async def attest_declined(
    attestor: FirstPartyEvidenceAttestor | None,
    store: object,
    proposal_id: str,
    *,
    late: bool,
) -> None:
    """Attest *proposal_id* if it is declined and its safe default settled.

    *late* when the process attesting it is not the one that committed the
    decision. Never raises.
    """
    if attestor is None or store is None or not proposal_id:
        return
    try:
        refused = await asyncio.wait_for(
            _attest(attestor, store, proposal_id, late=late), ATTESTATION_BOUND_S
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(
            "[evidence] declined proposal %s was not attested (%s); a later "
            "process attests it",
            proposal_id,
            safe_failure_reason(exc),
        )
        return
    for reason in refused:
        logger.error("[evidence] declined proposal not attested: %s", reason)


class Deferring(Protocol):
    """The dispatcher's attestor and record writer, as a declined row needs them."""

    _evidence_attestor: FirstPartyEvidenceAttestor | None

    def _defer_record(
        self, write: Callable[[], Awaitable[None]], *, label: str
    ) -> None: ...


def defer_declined(
    dispatcher: Deferring, store: object, proposal_id: str, late: bool
) -> None:
    """Queue :func:`attest_declined` on the dispatcher's record writer."""
    attestor = dispatcher._evidence_attestor
    dispatcher._defer_record(
        lambda: attest_declined(attestor, store, proposal_id, late=late),
        label=f"tier_c_declined proposal_id={proposal_id}",
    )


async def read_declined_left_unattested(
    store: object, device_id: str
) -> list[dict[str, object]]:
    """*device_id*'s settled declined proposals, read at start before any can be
    decided.

    Read before the dispatcher exists, so each was decided by an earlier
    process. Bounded; a failure or timeout reads nothing and the next start
    reads again. Never raises.
    """
    reader = getattr(store, "get_settled_declined_tier_c_proposals", None)
    if reader is None:
        return []
    try:
        rows: list[dict[str, object]] = await asyncio.wait_for(
            reader("", device_id=device_id), SNAPSHOT_BOUND_S
        )
    except asyncio.CancelledError:
        raise
    except TimeoutError:
        logger.warning(
            "[evidence] the declined-proposal read did not finish within %.0fs; "
            "the next start retries",
            SNAPSHOT_BOUND_S,
        )
        return []
    except Exception as exc:
        logger.warning(
            "[evidence] the declined-proposal scan failed (%s); the next start retries",
            safe_failure_reason(exc),
        )
        return []
    return rows


async def attest_declined_snapshot(
    attestor: FirstPartyEvidenceAttestor, rows: list[dict[str, object]]
) -> None:
    """Attest, late, the rows the start read; one already attested is left.

    Run as a tracked background task off the start's path, which stop cancels
    before the attestor closes. Never raises but for its cancellation.
    """
    try:
        refused = await _sign(attestor, rows, late=True)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(
            "[evidence] the declined-proposal scan failed (%s); the next start retries",
            safe_failure_reason(exc),
        )
        return
    if refused:
        logger.error(
            "[evidence] %d declined proposal(s) cannot be attested: %s",
            len(refused),
            "; ".join(refused[:5]),
        )
