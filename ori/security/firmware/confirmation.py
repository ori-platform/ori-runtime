# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Cross-store epoch confirmation coordinator.

Approval is the authority boundary (ori-specs/device-provisioning/v1.md).
The offline provisioner promotes an anchor locally and records a durable
``confirmation_pending`` obligation, but authority becomes *effective*
only when the runtime store and the evidence store agree on the identical
``anchor_epoch_id``. The gates -- not the local ``approved`` flag --
enforce that: firmware commands and provisioning approvals do not reach
firmware, and firmware evidence is not accepted, until the active epoch is
``confirmed``.

This coordinator is the one place that reconciles the two stores. It is
runtime-owned and holds exactly what it needs -- the runtime store and
the evidence-chain handle -- rather than being folded into the evidence
attestor, which must not own reconciliation. The runtime invokes it at
its earliest opportunity; recurring scheduling (startup, reconnect,
periodic) is layered on later around this same coordinator.

It reads and never writes the evidence side. An epoch becomes active there
only through a signed confirmation persisted by ingest, and the evidence
exchange carries a registration for the runtime's own anchor alone, so
nothing here can register a firmware device's anchor. Outcomes (never
overwriting the evidence store to force agreement):

- exact epoch match                          -> ``confirmed``
- evidence store unreadable, or no confirmed
  epoch for the device                       -> remain ``confirmation_pending``
- a *different* confirmed epoch              -> ``quarantined``
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

# Terminal + working states, matching the outbox and the spec.
CONFIRMED = "confirmed"
CONFIRMATION_PENDING = "confirmation_pending"
QUARANTINED = "quarantined"


class FirmwareConfirmationCoordinator:
    """Reconciles a locally-approved anchor with the evidence store.

    ``chain`` is the evidence-side view exposing ``active_anchor_epoch_id``
    (and optionally ``active_anchor_epoch_id_async``). ``store`` is the
    runtime state store.
    """

    def __init__(self, *, store: Any, chain: Any) -> None:
        self._store = store
        self._chain = chain

    async def confirm(self, device_id: str) -> str:
        """Attempt to confirm the device's currently active epoch.

        Returns the resulting confirmation status. Idempotent and safe to
        call repeatedly: an already-``confirmed`` epoch is left untouched
        (fail-stable), and a ``quarantined`` one is never re-resolved by a
        retry -- only an operator clears it.
        """
        device = await self._store.get_firmware_device(device_id)
        if device is None or not device.get("approved") or device.get("revoked"):
            # No active grant to confirm. A revoked or unapproved identity
            # has no epoch the runtime is asserting authority for.
            return CONFIRMATION_PENDING

        epoch = str(device.get("anchor_epoch_id", "") or "")
        if not epoch:
            return CONFIRMATION_PENDING

        status = await self._store.get_firmware_confirmation_status(device_id, epoch)
        if status == CONFIRMED:
            return CONFIRMED  # fail-stable: an already-confirmed epoch stands.
        if status == QUARANTINED:
            return QUARANTINED  # terminal until an operator resolves it.

        # A grant with no recorded operator decision behind it has nothing to
        # confirm.
        attribution = await self._store.firmware_active_promotion_attribution(device_id)
        if attribution is None:
            await self._record_attempt(device_id, epoch)
            return CONFIRMATION_PENDING

        try:
            chain_epoch = await self._readback(device_id)
        except Exception:
            return await self._unreachable(device_id, epoch)

        if chain_epoch is None:
            logger.warning(
                "[confirmation] no confirmed epoch for %s; epoch %s stays "
                "confirmation_pending: no path yet registers a firmware anchor "
                "with the evidence authority, so no confirmation can arrive",
                device_id,
                epoch,
            )
            await self._record_attempt(device_id, epoch)
            return CONFIRMATION_PENDING

        return await self._decide(device_id, epoch, chain_epoch)

    async def _decide(self, device_id: str, epoch: str, chain_epoch: str) -> str:
        if chain_epoch == epoch:
            await self._store.resolve_firmware_confirmation(
                device_id, epoch, status=CONFIRMED, at_ms=now_ms()
            )
            return CONFIRMED
        # The two stores disagree on the active epoch. Quarantine for
        # operator review; never overwrite the evidence store to force
        # agreement.
        logger.error(
            "[confirmation] epoch disagreement for %s: runtime %s, evidence "
            "store %s; quarantining for operator review",
            device_id,
            epoch,
            chain_epoch,
        )
        await self._store.resolve_firmware_confirmation(
            device_id, epoch, status=QUARANTINED, at_ms=now_ms()
        )
        return QUARANTINED

    async def _unreachable(self, device_id: str, epoch: str) -> str:
        # Fail-closed path for granting authority: remain pending, retried
        # later, never optimistic. The exception is not logged: raised by the
        # chain handle, it can name the private component or its files.
        logger.warning(
            "[confirmation] confirmation authority unreachable for %s epoch %s; "
            "remaining confirmation_pending",
            device_id,
            epoch,
        )
        await self._record_attempt(device_id, epoch)
        return CONFIRMATION_PENDING

    async def _record_attempt(self, device_id: str, epoch: str) -> None:
        # Recorded so a stuck grant is visibly being worked rather than idle.
        await self._store.record_firmware_confirmation_attempt(
            device_id, epoch, now_ms()
        )

    async def _readback(self, device_id: str) -> str | None:
        # The evidence-bound view awaits its worker directly; a thread from the
        # loop's default executor would sit blocked on it.
        read = getattr(self._chain, "active_anchor_epoch_id_async", None)
        if read is not None:
            result = await read(device_id)
        else:
            result = await asyncio.to_thread(
                self._chain.active_anchor_epoch_id, device_id
            )
        return str(result) if result is not None else None
