# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Reads of what the firmware fault bound has dropped (``_firmware_faults``)."""

from __future__ import annotations

import sqlite3

from ori.state._core import StoreCore


class FirmwareFaultStore(StoreCore):
    """Reads of what the fault bound has dropped."""

    async def firmware_faults_pruned(self) -> dict[str, int]:
        """Faults deleted by the bound, per device; a device that lost none is absent."""
        return await self._run_read(self._firmware_faults_pruned_sync)

    @staticmethod
    def _firmware_faults_pruned_sync(conn: sqlite3.Connection) -> dict[str, int]:
        rows = conn.execute(
            "SELECT device_id, pruned FROM firmware_fault_pruned ORDER BY device_id"
        ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}
