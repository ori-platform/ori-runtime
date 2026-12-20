# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The signed device policy cache, which is also device-policy/v4's version floor."""

import sqlite3

from ori.state._core import StoreCore
from ori.state._device_policy_schema import DevicePolicyFloorError, floor_sync
from ori.utils.time_utils import now_ms


class DevicePolicyCacheStore(StoreCore):
    """The signed device policy cache and the version floor it holds."""

    async def record_device_policy(
        self,
        *,
        site_id: str,
        device_id: str,
        policy_version: int,
        tier: str,
        relay_b_enabled: bool,
        relay_c_enabled: bool,
        cloud_llm_enabled: bool,
        valid_until: int,
        issued_at: int,
        signature: str,
        raw_payload: str,
        cached_at_ms: int | None = None,
    ) -> None:
        """Commit a payload as the pair's floor, or raise `DevicePolicyFloorError`.

        The floor is read and the row written in one transaction, so a version
        below a floor another write raised meanwhile is refused here too.
        """
        await self._run_write(
            self._record_device_policy_sync,
            site_id,
            device_id,
            int(policy_version),
            (
                tier,
                1 if relay_b_enabled else 0,
                1 if relay_c_enabled else 0,
                1 if cloud_llm_enabled else 0,
                int(valid_until),
                int(issued_at),
                signature,
                raw_payload,
                int(cached_at_ms if cached_at_ms is not None else now_ms()),
            ),
        )

    def _record_device_policy_sync(
        self,
        site_id: str,
        device_id: str,
        policy_version: int,
        content: tuple[object, ...],
    ) -> None:
        assert self._conn is not None
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        floor = floor_sync(conn, site_id, device_id)
        if floor is not None and policy_version < floor:
            raise DevicePolicyFloorError(
                "below_floor",
                f"policy_version {policy_version} is below the floor {floor}",
            )
        conn.execute(
            """
            INSERT INTO device_policy_cache
                (site_id, device_id, policy_version, tier, relay_b_enabled,
                 relay_c_enabled, cloud_llm_enabled, valid_until, issued_at,
                 signature, raw_payload, cached_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(site_id, device_id, policy_version) DO UPDATE SET
                tier = excluded.tier,
                relay_b_enabled = excluded.relay_b_enabled,
                relay_c_enabled = excluded.relay_c_enabled,
                cloud_llm_enabled = excluded.cloud_llm_enabled,
                valid_until = excluded.valid_until,
                issued_at = excluded.issued_at,
                signature = excluded.signature,
                raw_payload = excluded.raw_payload,
                cached_at = excluded.cached_at
            """,
            (site_id, device_id, policy_version, *content),
        )
        conn.commit()

    async def get_device_policy_floor(self, site_id: str, device_id: str) -> int | None:
        """The pair's floor, None when no policy was applied for it.

        Raises `DevicePolicyFloorError` when corrupt, and whatever SQLite raises
        when unreadable; both mean `floor_unavailable`.
        """
        return await self._run_read(floor_sync, site_id, device_id)

    async def get_latest_device_policy_cache(
        self, site_id: str, device_id: str
    ) -> dict | None:
        """The pair's stored policy: its row with the highest version."""
        return await self._run_read(
            self._get_latest_device_policy_cache_sync, site_id, device_id
        )

    def _get_latest_device_policy_cache_sync(
        self,
        conn: sqlite3.Connection,
        site_id: str,
        device_id: str,
    ) -> dict | None:
        row = conn.execute(
            """
            SELECT policy_version, tier, relay_b_enabled, relay_c_enabled,
                   cloud_llm_enabled, valid_until, issued_at, signature,
                   raw_payload, cached_at
            FROM device_policy_cache
            WHERE site_id = ? AND device_id = ?
            ORDER BY policy_version DESC, id DESC
            LIMIT 1
            """,
            (site_id, device_id),
        ).fetchone()
        if row is None:
            return None
        return {
            "policy_version": row["policy_version"],
            "tier": str(row["tier"]),
            "relay_b_enabled": bool(row["relay_b_enabled"]),
            "relay_c_enabled": bool(row["relay_c_enabled"]),
            "cloud_llm_enabled": bool(row["cloud_llm_enabled"]),
            "valid_until": int(row["valid_until"]),
            "issued_at": int(row["issued_at"]),
            "signature": str(row["signature"]),
            "raw_payload": str(row["raw_payload"]),
            "cached_at": int(row["cached_at"]),
        }
