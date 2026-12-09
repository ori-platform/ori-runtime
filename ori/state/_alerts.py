# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The outbound alert outbox and delivery receipts."""

import json
import secrets
import sqlite3

from ori.state._core import StoreCore
from ori.utils.time_utils import monotonic_ms, now_ms


class AlertOutboxStore(StoreCore):
    """The outbound alert outbox and delivery receipts."""

    # ─── alert_outbox ─────────────────────────────────────────────────────────

    async def enqueue_alert(
        self,
        *,
        alert_id: str,
        channel: str,
        recipient: str,
        message: str,
        intent: str = "tier_a_alert",
        template_variables: tuple[str, ...] = (),
        action_tier: str,
        trigger_name: str,
        original_ts: int,
        notice_kind: str,
        report_alert_id: str | None = None,
        alert_class: str | None = None,
    ) -> bool:
        """Insert an outbound alert row into alert_outbox.

        *report_alert_id* is the opaque id alert-delivery/v1 publishes for the
        notice; a random one is minted when none is given.

        Returns:
            True if a new row was inserted, False if a row with alert_id already
            exists (deduplicated by UNIQUE constraint).
        """
        return await self._run_write(
            self._enqueue_alert_sync,
            alert_id,
            channel,
            recipient,
            message,
            intent,
            template_variables,
            action_tier,
            trigger_name,
            original_ts,
            notice_kind,
            report_alert_id or secrets.token_hex(16),
            alert_class,
        )

    def _enqueue_alert_sync(
        self,
        alert_id: str,
        channel: str,
        recipient: str,
        message: str,
        intent: str,
        template_variables: tuple[str, ...],
        action_tier: str,
        trigger_name: str,
        original_ts: int,
        notice_kind: str,
        report_alert_id: str,
        alert_class: str | None,
    ) -> bool:
        assert self._conn is not None
        # A new row is held from before it is visible, so no summary reads it
        # as found at start; an existing row's hold is never touched. This is
        # the only writer, so the row cannot appear between the two steps.
        new_row = (
            self._conn.execute(
                "SELECT 1 FROM alert_outbox WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            is None
        )
        if new_row:
            with self._alert_hold_lock:
                self._alert_held_since[alert_id] = monotonic_ms()
        inserted = False
        try:
            cur = self._conn.execute(
                """
                INSERT INTO alert_outbox
                    (alert_id, channel, recipient, message, intent,
                     template_variables_json, action_tier, trigger_name, original_ts,
                     queued_at_ms, notice_kind, report_alert_id, alert_class,
                     retry_seq, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        (SELECT COALESCE(MAX(retry_seq), 0) + 1 FROM alert_outbox), 'pending')
                ON CONFLICT(alert_id) DO NOTHING
                """,
                (
                    alert_id,
                    channel,
                    recipient,
                    message,
                    intent,
                    json.dumps(list(template_variables), separators=(",", ":")),
                    action_tier,
                    trigger_name,
                    original_ts,
                    now_ms(),
                    notice_kind,
                    report_alert_id,
                    alert_class,
                ),
            )
            self._conn.commit()
            inserted = int(cur.rowcount) > 0
        finally:
            if new_row and not inserted:
                with self._alert_hold_lock:
                    self._alert_held_since.pop(alert_id, None)
        return inserted

    async def get_retryable_alerts(
        self,
        limit: int = 50,
        *,
        mandatory: bool | None = None,
        exclude: frozenset[str] = frozenset(),
    ) -> list[dict]:
        """Fetch pending/failed outbox alerts in queue order, first in first out.

        A row takes the next ``retry_seq`` when it is queued and again when an
        attempt fails, so a failed row goes behind every row queued before then
        and none can be overtaken for ever. The order reads no clock. With
        *mandatory*, only mandatory (``True``) or optional (``False``) rows. Rows
        whose id is in *exclude* are left out before the limit is applied.
        """
        return await self._run_read(
            self._get_retryable_alerts_sync, limit, mandatory, exclude
        )

    def _get_retryable_alerts_sync(
        self,
        conn: sqlite3.Connection,
        limit: int,
        mandatory: bool | None,
        exclude: frozenset[str] = frozenset(),
    ) -> list[dict]:
        rows = conn.execute(
            """
            SELECT alert_id, channel, recipient, message, intent,
                   template_variables_json, action_tier, trigger_name,
                   original_ts, queued_at_ms, attempt_count, last_attempt_ts, status,
                   notice_kind, report_alert_id, alert_class
            FROM alert_outbox
            WHERE status IN ('pending', 'failed')
              AND (? IS NULL OR (COALESCE(notice_kind, '') != 'optional') = ?)
              AND alert_id NOT IN (SELECT value FROM json_each(?))
            ORDER BY retry_seq ASC, id ASC
            LIMIT ?
            """,
            (mandatory, mandatory, json.dumps(sorted(exclude)), limit),
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["template_variables"] = tuple(
                json.loads(item.pop("template_variables_json"))
            )
            result.append(item)
        return result

    async def alert_is_retryable(self, alert_id: str) -> bool:
        """Whether the row is still pending or failed, read now."""
        return await self._run_read(self._alert_is_retryable_sync, alert_id)

    def _alert_is_retryable_sync(self, conn: sqlite3.Connection, alert_id: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM alert_outbox WHERE alert_id = ? AND status IN ('pending', 'failed')",
            (alert_id,),
        ).fetchone()
        return row is not None

    async def get_alert_outbox_summary(self) -> dict[str, int | None]:
        """Return a bounded health summary for pending/failed outbound alerts."""
        return await self._run_read(self._get_alert_outbox_summary_sync)

    def _get_alert_outbox_summary_sync(
        self,
        conn: sqlite3.Connection,
    ) -> dict[str, int | None]:
        row = conn.execute(
            """
            SELECT COUNT(*) AS backlog_count,
                   MIN(original_ts) AS oldest_queued_original_ts,
                   MIN(queued_at_ms) AS oldest_queued_at_ms
            FROM alert_outbox
            WHERE status IN ('pending', 'failed')
            """
        ).fetchone()
        backlog_count = int(row["backlog_count"] or 0)
        oldest_ts = (
            int(row["oldest_queued_original_ts"])
            if row["oldest_queued_original_ts"] is not None
            else None
        )
        oldest_queued_at = (
            int(row["oldest_queued_at_ms"])
            if row["oldest_queued_at_ms"] is not None
            else None
        )
        summary: dict[str, int | None] = {
            "backlog_count": backlog_count,
            # The producer's account, reported beside the store's own receipt.
            "oldest_queued_original_ts": oldest_ts,
            "oldest_queued_at_ms": oldest_queued_at,
        }
        # runtime-health/v4 counts each mandatory kind by the notice kind fixed
        # at enqueue, never by the tier a notice was dispatched at. A row a
        # provider once accepted is resolved, though the outbox retries it.
        for kind in ("tier_d", "protection_degraded"):
            row = conn.execute(
                """
                SELECT COUNT(*) AS unresolved, MAX(attempt_count) AS max_attempts,
                       MIN(queued_at_ms) AS oldest_queued_at_ms
                FROM alert_outbox
                WHERE status IN ('pending', 'failed') AND notice_kind = ?
                  AND accepted_at_ms IS NULL
                """,
                (kind,),
            ).fetchone()
            summary[f"{kind}_unresolved_count"] = int(row["unresolved"] or 0)
            summary[f"{kind}_max_attempts"] = row["max_attempts"]
            summary[f"{kind}_oldest_queued_at_ms"] = row["oldest_queued_at_ms"]
        row = conn.execute(
            """
            SELECT MIN(queued_at_ms) AS oldest FROM alert_outbox
            WHERE status IN ('pending', 'failed') AND accepted_at_ms IS NULL
              AND COALESCE(notice_kind, '') != 'tier_d'
            """
        ).fetchone()
        summary["oldest_non_tier_d_queued_at_ms"] = row["oldest"]
        summary.update(self._alert_holds_sync(conn))
        return summary

    def _alert_holds_sync(self, conn: sqlite3.Connection) -> dict[str, int | None]:
        """How long this process has held the longest-held unresolved alert of
        each age member, on the monotonic clock; None when it covers none."""
        unresolved = conn.execute(
            "SELECT alert_id, notice_kind FROM alert_outbox"
            " WHERE status IN ('pending', 'failed') AND accepted_at_ms IS NULL"
        ).fetchall()
        now = monotonic_ms()
        with self._alert_hold_lock:
            held = dict(self._alert_held_since)
        origin = self._alert_hold_origin_ms
        starts: dict[str, list[int]] = {
            "tier_d": [],
            "protection_degraded": [],
            "non_tier_d": [],
        }
        for alert_id, kind in unresolved:
            start = held.get(str(alert_id), origin)
            if kind in ("tier_d", "protection_degraded"):
                starts[kind].append(start)
            if kind != "tier_d":
                starts["non_tier_d"].append(start)
        self._prune_alert_holds(conn, held)
        return {
            f"{member}_held_ms": max(0, now - min(found)) if found else None
            for member, found in starts.items()
        }

    def _prune_alert_holds(
        self, conn: sqlite3.Connection, held: dict[str, int]
    ) -> None:
        # Only a row the store shows resolved is forgotten: one queued but not
        # yet visible to this read keeps its hold.
        ids = list(held)
        resolved: set[str] = set()
        for chunk in range(0, len(ids), 500):
            part = ids[chunk : chunk + 500]
            marks = ",".join("?" for _ in part)
            resolved.update(
                str(row[0])
                for row in conn.execute(
                    f"SELECT alert_id FROM alert_outbox WHERE alert_id IN ({marks})"  # noqa: S608
                    " AND (accepted_at_ms IS NOT NULL"
                    " OR status NOT IN ('pending', 'failed'))",
                    part,
                )
            )
        if resolved:
            with self._alert_hold_lock:
                for alert_id in resolved:
                    self._alert_held_since.pop(alert_id, None)

    async def mark_alert_accepted(
        self,
        alert_id: str,
        *,
        accepted_channel: str,
        provider_message_id: str,
        provider_status: str,
        accepted_at_ms: int,
        delivered_at_ms: int | None = None,
    ) -> None:
        """Record provider acceptance without claiming handset delivery."""

        await self._run_write(
            self._mark_alert_accepted_sync,
            alert_id,
            accepted_channel,
            provider_message_id,
            provider_status,
            accepted_at_ms,
            delivered_at_ms,
        )

    def _mark_alert_accepted_sync(
        self,
        alert_id: str,
        accepted_channel: str,
        provider_message_id: str,
        provider_status: str,
        accepted_at_ms: int,
        delivered_at_ms: int | None,
    ) -> None:
        assert self._conn is not None
        self._conn.execute(
            """
            UPDATE alert_outbox
               SET status = 'accepted',
                   retry_seq = (SELECT COALESCE(MAX(retry_seq), 0) + 1 FROM alert_outbox),
                   accepted_channel = ?,
                   provider_message_id = ?,
                   provider_status = ?,
                   accepted_at_ms = ?,
                   delivered_at_ms = ?,
                   last_attempt_ts = ?,
                   last_status_at_ms = ?
             WHERE alert_id = ?
            """,
            (
                accepted_channel,
                provider_message_id,
                provider_status,
                accepted_at_ms,
                delivered_at_ms,
                accepted_at_ms,
                accepted_at_ms,
                alert_id,
            ),
        )
        self._conn.commit()

    async def get_alerts_awaiting_delivery_receipt(
        self,
        limit: int = 50,
    ) -> list[dict]:
        return await self._run_read(
            self._get_alerts_awaiting_delivery_receipt_sync, limit
        )

    def _get_alerts_awaiting_delivery_receipt_sync(
        self,
        conn: sqlite3.Connection,
        limit: int,
    ) -> list[dict]:
        rows = conn.execute(
            """
            SELECT alert_id, accepted_channel, provider_message_id,
                   provider_status, accepted_at_ms, action_tier, attempt_count,
                   notice_kind
              FROM alert_outbox
             WHERE status = 'accepted'
               AND delivered_at_ms IS NULL
               AND provider_message_id != ''
             ORDER BY retry_seq ASC, id ASC
             LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    async def defer_alert(self, alert_id: str) -> None:
        """Move a queued row behind every other one, charging it no attempt."""
        await self._run_write(self._defer_alert_sync, alert_id)

    def _defer_alert_sync(self, alert_id: str) -> None:
        assert self._conn is not None
        self._conn.execute(
            """
            UPDATE alert_outbox
               SET retry_seq = (SELECT COALESCE(MAX(retry_seq), 0) + 1 FROM alert_outbox)
             WHERE alert_id = ? AND status IN ('pending', 'failed')
            """,
            (alert_id,),
        )
        self._conn.commit()

    async def requeue_alert_receipt_poll(self, alert_id: str) -> None:
        """Move an accepted row awaiting its receipt behind every other one."""
        await self._run_write(self._requeue_alert_receipt_poll_sync, alert_id)

    def _requeue_alert_receipt_poll_sync(self, alert_id: str) -> None:
        assert self._conn is not None
        self._conn.execute(
            """
            UPDATE alert_outbox
               SET retry_seq = (SELECT COALESCE(MAX(retry_seq), 0) + 1 FROM alert_outbox)
             WHERE alert_id = ? AND status = 'accepted' AND delivered_at_ms IS NULL
            """,
            (alert_id,),
        )
        self._conn.commit()

    async def record_alert_delivery_status(
        self,
        alert_id: str,
        *,
        provider_status: str,
        observed_at_ms: int,
        delivered_at_ms: int | None,
        terminal_failure: bool,
    ) -> None:
        await self._run_write(
            self._record_alert_delivery_status_sync,
            alert_id,
            provider_status,
            observed_at_ms,
            delivered_at_ms,
            terminal_failure,
        )

    async def record_alert_delivery_status_by_provider_id(
        self,
        *,
        channel: str,
        provider_message_id: str,
        provider_status: str,
        observed_at_ms: int,
        delivered_at_ms: int | None,
        terminal_failure: bool,
    ) -> bool:
        """Apply a provider callback only to its uniquely accepted alert."""

        return bool(
            await self._run_write(
                self._record_alert_delivery_status_by_provider_id_sync,
                channel,
                provider_message_id,
                provider_status,
                observed_at_ms,
                delivered_at_ms,
                terminal_failure,
            )
        )

    def _record_alert_delivery_status_by_provider_id_sync(
        self,
        channel: str,
        provider_message_id: str,
        provider_status: str,
        observed_at_ms: int,
        delivered_at_ms: int | None,
        terminal_failure: bool,
    ) -> bool:
        assert self._conn is not None
        rows = self._conn.execute(
            """
            SELECT alert_id
              FROM alert_outbox
             WHERE status = 'accepted'
               AND accepted_channel = ?
               AND provider_message_id = ?
             ORDER BY id ASC
             LIMIT 2
            """,
            (channel, provider_message_id),
        ).fetchall()
        if len(rows) != 1:
            return False
        self._record_alert_delivery_status_sync(
            str(rows[0]["alert_id"]),
            provider_status,
            observed_at_ms,
            delivered_at_ms,
            terminal_failure,
        )
        return True

    def _record_alert_delivery_status_sync(
        self,
        alert_id: str,
        provider_status: str,
        observed_at_ms: int,
        delivered_at_ms: int | None,
        terminal_failure: bool,
    ) -> None:
        assert self._conn is not None
        if terminal_failure:
            self._conn.execute(
                """
                UPDATE alert_outbox
                   SET status = 'failed',
                       provider_status = ?,
                       last_status_at_ms = ?,
                       attempt_count = attempt_count + 1,
                       retry_seq = (SELECT COALESCE(MAX(retry_seq), 0) + 1 FROM alert_outbox)
                 WHERE alert_id = ? AND status = 'accepted'
                """,
                (provider_status, observed_at_ms, alert_id),
            )
        else:
            self._conn.execute(
                """
                UPDATE alert_outbox
                   SET provider_status = ?,
                       last_status_at_ms = ?,
                       delivered_at_ms = COALESCE(delivered_at_ms, ?)
                 WHERE alert_id = ? AND status = 'accepted'
                """,
                (provider_status, observed_at_ms, delivered_at_ms, alert_id),
            )
        self._conn.commit()

    async def mark_alert_attempt_failed(
        self, alert_id: str, failed_ts_ms: int | None = None
    ) -> None:
        await self._run_write(
            self._mark_alert_attempt_failed_sync,
            alert_id,
            failed_ts_ms if failed_ts_ms is not None else now_ms(),
        )

    def _mark_alert_attempt_failed_sync(self, alert_id: str, failed_ts_ms: int) -> None:
        assert self._conn is not None
        self._conn.execute(
            """
            UPDATE alert_outbox
            SET attempt_count = attempt_count + 1,
                last_attempt_ts = ?,
                status = 'failed',
                retry_seq = (SELECT COALESCE(MAX(retry_seq), 0) + 1 FROM alert_outbox)
            WHERE alert_id = ?
            """,
            (failed_ts_ms, alert_id),
        )
        self._conn.commit()

    async def mark_alert_abandoned(
        self, alert_id: str, abandoned_ts_ms: int | None = None
    ) -> bool:
        """Abandon an optional notice; return whether a row was abandoned.

        Only ``notice_kind = 'optional'`` is ever abandoned, whoever asks, so a
        mandatory or unrecognised notice stays queued.
        """
        return await self._run_write(
            self._mark_alert_abandoned_sync,
            alert_id,
            abandoned_ts_ms if abandoned_ts_ms is not None else now_ms(),
        )

    def _mark_alert_abandoned_sync(self, alert_id: str, abandoned_ts_ms: int) -> bool:
        assert self._conn is not None
        cur = self._conn.execute(
            """
            UPDATE alert_outbox
            SET status = 'abandoned',
                last_attempt_ts = ?
            WHERE alert_id = ? AND notice_kind = 'optional'
            """,
            (abandoned_ts_ms, alert_id),
        )
        self._conn.commit()
        return int(cur.rowcount) > 0
