# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""app-notice/v1's durable state: each notice's sealed record and its handover.

The attempt and its observations are alert-delivery's own rows, on channel
`app`. Those of an attempt that is not reported take no place in the report
queue. Nothing here reads or writes the SMS and WhatsApp outbox.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping
from typing import Any

from ori.state._alert_reports import RETIRED_EPOCH, AlertReportStore

#: Seals one record from its members; None while no key is loaded.
SealRecord = Callable[[Mapping[str, object]], bytes | None]

_OPEN_ROW = "SELECT record_id, attempt_seq, reported, publications FROM app_notices WHERE ended = 0 AND "


class AppNoticeStore(AlertReportStore):
    """The runtime's `app` attempts, one row each."""

    async def open_app_notice(
        self,
        *,
        delivery_attempt_id: str,
        device_id: str,
        alert_id: str,
        notice: str,
        alert_class: str | None,
        text: str,
        created_at_ms: int,
        seal: SealRecord,
        attempted_at_ms: int | None = None,
        key_identity: str | None = None,
    ) -> bool:
        """Commit one attempt with its record, sealed under the next
        `record_id`; False, with nothing written, when it cannot be sealed.

        The attempt is reported only when it has an *attempted_at_ms*, the
        signing clock's, under the key *key_identity* names.
        A store holding the reset mark seals nothing: no key signs over it.
        *seal* runs on the store's writer; what it raises is raised.
        """
        members: Mapping[str, object] = {
            "device_id": device_id,
            "alert_id": alert_id,
            "notice": notice,
            "class": alert_class,
            "text": text,
            "created_at_ms": created_at_ms,
        }
        return await self._run_write(
            self._immediate,
            self._open_app_notice_sync,
            members,
            delivery_attempt_id,
            seal,
            attempted_at_ms,
            key_identity,
        )

    async def enrolled_phone_numbers(self) -> tuple[str, ...]:
        """Every number an approver is, was or is being enrolled under."""
        return await self._run_read(self._enrolled_phone_numbers_sync)

    @staticmethod
    def _enrolled_phone_numbers_sync(conn: sqlite3.Connection) -> tuple[str, ...]:
        rows = conn.execute(
            "SELECT value FROM approver_credentials WHERE channel IN ('sms', 'whatsapp')"
            " UNION SELECT value FROM approver_pending_phone"
            " UNION SELECT value FROM approver_tombstones"
            " WHERE value LIKE '+%' OR value LIKE 'whatsapp:+%'"
        ).fetchall()
        return tuple(str(row[0]) for row in rows)

    def _open_app_notice_sync(
        self,
        members: Mapping[str, object],
        delivery_attempt_id: str,
        seal: SealRecord,
        attempted_at_ms: int | None,
        key_identity: str | None,
    ) -> bool:
        assert self._conn is not None
        if self._reset_sync():
            return False
        alert_id = members["alert_id"]
        attempt = self._conn.execute(
            "INSERT INTO alert_attempts (delivery_attempt_id, alert_id,"
            " report_alert_id, notice, alert_class, channel, attempted_at_ms,"
            " key_identity) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                delivery_attempt_id,
                alert_id,
                alert_id,
                members["notice"],
                members["class"],
                "app",
                members["created_at_ms"]
                if attempted_at_ms is None
                else attempted_at_ms,
                key_identity,
            ),
        ).lastrowid
        # AUTOINCREMENT: an id only rises on this store, and one rolled back
        # with its record named nothing.
        record_id = self._conn.execute(
            "INSERT INTO app_notices (alert_id, attempt_seq, created_at_ms, record,"
            " reported) VALUES (?, ?, ?, x'', ?)",
            (
                alert_id,
                attempt,
                members["created_at_ms"],
                int(attempted_at_ms is not None),
            ),
        ).lastrowid
        (epoch,) = self._conn.execute("SELECT epoch FROM record_store_epoch").fetchone()
        record = seal({**members, "store_epoch": epoch, "record_id": record_id})
        if record is None:
            return False
        self._conn.execute(
            "UPDATE app_notices SET record = ? WHERE record_id = ?",
            (record, record_id),
        )
        self._conn.commit()
        return True

    async def open_app_notices(self) -> list[dict[str, Any]]:
        """Every attempt whose handover has not ended, oldest first, without
        its record. `unconfirmed` is whether its silence is recorded."""
        return await self._run_read(self._open_app_notices_sync)

    def _open_app_notices_sync(self, conn: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT record_id, alert_id, created_at_ms, publications,"
            " EXISTS (SELECT 1 FROM alert_observations o"
            "  WHERE o.attempt_seq = app_notices.attempt_seq) AS unconfirmed"
            " FROM app_notices WHERE ended = 0 ORDER BY record_id"
        ).fetchall()
        return [dict(row) for row in rows]

    async def awaited_app_notice(self, alert_id: str) -> dict[str, Any] | None:
        """The open, published attempt an acknowledgement may answer, or None."""
        return await self._run_read(self._awaited_app_notice_sync, alert_id)

    def _awaited_app_notice_sync(
        self, conn: sqlite3.Connection, alert_id: str
    ) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT record_id, created_at_ms FROM app_notices"
            " WHERE alert_id = ? AND ended = 0 AND publications > 0",
            (alert_id,),
        ).fetchone()
        return None if row is None else dict(row)

    async def app_notice_record(self, record_id: int) -> bytes | None:
        """The sealed record's exact bytes."""
        return await self._run_read(self._app_notice_record_sync, record_id)

    def _app_notice_record_sync(
        self, conn: sqlite3.Connection, record_id: int
    ) -> bytes | None:
        row = conn.execute(
            "SELECT record FROM app_notices WHERE record_id = ?", (record_id,)
        ).fetchone()
        return None if row is None else bytes(row[0])

    async def count_app_notice_publication(self, record_id: int) -> bool:
        """Count one publication before its bytes leave; False when it must not
        be made: the handover ended, or its earlier one still waits."""
        return await self._run_write(self._count_app_publication_sync, record_id)

    def _count_app_publication_sync(self, record_id: int) -> bool:
        assert self._conn is not None
        cur = self._conn.execute(
            "UPDATE app_notices SET publications = publications + 1"
            " WHERE record_id = ? AND ended = 0 AND (publications = 0"
            "  OR EXISTS (SELECT 1 FROM alert_observations o"
            "   WHERE o.attempt_seq = app_notices.attempt_seq))",
            (record_id,),
        )
        self._conn.commit()
        return bool(cur.rowcount)

    async def settle_app_notice(self, alert_id: str, *, accepted: bool) -> str | None:
        """Apply one acknowledgement; the outcome recorded, or None.

        `accepted` ends the attempt. A refusal ends it only before
        `unconfirmed` is recorded; after that it says nothing about an earlier
        publication and is not recorded.
        """
        return await self._run_write(self._settle_app_notice_sync, alert_id, accepted)

    def _settle_app_notice_sync(self, alert_id: str, accepted: bool) -> str | None:
        assert self._conn is not None
        row = self._conn.execute(
            _OPEN_ROW + "alert_id = ? AND publications > 0", (alert_id,)
        ).fetchone()
        if row is None:
            return None
        if not accepted and self._observed_sync(int(row["attempt_seq"])):
            return None
        outcome = "accepted" if accepted else "failed"
        self._observe_sync(
            int(row["attempt_seq"]),
            outcome,
            None if accepted else "provider_refused",
            "",
            reported=bool(row["reported"]),
        )
        self._end_sync(int(row["record_id"]))
        self._conn.commit()
        return outcome

    async def record_app_notice_silence(self, record_id: int, *, end: bool) -> None:
        """Record `unconfirmed` for an open attempt unless it is recorded
        already, and end the handover when *end*: its 24 hours have passed."""
        await self._run_write(self._record_silence_sync, record_id, end)

    def _record_silence_sync(self, record_id: int, end: bool) -> None:
        assert self._conn is not None
        self._silence_sync(record_id, end)
        self._conn.commit()

    def _silence_sync(self, record_id: int, end: bool) -> None:
        assert self._conn is not None
        row = self._conn.execute(_OPEN_ROW + "record_id = ?", (record_id,)).fetchone()
        if row is None:
            return
        if not self._observed_sync(int(row["attempt_seq"])):
            published = int(row["publications"]) > 0
            self._observe_sync(
                int(row["attempt_seq"]),
                "unconfirmed",
                "timeout_after_submit" if published else None,
                "",
                reported=bool(row["reported"]),
            )
        if end:
            self._end_sync(record_id)

    async def drop_retired_identity_reports(self) -> None:
        """alert-delivery/v1 *Key changes*, the act that changes `device_id`.

        Every report not yet acknowledged is dropped, signed or not, and every
        open `app` handover ends, so nothing here is left for the next identity
        to sign or publish. Notices in the outbox are sent as before; their
        later attempts, and later observations of earlier ones, are counted
        unreported. One transaction, and running it again drops and counts
        nothing more.
        """
        await self._run_write(self._drop_retired_identity_reports_sync)

    def _drop_retired_identity_reports_sync(self) -> None:
        assert self._conn is not None
        # The new identity's record is committed next, on the strength of this.
        self._conn.execute("PRAGMA synchronous = FULL")
        self._immediate(self._drop_retired_sync)

    def _drop_retired_sync(self) -> None:
        assert self._conn is not None
        for row in self._conn.execute(
            "SELECT record_id FROM app_notices WHERE ended = 0"
        ).fetchall():
            self._silence_sync(int(row[0]), end=True)
        self._drop_reports_sync(signed=True)
        self._conn.execute(
            "UPDATE alert_attempts SET key_identity = ? || COALESCE(key_identity, '')",
            (RETIRED_EPOCH,),
        )
        # A notice with no published id is sent, and each attempt of it counted.
        self._conn.execute("UPDATE alert_outbox SET report_alert_id = ''")
        self._conn.commit()

    def _observed_sync(self, attempt_seq: int) -> bool:
        assert self._conn is not None
        return (
            self._conn.execute(
                "SELECT 1 FROM alert_observations WHERE attempt_seq = ?",
                (attempt_seq,),
            ).fetchone()
            is not None
        )

    def _end_sync(self, record_id: int) -> None:
        assert self._conn is not None
        self._conn.execute(
            "UPDATE app_notices SET ended = 1 WHERE record_id = ?", (record_id,)
        )
