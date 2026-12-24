# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""alert-delivery/v1's durable state: attempts, observations, tallies, and the
report queue.

Attempts and observations are the outbox's own record of each provider call;
the report queue is apart from both and is filled in a write of its own, after
the observation it reports is committed. Nothing in the outbox reads the
queue, and no write here touches an outbox row.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from ori.security.alert_delivery_record import (
    KIND_SUBMISSION,
    KIND_TALLY,
    MAX_INTEGER,
    TRANSITIONS,
    V1,
    V3,
    detail_permitted,
)
from ori.state._core import StoreCore

#: alert-delivery/v1 Publication: the queue's bound, and the places only
#: tallies of the current epoch take.
QUEUE_LIMIT = 4096
TALLY_RESERVE = 84
#: What alert-delivery/v3 adds to them for `app`: 10 `disabled` tallies in each
#: of two months.
APP_TALLY_RESERVE = 20
#: Withholding tallies: distinct class names per channel and month.
CLASS_NAMES_PER_MONTH = 10
#: How many unqueued observations one write moves into the queue.
QUEUE_BATCH = 16

#: Health counters, each durable and never reset.
UNREPORTED_ATTEMPTS = "unreported_attempts"
UNREPORTED_OBSERVATIONS = "unreported_observations"
UNREPORTED_WITHHOLDINGS = "unreported_withholdings"
DROPPED_PREFIX = "dropped_observations:"
OVERFLOW_PREFIX = "class_overflow:"
REFUSED_PREFIX = "refused:"

#: Prefixes the epoch of an attempt a retired identity made. It is no key's
#: identity, so no key signs a later observation of one.
RETIRED_EPOCH = "retired:"

#: runtime-health/v4 `alert_reports`: each count's member, by its counter.
HEALTH_COUNT_MEMBERS: dict[str, str] = {
    UNREPORTED_ATTEMPTS: "unreported_attempts",
    UNREPORTED_OBSERVATIONS: "unreported_observations",
    UNREPORTED_WITHHOLDINGS: "unreported_withholdings",
    **{
        DROPPED_PREFIX + notice: f"dropped_{notice}_observations"
        for notice in ("optional", "tier_d", "protection_degraded")
    },
    **{
        OVERFLOW_PREFIX + reason: f"{reason}_overflow"
        for reason in ("disabled", "capped")
    },
    **{
        REFUSED_PREFIX + reason: f"refused_{reason}"
        for reason in ("not_canonical", "malformed", "device_mismatch")
    },
}


def _reset_held(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM alert_report_reset").fetchone() is not None


def _bump(conn: sqlite3.Connection, name: str, by: int = 1) -> None:
    if by <= 0:
        return
    conn.execute(
        "INSERT INTO alert_report_counters (name, count) VALUES (?, ?)"
        " ON CONFLICT(name) DO UPDATE SET count = count + excluded.count",
        (name, by),
    )


class AlertReportStore(StoreCore):
    """Attempts, observations, tallies and the report queue."""

    # ─── attempts and observations ───────────────────────────────────────────

    async def record_alert_attempt(
        self,
        *,
        delivery_attempt_id: str,
        alert_id: str,
        report_alert_id: str,
        notice: str,
        alert_class: str | None,
        channel: str,
        attempted_at_ms: int,
        key_identity: str | None,
    ) -> int:
        """Make one attempt's identity durable; its `attempt_seq`."""
        return await self._run_write(
            self._record_alert_attempt_sync,
            delivery_attempt_id,
            alert_id,
            report_alert_id,
            notice,
            alert_class,
            channel,
            attempted_at_ms,
            key_identity,
        )

    def _record_alert_attempt_sync(
        self,
        delivery_attempt_id: str,
        alert_id: str,
        report_alert_id: str,
        notice: str,
        alert_class: str | None,
        channel: str,
        attempted_at_ms: int,
        key_identity: str | None,
    ) -> int:
        assert self._conn is not None
        # AUTOINCREMENT: a sequence never reused or lowered on this store.
        cur = self._conn.execute(
            "INSERT INTO alert_attempts (delivery_attempt_id, alert_id,"
            " report_alert_id, notice, alert_class, channel, attempted_at_ms,"
            " key_identity) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                delivery_attempt_id,
                alert_id,
                report_alert_id,
                notice,
                alert_class,
                channel,
                attempted_at_ms,
                key_identity,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    async def record_alert_observation(
        self,
        delivery_attempt_id: str,
        *,
        outcome: str,
        detail: str | None,
        provider_message_id: str = "",
    ) -> bool:
        """Record the attempt's next observation; False when its path refuses it.

        The observation takes the next `observation_seq` and the previous
        outcome as its prior, and is recorded only when the observation table
        permits that step, so no record about it can be `transition_refused`.
        """
        return await self._run_write(
            self._record_alert_observation_sync,
            delivery_attempt_id,
            outcome,
            detail,
            provider_message_id,
        )

    def _record_alert_observation_sync(
        self,
        delivery_attempt_id: str,
        outcome: str,
        detail: str | None,
        provider_message_id: str,
    ) -> bool:
        assert self._conn is not None
        row = self._conn.execute(
            "SELECT attempt_seq FROM alert_attempts WHERE delivery_attempt_id = ?",
            (delivery_attempt_id,),
        ).fetchone()
        if row is None:
            return False
        recorded = self._observe_sync(int(row[0]), outcome, detail, provider_message_id)
        self._conn.commit()
        return recorded

    def _observe_sync(
        self,
        attempt_seq: int,
        outcome: str,
        detail: str | None,
        provider_message_id: str,
        *,
        reported: bool = True,
    ) -> bool:
        assert self._conn is not None
        last = self._conn.execute(
            "SELECT observation_seq, outcome FROM alert_observations"
            " WHERE attempt_seq = ? ORDER BY observation_seq DESC LIMIT 1",
            (attempt_seq,),
        ).fetchone()
        seq, prior = (1, None) if last is None else (int(last[0]) + 1, str(last[1]))
        permitted = TRANSITIONS.get((seq, prior), frozenset())
        if outcome not in permitted or not detail_permitted(prior, outcome, detail):
            return False
        self._conn.execute(
            "INSERT INTO alert_observations (attempt_seq, observation_seq,"
            " prior_outcome, outcome, detail, queued) VALUES (?, ?, ?, ?, ?, ?)",
            (attempt_seq, seq, prior, outcome, detail, int(not reported)),
        )
        if outcome == "accepted" and provider_message_id:
            self._conn.execute(
                "UPDATE alert_attempts SET provider_message_id = ?"
                " WHERE attempt_seq = ?",
                (provider_message_id, attempt_seq),
            )
        return True

    async def record_alert_provider_failure(
        self, *, alert_id: str, channel: str, provider_message_id: str
    ) -> bool:
        """A provider's later failure of an accepted message, bound to its
        attempt by the message id; False when no accepted attempt holds it."""
        return await self._run_write(
            self._record_alert_provider_failure_sync,
            alert_id,
            channel,
            provider_message_id,
        )

    def _record_alert_provider_failure_sync(
        self, alert_id: str, channel: str, provider_message_id: str
    ) -> bool:
        assert self._conn is not None
        if not provider_message_id:
            return False
        rows = self._conn.execute(
            "SELECT attempt_seq FROM alert_attempts WHERE alert_id = ?"
            " AND channel = ? AND provider_message_id = ? LIMIT 2",
            (alert_id, channel, provider_message_id),
        ).fetchall()
        if len(rows) != 1:
            return False
        recorded = self._observe_sync(
            int(rows[0][0]), "failed", "provider_reported_failure", ""
        )
        self._conn.commit()
        return recorded

    async def observe_unobserved_attempts(self, before_ms: int) -> int:
        """At start: an attempt made before *before_ms* with no observation is
        `unconfirmed`.

        Its call may have been made before the process stopped, and no answer
        to it can now arrive. A later attempt is this process's own. An `app`
        attempt is a handover that resumes: its publisher records its silence.
        """
        return await self._run_write(self._observe_unobserved_attempts_sync, before_ms)

    def _observe_unobserved_attempts_sync(self, before_ms: int) -> int:
        assert self._conn is not None
        cur = self._conn.execute(
            "INSERT INTO alert_observations (attempt_seq, observation_seq,"
            " prior_outcome, outcome, detail)"
            " SELECT attempt_seq, 1, NULL, 'unconfirmed', NULL FROM alert_attempts"
            " WHERE attempted_at_ms < ? AND channel != 'app'"
            " AND attempt_seq NOT IN (SELECT attempt_seq FROM alert_observations)",
            (before_ms,),
        )
        self._conn.commit()
        return int(cur.rowcount or 0)

    # ─── the report queue ────────────────────────────────────────────────────

    async def queue_alert_observations(
        self, current_key: str | None, version: int = V1
    ) -> int:
        """Move committed, unqueued observations into the report queue.

        One write of its own, after the observations' writes. The queue's
        bound and drop order are applied to each one as it arrives; with no
        key loaded, none moves. *version* is the `v` records are signed at,
        which sets the places kept for tallies.
        """
        return await self._run_write(
            self._queue_observations_sync, current_key, version
        )

    def _queue_observations_sync(self, current_key: str | None, version: int) -> int:
        assert self._conn is not None
        # The bound ranks records against the current epoch, which only a
        # loaded key names: until one loads, observations wait unqueued.
        if not current_key:
            return 0
        reserve = TALLY_RESERVE + (APP_TALLY_RESERVE if version == V3 else 0)
        rows = self._conn.execute(
            "SELECT o.attempt_seq, o.observation_seq, a.notice, a.key_identity"
            " FROM alert_observations o JOIN alert_attempts a"
            " ON a.attempt_seq = o.attempt_seq WHERE o.queued = 0"
            " ORDER BY o.attempt_seq, o.observation_seq LIMIT ?",
            (QUEUE_BATCH,),
        ).fetchall()
        for attempt_seq, observation_seq, notice, key in rows:
            self._conn.execute(
                "UPDATE alert_observations SET queued = 1"
                " WHERE attempt_seq = ? AND observation_seq = ?",
                (attempt_seq, observation_seq),
            )
            self._admit_sync(
                current_key,
                identity=f"s:{attempt_seq}:{observation_seq}",
                kind=KIND_SUBMISSION,
                notice=str(notice),
                key_identity=key,
                attempt_seq=attempt_seq,
                observation_seq=observation_seq,
                reserve=reserve,
            )
        self._conn.commit()
        return len(rows)

    def _admit_sync(
        self,
        current_key: str,
        *,
        identity: str,
        kind: str,
        key_identity: str | None,
        notice: str | None = None,
        attempt_seq: int | None = None,
        observation_seq: int | None = None,
        count: int | None = None,
        record: bytes | None = None,
        digest: str | None = None,
        reserve: int = 0,
    ) -> bool:
        """The queue's one way in: refused under a reset, else room is made
        under Publication *Bounded*, then the record is inserted; False, and
        counted, when it is not inserted."""
        assert self._conn is not None
        if self._reset_sync():
            # Under a reset no key signs: unreported, never ranked or dropped.
            if kind == KIND_SUBMISSION:
                _bump(self._conn, UNREPORTED_OBSERVATIONS)
            else:
                _bump(
                    self._conn,
                    UNREPORTED_WITHHOLDINGS,
                    self._unacked_sync(identity, count),
                )
            return False
        if not self._make_room_sync(
            notice if kind == KIND_SUBMISSION else None, current_key, reserve
        ):
            self._count_dropped_sync(kind, notice, count, identity)
            return False
        self._conn.execute(
            "INSERT OR IGNORE INTO alert_report_queue (identity, kind, notice,"
            " key_identity, attempt_seq, observation_seq, count, record, digest)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                identity,
                kind,
                notice,
                key_identity,
                attempt_seq,
                observation_seq,
                count,
                record,
                digest,
            ),
        )
        return True

    def _make_room_sync(
        self, notice: str | None, current_key: str, reserve: int
    ) -> bool:
        """Drop until one more record fits; False when none can be dropped
        for it, so the arrival is itself the record dropped.

        *notice* is an arriving observation's, or None for a tally of
        *current_key*. Every record counts against the bound, whatever its
        kind or epoch; an observation also leaves the current epoch's tallies
        their *reserve* of places. An earlier epoch's records go first, then, for
        an observation only, observations as its kind permits; a current
        tally never. A tally takes no current record's place: its reserve
        holds every tally of a signing pass's two months.
        """
        assert self._conn is not None
        earlier = "key_identity IS NOT NULL AND key_identity != ?"
        while True:
            total, untallied = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(kind != ? OR key_identity IS NULL"
                " OR key_identity != ?), 0) FROM alert_report_queue",
                (KIND_TALLY, current_key),
            ).fetchone()
            if int(total) < QUEUE_LIMIT and (
                notice is None or int(untallied) < QUEUE_LIMIT - reserve
            ):
                return True
            victim = self._conn.execute(
                "SELECT id, kind, notice, count, identity FROM alert_report_queue"
                f" WHERE {earlier} ORDER BY id LIMIT 1",  # noqa: S608
                (current_key,),
            ).fetchone()
            if victim is None and notice is None:
                return False
            if victim is None:
                victim = self._oldest_observation_sync("= 'optional'")
            if victim is None and notice == "optional":
                return False
            if victim is None:
                victim = self._oldest_observation_sync("!= 'optional'")
            if victim is None:
                return False
            self._drop_queued_sync(victim)

    def _oldest_observation_sync(self, notice_test: str) -> Any:
        assert self._conn is not None
        return self._conn.execute(
            "SELECT id, kind, notice, count, identity FROM alert_report_queue"
            f" WHERE kind = ? AND notice {notice_test} ORDER BY id LIMIT 1",  # noqa: S608
            (KIND_SUBMISSION,),
        ).fetchone()

    def _drop_queued_sync(self, victim: Any) -> None:
        assert self._conn is not None
        row_id, kind, notice, count, identity = victim
        self._conn.execute("DELETE FROM alert_report_queue WHERE id = ?", (row_id,))
        self._count_dropped_sync(kind, notice, count, identity)

    def _count_dropped_sync(
        self, kind: str, notice: object, count: object, identity: str
    ) -> None:
        """A dropped observation by its notice's kind; a dropped tally's
        unacknowledged increments as unreported withholdings."""
        assert self._conn is not None
        if kind == KIND_SUBMISSION:
            _bump(self._conn, DROPPED_PREFIX + str(notice))
            return
        _bump(self._conn, UNREPORTED_WITHHOLDINGS, self._unacked_sync(identity, count))

    def _unacked_sync(self, identity: str, count: object) -> int:
        """A tally's increments no acknowledged snapshot carried."""
        assert self._conn is not None
        key, channel, alert_class, reason, month = identity.split(":", 1)[1].split("|")
        row = self._conn.execute(
            "SELECT acked_count FROM alert_withheld_tallies WHERE key_identity = ?"
            " AND channel = ? AND class = ? AND reason = ? AND month = ?",
            (key, channel, alert_class, reason, month),
        ).fetchone()
        acked = int(row[0]) if row is not None else 0
        return max(0, int(str(count or 0)) - acked)

    async def refuse_after_reset(self) -> bool:
        """Whether this database was created under a reset, which refuses
        every key; if so, every report not yet signed is dropped and counted
        unreported."""
        return await self._run_write(self._refuse_after_reset_sync)

    async def alert_report_reset(self) -> bool:
        """Whether this store holds alert-delivery/v1's reset mark."""
        return await self._run_read(_reset_held)

    def _reset_sync(self) -> bool:
        assert self._conn is not None
        return _reset_held(self._conn)

    def _refuse_after_reset_sync(self) -> bool:
        assert self._conn is not None
        if not self._reset_sync():
            return False
        self._drop_reports_sync(signed=False)
        self._conn.commit()
        return True

    def _drop_reports_sync(self, *, signed: bool) -> None:
        """Drop every tally and every queued or unqueued observation, those
        already signed only when *signed*, each counted unreported."""
        assert self._conn is not None
        unqueued = self._conn.execute(
            "UPDATE alert_observations SET queued = 1 WHERE queued = 0"
        ).rowcount
        dropped = self._conn.execute(
            "DELETE FROM alert_report_queue WHERE kind = ? AND (record IS NULL OR ?)",
            (KIND_SUBMISSION, signed),
        ).rowcount
        _bump(
            self._conn, UNREPORTED_OBSERVATIONS, int(unqueued or 0) + int(dropped or 0)
        )
        if signed:
            # What is left is tally snapshots, counted from their tallies below.
            self._conn.execute("DELETE FROM alert_report_queue")
        (withheld,) = self._conn.execute(
            "SELECT COALESCE(SUM(count - acked_count), 0) FROM alert_withheld_tallies"
        ).fetchone()
        _bump(self._conn, UNREPORTED_WITHHOLDINGS, int(withheld))
        self._conn.execute("DELETE FROM alert_withheld_tallies")

    async def unsigned_alert_reports(self, limit: int) -> list[dict[str, Any]]:
        """Queued submissions not yet signed, oldest first, with their members."""
        return await self._run_read(self._unsigned_alert_reports_sync, limit)

    def _unsigned_alert_reports_sync(
        self, conn: sqlite3.Connection, limit: int
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT q.id AS queue_id, a.attempt_seq, a.delivery_attempt_id,"
            " a.report_alert_id, a.notice, a.alert_class, a.channel,"
            " a.attempted_at_ms, a.key_identity, o.observation_seq,"
            " o.prior_outcome, o.outcome, o.detail"
            " FROM alert_report_queue q"
            " JOIN alert_attempts a ON a.attempt_seq = q.attempt_seq"
            " JOIN alert_observations o ON o.attempt_seq = q.attempt_seq"
            "  AND o.observation_seq = q.observation_seq"
            " WHERE q.kind = ? AND q.record IS NULL ORDER BY q.id LIMIT ?",
            (KIND_SUBMISSION, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    async def store_signed_alert_report(
        self, queue_id: int, *, record: bytes, digest: str, key_identity: str
    ) -> bool:
        """Keep a submission's signed bytes, once, and fix its attempt's epoch."""
        return await self._run_write(
            self._store_signed_alert_report_sync, queue_id, record, digest, key_identity
        )

    def _store_signed_alert_report_sync(
        self, queue_id: int, record: bytes, digest: str, key_identity: str
    ) -> bool:
        assert self._conn is not None
        row = self._conn.execute(
            "SELECT q.attempt_seq, a.key_identity FROM alert_report_queue q"
            " JOIN alert_attempts a ON a.attempt_seq = q.attempt_seq"
            " WHERE q.id = ? AND q.record IS NULL",
            (queue_id,),
        ).fetchone()
        if row is None or row[1] not in (None, key_identity):
            return False
        self._conn.execute(
            "UPDATE alert_attempts SET key_identity = ? WHERE attempt_seq = ?"
            " AND key_identity IS NULL",
            (key_identity, row[0]),
        )
        self._conn.execute(
            "UPDATE alert_report_queue SET record = ?, digest = ?, key_identity = ?"
            " WHERE id = ?",
            (record, digest, key_identity, queue_id),
        )
        self._conn.commit()
        return True

    async def drop_unreported_alert_report(self, queue_id: int) -> None:
        """An observation no key may sign: dropped, and counted unreported."""
        await self._run_write(self._drop_unreported_sync, queue_id)

    def _drop_unreported_sync(self, queue_id: int) -> None:
        assert self._conn is not None
        cur = self._conn.execute(
            "DELETE FROM alert_report_queue WHERE id = ? AND record IS NULL",
            (queue_id,),
        )
        if cur.rowcount:
            _bump(self._conn, UNREPORTED_OBSERVATIONS)
        self._conn.commit()

    async def signed_alert_reports(self, limit: int) -> list[dict[str, Any]]:
        """Signed records awaiting custody, least recently offered first."""
        return await self._run_read(self._signed_alert_reports_sync, limit)

    def _signed_alert_reports_sync(
        self, conn: sqlite3.Connection, limit: int
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT id, record, digest, attempts, last_attempt_ms"
            " FROM alert_report_queue WHERE record IS NOT NULL"
            " ORDER BY COALESCE(last_attempt_ms, 0), id LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    async def mark_alert_report_offered(self, queue_id: int, at_ms: int) -> None:
        await self._run_write(self._mark_offered_sync, queue_id, at_ms)

    def _mark_offered_sync(self, queue_id: int, at_ms: int) -> None:
        assert self._conn is not None
        self._conn.execute(
            "UPDATE alert_report_queue SET attempts = attempts + 1,"
            " last_attempt_ms = ? WHERE id = ?",
            (at_ms, queue_id),
        )
        self._conn.commit()

    async def holds_alert_report(self, digest: str) -> bool:
        """Whether a signed record with this digest is queued."""
        return await self._run_read(self._holds_alert_report_sync, digest)

    def _holds_alert_report_sync(self, conn: sqlite3.Connection, digest: str) -> bool:
        return (
            conn.execute(
                "SELECT 1 FROM alert_report_queue WHERE digest = ?"
                " AND record IS NOT NULL",
                (digest,),
            ).fetchone()
            is not None
        )

    async def retire_alert_report(self, digest: str) -> bool:
        """The gateway holds it: retired, and a tally's count acknowledged."""
        return await self._run_write(self._retire_sync, digest, None)

    async def drop_refused_alert_report(self, digest: str, reason: str) -> bool:
        """A terminal refusal: dropped, and counted by its reason."""
        return await self._run_write(self._retire_sync, digest, reason)

    def _retire_sync(self, digest: str, refused: str | None) -> bool:
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT id, kind, identity, count FROM alert_report_queue"
            " WHERE digest = ? AND record IS NOT NULL",
            (digest,),
        ).fetchall()
        for row_id, kind, identity, count in rows:
            self._conn.execute("DELETE FROM alert_report_queue WHERE id = ?", (row_id,))
            if kind != KIND_TALLY:
                continue
            key, channel, alert_class, reason, month = identity.split(":", 1)[1].split(
                "|"
            )
            if refused is None:
                self._conn.execute(
                    "UPDATE alert_withheld_tallies SET acked_count ="
                    " MAX(acked_count, ?) WHERE key_identity = ? AND channel = ?"
                    " AND class = ? AND reason = ? AND month = ?",
                    (int(count), key, channel, alert_class, reason, month),
                )
        if rows and refused is not None:
            _bump(self._conn, REFUSED_PREFIX + refused)
        self._conn.commit()
        return bool(rows)

    # ─── withholding tallies ─────────────────────────────────────────────────

    async def count_withheld_notice(
        self,
        *,
        key_identity: str,
        channel: str,
        alert_class: str | None,
        reason: str,
        month: str,
    ) -> bool:
        """Count one withheld notice; False when its class overflows the month."""
        return await self._run_write(
            self._count_withheld_sync,
            key_identity,
            channel,
            alert_class or "",
            reason,
            month,
        )

    def _count_withheld_sync(
        self, key: str, channel: str, alert_class: str, reason: str, month: str
    ) -> bool:
        assert self._conn is not None
        if alert_class:
            names = {
                str(row[0])
                for row in self._conn.execute(
                    "SELECT DISTINCT class FROM alert_withheld_tallies"
                    " WHERE key_identity = ? AND channel = ? AND month = ?"
                    " AND class != ''",
                    (key, channel, month),
                )
            }
            if alert_class not in names and len(names) >= CLASS_NAMES_PER_MONTH:
                _bump(self._conn, OVERFLOW_PREFIX + reason)
                self._conn.commit()
                return False
        self._conn.execute(
            "INSERT INTO alert_withheld_tallies (key_identity, channel, class,"
            " reason, month, count) VALUES (?, ?, ?, ?, ?, 1)"
            " ON CONFLICT (key_identity, channel, class, reason, month)"
            " DO UPDATE SET count = MIN(count + 1, ?)",
            (key, channel, alert_class, reason, month, MAX_INTEGER),
        )
        self._conn.commit()
        return True

    async def count_unreported(self, name: str, by: int = 1) -> None:
        """Count a loss no other write recorded."""
        await self._run_write(self._count_unreported_sync, name, by)

    def _count_unreported_sync(self, name: str, by: int) -> None:
        assert self._conn is not None
        _bump(self._conn, name, by)
        self._conn.commit()

    async def prune_withheld_tallies(self, keep: tuple[str, str]) -> int:
        """Drop the tallies of every month but *keep*, counting what no
        acknowledged snapshot carried as unreported withholdings."""
        return await self._run_write(self._prune_tallies_sync, keep)

    def _prune_tallies_sync(self, keep: tuple[str, str]) -> int:
        assert self._conn is not None
        old = self._conn.execute(
            "SELECT key_identity, channel, class, reason, month, count, acked_count"
            " FROM alert_withheld_tallies WHERE month NOT IN (?, ?)",
            keep,
        ).fetchall()
        for key, channel, alert_class, reason, month, count, acked in old:
            _bump(self._conn, UNREPORTED_WITHHOLDINGS, int(count) - int(acked))
            self._conn.execute(
                "DELETE FROM alert_report_queue WHERE identity = ?",
                (_tally_identity(key, channel, alert_class, reason, month),),
            )
        self._conn.execute(
            "DELETE FROM alert_withheld_tallies WHERE month NOT IN (?, ?)", keep
        )
        self._conn.commit()
        return len(old)

    async def due_tally_snapshots(
        self,
        key_identity: str,
        now_ms: int,
        interval_ms: int,
        months: tuple[str, str],
    ) -> list[dict[str, Any]]:
        """Tallies of *key_identity* in *months*, the window the same signing
        pass pruned to, whose count rose since their last snapshot and that
        have had none in *interval_ms*."""
        return await self._run_read(
            self._due_tally_snapshots_sync, key_identity, now_ms, interval_ms, months
        )

    def _due_tally_snapshots_sync(
        self,
        conn: sqlite3.Connection,
        key: str,
        now_ms: int,
        interval_ms: int,
        months: tuple[str, str],
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT channel, class, reason, month, count FROM alert_withheld_tallies"
            " WHERE key_identity = ? AND month IN (?, ?) AND count > signed_count"
            " AND (signed_at_ms IS NULL OR ? - signed_at_ms >= ?)",
            (key, *months, now_ms, interval_ms),
        ).fetchall()
        return [dict(row) for row in rows]

    async def store_tally_snapshot(
        self,
        *,
        key_identity: str,
        channel: str,
        alert_class: str | None,
        reason: str,
        month: str,
        count: int,
        record: bytes,
        digest: str,
        signed_at_ms: int,
    ) -> None:
        """Queue a signed snapshot in place of any unacknowledged one of its key."""
        await self._run_write(
            self._store_tally_snapshot_sync,
            key_identity,
            channel,
            alert_class or "",
            reason,
            month,
            count,
            record,
            digest,
            signed_at_ms,
        )

    def _store_tally_snapshot_sync(
        self,
        key: str,
        channel: str,
        alert_class: str,
        reason: str,
        month: str,
        count: int,
        record: bytes,
        digest: str,
        signed_at_ms: int,
    ) -> None:
        assert self._conn is not None
        identity = _tally_identity(key, channel, alert_class, reason, month)
        self._conn.execute(
            "DELETE FROM alert_report_queue WHERE identity = ?", (identity,)
        )
        self._admit_sync(
            key,
            identity=identity,
            kind=KIND_TALLY,
            key_identity=key,
            count=count,
            record=record,
            digest=digest,
        )
        self._conn.execute(
            "UPDATE alert_withheld_tallies SET signed_count = ?, signed_at_ms = ?"
            " WHERE key_identity = ? AND channel = ? AND class = ? AND reason = ?"
            " AND month = ?",
            (count, signed_at_ms, key, channel, alert_class, reason, month),
        )
        self._conn.commit()

    async def alert_report_counters(self) -> dict[str, int]:
        """Every loss the reports counted, by name."""
        return await self._run_read(self._alert_report_counters_sync)

    def _alert_report_counters_sync(self, conn: sqlite3.Connection) -> dict[str, int]:
        return {
            str(name): int(count)
            for name, count in conn.execute(
                "SELECT name, count FROM alert_report_counters"
            )
        }


def _tally_identity(
    key: str, channel: str, alert_class: str, reason: str, month: str
) -> str:
    return f"t:{key}|{channel}|{alert_class}|{reason}|{month}"
