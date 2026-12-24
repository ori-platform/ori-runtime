# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""On the existing approval workflow a decision lands before it is reported.

Through the real dispatcher and a real SQLite file: the decision-log row, and a
refusal's override, are written and awaited before the result returns and
before the secondary contact's escalation, and survive what the deferred queue
did not: a store held past its busy timeout, a full queue and a cancelled
caller. A recording failure never runs the act again.
"""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from ori.reasoning.action_dispatcher import ActionTier
from ori.reasoning.action_dispatcher import _dispatcher as dispatcher_module
from ori.state.store import StateStore
from tests.targets import TargetedDispatcher as ActionDispatcher
from tests.test_action_dispatcher import _context, _phone_reply, _result
from tests.waiting import drained, wait_until


def _decisions(db: Path) -> list[str]:
    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT operator_decision FROM tier_c_decision_log ORDER BY id"
        ).fetchall()
    return [str(row[0]) for row in rows]


def _overrides(db: Path) -> int:
    with sqlite3.connect(db) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM override_log").fetchone()[0])


@contextlib.asynccontextmanager
async def _rig(
    tmp_path: Path,
) -> AsyncGenerator[tuple[ActionDispatcher, Any, Path], None]:
    db = tmp_path / "state.db"
    store = StateStore(str(db))
    await store.open()
    d = ActionDispatcher(
        config={"operator_contact": "+2348000000000", "secondary_contact": "+2348111"}
    )
    d.register_executor("terminate_process", AsyncMock())
    d.register_executor("log_to_dashboard", AsyncMock())
    d._alert_sender = AsyncMock()
    try:
        yield d, store, db
    finally:
        await drained(d)
        await store.close()


async def _propose(d: ActionDispatcher, store: Any, reply: Any) -> Any:
    context = _context()
    context.state_store = store
    listen = reply if isinstance(reply, AsyncMock) else AsyncMock(return_value=reply)
    # The approver registry is tier-c-approvers/v1's to test; here every
    # affirmative reply comes from an enrolled approver.
    with (
        patch.object(d, "_tier_c_comms_available", return_value=True),
        patch.object(d, "_listen_for_response", new=listen),
        patch.object(
            dispatcher_module, "may_approve", new=AsyncMock(return_value=True)
        ),
    ):
        return await d.dispatch(
            "terminate_process",
            ActionTier.HARD_PHYSICAL,
            context,
            _result(),
            safe_default_action="log_to_dashboard",
            approval_timeout_seconds=1,
        )


@pytest.mark.parametrize(
    ("reply", "decision"),
    [
        pytest.param("YES", "approved", id="approved"),
        pytest.param("NO", "rejected", id="rejected"),
        pytest.param(None, "undelivered", id="unanswered"),
    ],
)
async def test_the_decision_is_durable_when_the_result_returns(
    tmp_path: Path, reply: str | None, decision: str
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        listen = (
            _phone_reply(d, f"{reply}-{{code}}")
            if reply
            else AsyncMock(return_value=None)
        )
        result = await _propose(d, store, listen)
        # Read before any drain: the row is already there.
        assert _decisions(db) == [decision]
        assert _overrides(db) == (0 if decision == "approved" else 1)
        assert result.approved is (decision == "approved")


async def test_a_failed_listener_records_its_end_before_returning(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        await _propose(d, store, AsyncMock(side_effect=RuntimeError("listener")))
        assert len(_decisions(db)) == 1
        assert _overrides(db) == 1


async def test_a_late_refusal_records_the_approval_before_returning(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with patch.object(
            dispatcher_module,
            "late_refusal",
            new=AsyncMock(return_value="refused_policy"),
        ):
            result = await _propose(d, store, _phone_reply(d, "YES-{code}"))
        assert result.approved is True and result.executed is False
        assert _decisions(db) == ["approved"]
        d._executors["terminate_process"].assert_not_awaited()


async def test_the_decision_lands_before_the_escalation_is_sent(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        seen: list[tuple[list[str], int]] = []

        async def escalate(*_args: Any, **_kwargs: Any) -> None:
            seen.append((_decisions(db), _overrides(db)))

        with patch.object(d, "_escalate_to_secondary", new=escalate):
            await _propose(d, store, None)
        assert seen == [(["undelivered"], 1)]


async def test_a_store_held_past_its_busy_timeout_still_takes_the_decision(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        store._conn.execute("PRAGMA busy_timeout=100")
        holder = sqlite3.connect(db, isolation_level=None)
        holder.execute("BEGIN EXCLUSIVE")

        async def release() -> None:
            await asyncio.sleep(0.6)
            holder.execute("COMMIT")

        releasing = asyncio.create_task(release())
        try:
            await _propose(d, store, _phone_reply(d, "NO-{code}"))
        finally:
            await releasing
            holder.close()
        assert _decisions(db) == ["rejected"]
        assert d.decision_records_lost() == 0


async def test_a_full_record_queue_does_not_drop_the_decision(tmp_path: Path) -> None:
    async with _rig(tmp_path) as (d, store, db):
        gate = asyncio.Event()

        async def held() -> None:
            await gate.wait()

        for _ in range(d._records.ceiling + 1):
            d._records.submit(held, label="filler")
        try:
            await _propose(d, store, _phone_reply(d, "NO-{code}"))
            assert _decisions(db) == ["rejected"]
            assert _overrides(db) == 1
            assert d.decision_records_lost() == 0
        finally:
            gate.set()


async def test_a_refused_override_is_a_lost_action_record_not_a_lost_decision(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        refusing = AsyncMock(side_effect=sqlite3.DatabaseError("disk I/O error"))
        with patch.object(store, "log_override", new=refusing):
            result = await _propose(d, store, _phone_reply(d, "NO-{code}"))
        # Not a lock: the store may have committed, so it is not retried.
        assert refusing.await_count == 1
        assert _decisions(db) == ["rejected"]
        assert d.decision_records_lost() == 0
        assert d.record_backlog()["lost"] == 1
        assert result.safe_default_used is True
        d._executors["terminate_process"].assert_not_awaited()


async def test_a_permanently_refused_decision_never_runs_the_act_again(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        refusing = AsyncMock(side_effect=sqlite3.DatabaseError("disk I/O error"))
        with patch.object(store, "log_tier_c_decision", new=refusing):
            result = await _propose(d, store, _phone_reply(d, "YES-{code}"))
        assert refusing.await_count == 1
        assert d.decision_records_lost() == 1
        assert result.approved is True
        d._executors["terminate_process"].assert_awaited_once()
        d._executors["log_to_dashboard"].assert_not_awaited()


async def test_a_caller_cancelled_mid_write_leaves_the_decision_landing(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()
        release = asyncio.Event()
        real = store.log_tier_c_decision

        async def slow(**fields: Any) -> None:
            writing.set()
            await release.wait()
            await real(**fields)

        with patch.object(store, "log_tier_c_decision", new=slow):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "NO-{code}"))
            )
            await writing.wait()
            proposal.cancel()
            with pytest.raises(asyncio.CancelledError):
                await proposal
            release.set()
            await drained(d)
        assert _decisions(db) == ["rejected"]
        # The override was begun before the decision was awaited, so the
        # cancellation drops neither.
        assert _overrides(db) == 1
        assert d.decision_records_lost() == 0
        assert d.record_backlog()["lost"] == 0
        d._executors["terminate_process"].assert_not_awaited()
        d._executors["log_to_dashboard"].assert_awaited_once()


async def test_a_write_still_running_at_shutdown_is_counted_unknown(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, _db):
        writing = asyncio.Event()

        async def stuck(**_fields: Any) -> None:
            writing.set()
            await asyncio.Event().wait()

        close = d._awaited.close

        async def close_now(**_kwargs: Any) -> int:
            return await close(grace_s=0)

        with (
            patch.object(store, "log_tier_c_decision", new=stuck),
            patch.object(d._awaited, "close", new=close_now),
        ):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "NO-{code}"))
            )
            await writing.wait()
            proposal.cancel()
            with pytest.raises(asyncio.CancelledError):
                await proposal
            # Cut only once the stuck decision record is the one write left, so
            # no grace period decides which writes are still running.
            await wait_until(
                lambda: d._awaited.pending == 1, what="the override write to end"
            )
            await d.abandon_records()
        assert d.record_backlog()["unknown"] == 1
        assert d.decision_records_lost() == 0


async def test_the_escalation_outcome_is_logged_beside_the_landed_decision(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with caplog.at_level("INFO", logger="ori.reasoning.action_dispatcher"):
            result = await _propose(d, store, None)
        assert _decisions(db) == ["undelivered"]
        escalations = [
            r for r in caplog.records if "escalation of proposal_id=" in r.getMessage()
        ]
        assert len(escalations) == 1
        assert str(result.proposal_id) in escalations[0].getMessage()


async def test_a_caller_cancelled_mid_override_leaves_the_override_landing(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()
        release = asyncio.Event()
        real = store.log_override

        async def slow(**fields: Any) -> None:
            writing.set()
            await release.wait()
            await real(**fields)

        with patch.object(store, "log_override", new=slow):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "NO-{code}"))
            )
            await writing.wait()
            proposal.cancel()
            with pytest.raises(asyncio.CancelledError):
                await proposal
            release.set()
            await drained(d)
        assert _decisions(db) == ["rejected"]
        assert _overrides(db) == 1
        assert d.record_backlog()["lost"] == 0


def _action_rows(db: Path, action: str) -> list[tuple[int, Any]]:
    with sqlite3.connect(db) as conn:
        return [
            (int(r[0]), r[1])
            for r in conn.execute(
                "SELECT executed, approved FROM action_log WHERE action_name = ?",
                (action,),
            )
        ]


def _first_decision_start_fails(d: ActionDispatcher) -> Any:
    """`AwaitedWrites.start` raising once, for the workflow's own decision write."""
    original = d._awaited.start
    raised = {"n": 0}

    def start(write: Any, **kwargs: Any) -> Any:
        if (
            str(kwargs.get("label", "")).startswith("tier_c_decision")
            and not raised["n"]
        ):
            raised["n"] += 1
            raise RuntimeError("injected")
        return original(write, **kwargs)

    return start


async def test_an_act_followed_by_a_fault_records_its_decision_before_returning(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with patch.object(d._awaited, "start", new=_first_decision_start_fails(d)):
            result = await _propose(d, store, _phone_reply(d, "YES-{code}"))
        assert result.approved is True
        assert _decisions(db) == ["approved"]
        d._executors["terminate_process"].assert_awaited_once()


async def test_a_cancellation_while_recording_after_a_fault_keeps_the_act(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()
        release = asyncio.Event()
        real = store.log_tier_c_decision

        async def slow(**fields: Any) -> None:
            writing.set()
            await release.wait()
            await real(**fields)

        with (
            patch.object(d._awaited, "start", new=_first_decision_start_fails(d)),
            patch.object(store, "log_tier_c_decision", new=slow),
        ):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "YES-{code}"))
            )
            await writing.wait()
            proposal.cancel()
            with pytest.raises(asyncio.CancelledError):
                await proposal
            release.set()
            await drained(d)
        assert _decisions(db) == ["approved"]
        # The action row says the act ran, not that it was interrupted first.
        assert _action_rows(db, "terminate_process") == [(1, 1)]


async def test_an_approval_error_is_recorded_before_the_result_returns(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        real = store.log_tier_c_decision

        async def slow(**fields: Any) -> None:
            await asyncio.sleep(0.3)
            await real(**fields)

        with (
            patch.object(
                d, "_ask_operator", new=AsyncMock(side_effect=RuntimeError("injected"))
            ),
            patch.object(store, "log_tier_c_decision", new=slow),
        ):
            result = await _propose(d, store, _phone_reply(d, "YES-{code}"))
        assert result.operator_response == "approval_error"
        assert _decisions(db) == ["approval_error"]
        d._executors["terminate_process"].assert_not_awaited()


async def test_a_cancellation_while_recording_an_approval_error_keeps_the_safe_default(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()
        release = asyncio.Event()
        real = store.log_tier_c_decision

        async def slow(**fields: Any) -> None:
            writing.set()
            await release.wait()
            await real(**fields)

        with (
            patch.object(
                d, "_ask_operator", new=AsyncMock(side_effect=RuntimeError("injected"))
            ),
            patch.object(store, "log_tier_c_decision", new=slow),
        ):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "YES-{code}"))
            )
            await writing.wait()
            proposal.cancel()
            with pytest.raises(asyncio.CancelledError):
                await proposal
            release.set()
            await drained(d)
        assert _decisions(db) == ["approval_error"]
        assert _action_rows(db, "terminate_process") == [(1, 0)]


async def test_drain_records_waits_for_awaited_writes(tmp_path: Path) -> None:
    async with _rig(tmp_path) as (d, _store, _db):
        landed = asyncio.Event()

        async def write() -> None:
            await asyncio.sleep(0.2)
            landed.set()

        d._awaited.start(write, label="probe")
        await drained(d)
        assert landed.is_set()


async def test_a_write_begun_after_shutdown_is_counted_lost(tmp_path: Path) -> None:
    async with _rig(tmp_path) as (d, _store, _db):
        await d.abandon_records()
        written = AsyncMock()
        landed = await d._awaited.start(written, label="late")
        assert landed is False
        written.assert_not_awaited()
        assert d.record_backlog()["lost"] == 1


async def test_a_slow_override_lands_before_the_result_returns(tmp_path: Path) -> None:
    async with _rig(tmp_path) as (d, store, db):
        real = store.log_override

        async def slow(**fields: Any) -> None:
            await asyncio.sleep(0.3)
            await real(**fields)

        with patch.object(store, "log_override", new=slow):
            await _propose(d, store, _phone_reply(d, "NO-{code}"))
        assert _overrides(db) == 1


@pytest.mark.parametrize("reply", ["NO", None], ids=["rejected", "unanswered"])
async def test_a_decision_write_that_cannot_begin_still_leaves_the_override(
    tmp_path: Path, reply: str | None
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        listen = (
            _phone_reply(d, f"{reply}-{{code}}")
            if reply
            else AsyncMock(return_value=None)
        )
        with patch.object(d._awaited, "start", new=_first_decision_start_fails(d)):
            await _propose(d, store, listen)
        assert len(_decisions(db)) == 1
        assert _overrides(db) == 1


def _clock_fails_after(d: ActionDispatcher, action: str) -> Any:
    """The dispatcher's clock raising from the moment *action*'s executor runs."""
    failing = {"on": False}
    real = dispatcher_module.now_ms

    def clock() -> int:
        if failing["on"]:
            raise OSError("injected clock fault")
        return real()

    async def act(*_args: Any, **_kwargs: Any) -> None:
        failing["on"] = True

    d._executors[action].side_effect = act
    return patch.object(dispatcher_module, "now_ms", new=clock)


@pytest.mark.parametrize(
    ("fault", "reply", "decision"),
    [
        pytest.param("rejection_pattern", "NO", "rejected", id="pattern-refused"),
        pytest.param("clock", "NO", "rejected", id="clock-after-rejection"),
        pytest.param("clock", None, "undelivered", id="clock-after-no-reply"),
    ],
)
async def test_a_fault_after_the_safe_default_still_leaves_both_records(
    tmp_path: Path, fault: str, reply: str | None, decision: str
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        listen = (
            _phone_reply(d, f"{reply}-{{code}}")
            if reply
            else AsyncMock(return_value=None)
        )
        if fault == "clock":
            injected = _clock_fails_after(d, "log_to_dashboard")
        else:
            original = d._defer_record

            def defer(write: Any, *, label: Any = "", **kwargs: Any) -> Any:
                if isinstance(label, str) and label.startswith("rejection_pattern"):
                    raise RuntimeError("injected")
                return original(write, label=label, **kwargs)

            injected = patch.object(d, "_defer_record", new=defer)
        with injected:
            result = await _propose(d, store, listen)
        assert result.approved is False
        assert _decisions(db) == [decision]
        assert _overrides(db) == 1
        assert d.record_backlog()["lost"] == 0
        d._executors["log_to_dashboard"].assert_awaited_once()
        d._executors["terminate_process"].assert_not_awaited()


async def test_a_clock_fault_after_an_approved_act_never_runs_the_safe_default(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with _clock_fails_after(d, "terminate_process"):
            result = await _propose(d, store, _phone_reply(d, "YES-{code}"))
        assert result.approved is True
        assert _decisions(db) == ["approved"]
        d._executors["terminate_process"].assert_awaited_once()
        d._executors["log_to_dashboard"].assert_not_awaited()


async def test_after_a_failed_decision_start_a_slow_override_lands_before_return(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        real = store.log_override

        async def slow(**fields: Any) -> None:
            await asyncio.sleep(0.4)
            await real(**fields)

        with (
            patch.object(store, "log_override", new=slow),
            patch.object(d._awaited, "start", new=_first_decision_start_fails(d)),
        ):
            await _propose(d, store, _phone_reply(d, "NO-{code}"))
        assert _overrides(db) == 1


async def test_an_escalation_skipped_by_a_failure_is_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with patch.object(d._awaited, "start", new=_first_decision_start_fails(d)):
            await _propose(d, store, AsyncMock(return_value=None))
        assert "escalation of proposal_id=" in caplog.text
        assert "not sent: the workflow failed" in caplog.text


@pytest.mark.parametrize("write", ["log_tier_c_decision", "log_override"])
async def test_a_write_that_cancels_itself_is_counted_lost(
    tmp_path: Path, write: str
) -> None:
    async with _rig(tmp_path) as (d, store, db):

        async def cancelled(**_fields: Any) -> None:
            raise asyncio.CancelledError

        with patch.object(store, write, new=cancelled):
            result = await _propose(d, store, _phone_reply(d, "NO-{code}"))
        assert result.approved is False
        assert d.record_backlog()["lost"] == 1
        assert d.decision_records_lost() == (1 if write == "log_tier_c_decision" else 0)
        d._executors["log_to_dashboard"].assert_awaited_once()


async def test_a_cancellation_in_the_failure_path_logs_the_unsent_escalation(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()
        release = asyncio.Event()
        real = store.log_override

        async def slow(**fields: Any) -> None:
            writing.set()
            await release.wait()
            await real(**fields)

        with (
            patch.object(store, "log_override", new=slow),
            patch.object(d._awaited, "start", new=_first_decision_start_fails(d)),
        ):
            proposal = asyncio.create_task(
                _propose(d, store, AsyncMock(return_value=None))
            )
            await writing.wait()
            proposal.cancel()
            with pytest.raises(asyncio.CancelledError):
                await proposal
            release.set()
            await drained(d)
        assert _overrides(db) == 1
        assert len(_decisions(db)) == 1
        unsent = [
            r for r in caplog.records if "was not sent: cancelled" in r.getMessage()
        ]
        assert unsent and "proposal_id=None" not in unsent[0].getMessage()
        assert "proposal_id= " not in unsent[0].getMessage()


async def test_a_clock_fault_after_an_approval_errors_safe_default_still_records_it(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with (
            patch.object(
                d, "_ask_operator", new=AsyncMock(side_effect=RuntimeError("injected"))
            ),
            _clock_fails_after(d, "log_to_dashboard"),
        ):
            result = await _propose(d, store, _phone_reply(d, "YES-{code}"))
        assert result.operator_response == "approval_error"
        assert _decisions(db) == ["approval_error"]
        d._executors["log_to_dashboard"].assert_awaited_once()


async def test_a_clock_fault_after_a_timeouts_safe_default_still_escalates(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        with _clock_fails_after(d, "log_to_dashboard"):
            await _propose(d, store, AsyncMock(return_value=None))
        assert _decisions(db) == ["undelivered"]
        sent = [c for c in d._alert_sender.send.await_args_list if "+2348111" in str(c)]
        assert sent


async def test_a_write_cut_while_waiting_to_retry_is_lost_not_unknown(
    tmp_path: Path,
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        refused = asyncio.Event()

        async def locked(**_fields: Any) -> None:
            refused.set()
            raise sqlite3.OperationalError("database is locked")

        with patch.object(store, "log_tier_c_decision", new=locked):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "NO-{code}"))
            )
            await refused.wait()
            await wait_until(lambda: _overrides(db) == 1, what="the override")
            await wait_until(lambda: d._awaited._between, what="the retry wait")
            cut = await d._awaited.close(grace_s=0)
            assert cut == 0
            await proposal
        assert d.record_backlog()["unknown"] == 0
        assert d.decision_records_lost() == 1


async def test_a_write_cut_at_shutdown_is_not_the_callers_cancellation(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()

        async def stuck(**_fields: Any) -> None:
            writing.set()
            await asyncio.Event().wait()

        with patch.object(store, "log_tier_c_decision", new=stuck):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "NO-{code}"))
            )
            await writing.wait()
            await wait_until(lambda: _overrides(db) == 1, what="the override")
            # The override's row is committed before its write task ends; cut
            # only once the stuck decision record is the one write left.
            await wait_until(
                lambda: d._awaited.pending == 1, what="the override write to end"
            )
            cut = await d._awaited.close(grace_s=0)
            assert cut == 1
            result = await proposal
        assert result.approved is False
        assert _overrides(db) == 1
        assert d.record_backlog()["unknown"] == 1
        assert "not sent: cancelled" not in caplog.text
        assert "approval workflow failed" not in caplog.text


async def test_an_approval_error_write_cut_at_shutdown_is_not_an_unhandled_failure(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _rig(tmp_path) as (d, store, db):
        writing = asyncio.Event()

        async def stuck(**_fields: Any) -> None:
            writing.set()
            await asyncio.Event().wait()

        with (
            patch.object(
                d, "_ask_operator", new=AsyncMock(side_effect=RuntimeError("injected"))
            ),
            patch.object(store, "log_tier_c_decision", new=stuck),
        ):
            proposal = asyncio.create_task(
                _propose(d, store, _phone_reply(d, "YES-{code}"))
            )
            await writing.wait()
            cut = await d._awaited.close(grace_s=0)
            assert cut == 1
            result = await proposal
        await drained(d)
        assert result.operator_response == "approval_error"
        assert _action_rows(db, "terminate_process") == [(1, 0)]
        assert "unhandled exception dispatching" not in caplog.text


async def test_a_store_error_whose_text_raises_is_lost_not_unhandled(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    class Unprintable(sqlite3.OperationalError):
        def __str__(self) -> str:
            raise RuntimeError("no text")

    async with _rig(tmp_path) as (d, store, db):
        refusing = AsyncMock(side_effect=Unprintable())
        with patch.object(store, "log_tier_c_decision", new=refusing):
            result = await _propose(d, store, _phone_reply(d, "NO-{code}"))
        assert refusing.await_count == 1
        assert d.decision_records_lost() == 1
        assert _overrides(db) == 1
        assert result.approved is False
        assert "approval workflow failed" not in caplog.text
