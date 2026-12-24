# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Synchronous skill hooks, run on their own thread, never on the event loop.

A hook is first-party Python that may read history, write skill state, or
simply compute; any of it can be slow. On the event loop that time is taken
from every reading behind it. Here a hook runs on one daemon thread, in the
order asked, with a deadline. A hook that is still queued at its deadline is
withdrawn and never starts; one that runs past it, or is abandoned at stop, has
its result and its skill-state writes discarded. The triggers that need its
output are then not evaluated for that reading. Tier D, decided before any hook
runs, never waits for one.

The queue takes every call and is bounded by who may call: each queued call is
one dispatch task's, and leaves the queue when that task stops awaiting it, by
its deadline or its own cancellation. Below
Tier D the dispatch coordinator runs one event per sensor lane and that event's
skills in turn, so there is at most one ``pre_trigger_eval`` per lane, and one
``post_reasoning`` per plan in flight.

Hooks are synchronous. A hook that returns a coroutine is refused at load;
one that reaches here anyway is closed unrun, never awaited on the loop.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import deque
from typing import Any, Callable

logger = logging.getLogger(__name__)

#: How long a reading's hook has, from being queued. A shipped hook makes a
#: handful of store calls, each a few milliseconds unless it meets a lock, and
#: some arithmetic; two seconds is ample for that on a loaded Pi, and a hook
#: slower than this only delays the notices that depend on it, so they are
#: dropped.
HOOK_TIMEOUT_S = 2.0
#: How long stop waits for a running hook before abandoning it.
HOOK_SHUTDOWN_S = 2.0


class HookSkippedError(RuntimeError):
    """A hook did not run, or did not finish, in time for its reading."""


class _Item:
    """One queued hook call: its deadline, and whether its result still counts."""

    __slots__ = (
        "fn",
        "args",
        "commit",
        "done",
        "loop",
        "deadline",
        "cancelled",
        "accepted",
        "lock",
    )

    def __init__(
        self,
        fn: Callable[..., Any],
        args: tuple[Any, ...],
        commit: Callable[[], None] | None,
        done: asyncio.Future[Any],
        loop: asyncio.AbstractEventLoop,
        deadline: float,
    ) -> None:
        self.fn = fn
        self.args = args
        self.commit = commit
        self.done = done
        self.loop = loop
        self.deadline = deadline
        self.cancelled = False
        self.accepted = False
        self.lock = threading.Lock()

    def cancel(self) -> bool:
        """Withdraw the call; False when its result was already accepted."""
        with self.lock:
            if self.accepted:
                return False
            self.cancelled = True
            return True

    def accept(self) -> bool:
        """Claim the result for its reading, if it is still wanted in time."""
        with self.lock:
            if self.cancelled or time.monotonic() > self.deadline:
                self.cancelled = True
                return False
            self.accepted = True
            return True


class HookRunner:
    """One daemon thread and a queue of awaited calls for synchronous skill hooks."""

    def __init__(self, *, timeout_s: float = HOOK_TIMEOUT_S) -> None:
        self._queue: deque[_Item] = deque()
        self._timeout_s = timeout_s
        self._thread: threading.Thread | None = None
        # Guards the queue, the current call and the closed flag. A call moves
        # from queued to current in one hold, so close() always finds it.
        self._changed = threading.Condition()
        self._closed = False
        self._current: _Item | None = None
        self.timed_out = 0
        self.expired_unstarted = 0
        self.discarded = 0
        self.lost_at_shutdown = 0

    @property
    def pending(self) -> int:
        """Hook calls queued, not counting one running."""
        return len(self._queue)

    async def run(
        self,
        fn: Callable[..., Any],
        *args: Any,
        commit: Callable[[], None] | None = None,
    ) -> Any:
        """Run ``fn(*args)`` on the hook thread, within the hook deadline.

        *commit*, when given, runs on the hook thread after ``fn`` returns and
        only if the result is still wanted: it is how a hook's buffered
        skill-state writes are kept or discarded with its result.

        Cancelling the caller withdraws the call as its deadline does. A result
        already accepted by then keeps its writes, whole, though nobody reads it.
        """
        loop = asyncio.get_running_loop()
        done: asyncio.Future[Any] = loop.create_future()
        # Settled after a timeout, when nobody is awaiting it any more.
        done.add_done_callback(lambda f: f.cancelled() or f.exception())
        item = _Item(fn, args, commit, done, loop, time.monotonic() + self._timeout_s)
        with self._changed:
            if self._closed:
                raise HookSkippedError("the hook runner has stopped")
            # Started first: a thread that cannot start leaves no call queued.
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._work, name="ori-skill-hooks", daemon=True
                )
                self._thread.start()
            self._queue.append(item)
            self._changed.notify()
        try:
            return await asyncio.wait_for(asyncio.shield(done), self._timeout_s)
        except asyncio.TimeoutError:
            if done.done():
                return done.result()  # the hook's own TimeoutError, or just in time
            if not item.cancel():
                # Accepted before its deadline and committing its writes: the
                # commit is one bounded store call, so it is awaited.
                return await done
            self.timed_out += 1
            self._withdraw(item)
            raise HookSkippedError(
                f"the hook did not finish within {self._timeout_s:.1f}s"
            ) from None
        except asyncio.CancelledError:
            if item.cancel():
                self._withdraw(item)
            raise

    def _withdraw(self, item: _Item) -> None:
        """Take a call nobody awaits out of the queue, unless the thread has it."""
        with self._changed:
            if item in self._queue:
                self._queue.remove(item)
                self.expired_unstarted += 1

    def _next(self) -> _Item | None:
        """Make the next call current, waiting for one; None once stopped."""
        with self._changed:
            self._current = None
            while not self._queue:
                if self._closed:
                    return None
                self._changed.wait()
            self._current = self._queue.popleft()
            return self._current

    def _work(self) -> None:
        while (item := self._next()) is not None:
            with item.lock:
                start = not item.cancelled and time.monotonic() <= item.deadline
                if not start:
                    item.cancelled = True
            if not start:
                with self._changed:
                    self.expired_unstarted += 1
                _settle(item, error=HookSkippedError("expired before it started"))
                continue
            try:
                result = item.fn(*item.args)
                if asyncio.iscoroutine(result):
                    result.close()
                    raise HookSkippedError("an asynchronous hook is not run")
                if not item.accept():
                    self.discarded += 1
                    _settle(item, error=HookSkippedError("finished too late"))
                    continue
                if item.commit is not None:
                    item.commit()
            except BaseException as exc:  # noqa: BLE001 - handed to the awaiting loop
                if isinstance(exc, StopIteration) or not isinstance(exc, Exception):
                    # An exit or cancellation raised by a hook is its failure,
                    # never the runtime's; a future cannot carry StopIteration.
                    exc = RuntimeError(f"the hook raised {type(exc).__name__}")
                _settle(item, error=exc)
            else:
                _settle(item, result=result)

    async def close(self, timeout_s: float = HOOK_SHUTDOWN_S) -> int:
        """Stop taking hooks; wait a bounded time; return how many were lost.

        A hook still queued never starts, and one still running has its result
        and its skill-state writes discarded, unless its result was already
        accepted: that commit finishes whole, and is counted lost all the same.
        """
        with self._changed:
            self._closed = True
            thread = self._thread
            queued = list(self._queue)
            self._queue.clear()
            self._changed.notify()
        for item in queued:
            item.cancel()
            _settle(item, error=HookSkippedError("stopped"))
        lost = len(queued)
        if thread is not None and thread.is_alive():
            deadline = time.monotonic() + timeout_s
            while thread.is_alive() and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            with self._changed:
                current = self._current
            if thread.is_alive() and current is not None:
                lost += 1
                logger.warning(
                    "[skills] a skill hook did not finish within %.1fs of stop; "
                    "it is abandoned, %s, and counted lost",
                    timeout_s,
                    "its writes discarded"
                    if current.cancel()
                    else "its writes already being kept",
                )
        self.lost_at_shutdown += lost
        return lost


def _settle(
    item: _Item, *, result: Any = None, error: BaseException | None = None
) -> None:
    done = item.done

    def apply() -> None:
        if done.done():
            return
        if error is not None:
            done.set_exception(error)
        else:
            done.set_result(result)

    try:
        item.loop.call_soon_threadsafe(apply)
    except RuntimeError:
        pass  # the loop has closed; nobody is waiting
