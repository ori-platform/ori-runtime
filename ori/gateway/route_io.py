# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A gateway route's own thread for blocking MQTT client calls.

A route on the loop's default executor shares it with everything else that
blocks a thread there, so a broker that stops answering, or traffic that
arrives faster than it is handled, would hold threads that unrelated work is
queued behind. One thread per route keeps a stalled route's cost on that route.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import threading
from collections.abc import Awaitable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, TypeVar

T = TypeVar("T")

#: Client calls admitted to a route's thread and not yet finished. Past it a
#: call is refused rather than queued behind a broker that stopped answering.
PENDING_CEILING = 32


class RouteIOSaturatedError(RuntimeError):
    """Raised when a route's thread already holds as much work as it admits."""


class RouteIOClosedError(RuntimeError):
    """Raised when a route's thread has been shut down."""


class RouteIO:
    """Runs one route's blocking client calls on that route's own thread."""

    def __init__(self, name: str, *, ceiling: int = PENDING_CEILING) -> None:
        self._name = name
        self._ceiling = ceiling
        self._pending = 0
        self._lock = threading.Lock()
        self._executor: ThreadPoolExecutor | None = None
        self._closed = False

    @property
    def pending(self) -> int:
        """Calls admitted and not yet finished."""
        return self._pending

    async def run(self, fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> T:
        with self._lock:
            if self._closed:
                raise RouteIOClosedError(f"{self._name} is shut down")
            if self._pending >= self._ceiling:
                raise RouteIOSaturatedError(
                    f"{self._name} holds {self._pending} client calls already"
                )
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix=self._name
                )
            self._pending += 1
            future = self._executor.submit(functools.partial(fn, *args, **kwargs))
        future.add_done_callback(self._finished)
        return await asyncio.wrap_future(future)

    def _finished(self, _future: Any) -> None:
        with self._lock:
            self._pending -= 1

    def open(self) -> None:
        """Admit work again, for a route that is serving."""
        with self._lock:
            self._closed = False

    def shutdown(self) -> None:
        """Release the thread without waiting on a call the broker never answered.

        Work submitted afterwards is refused, never given a new thread.
        """
        with self._lock:
            self._closed = True
            executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)


class Slots:
    """A fixed number of slots, or None for no limit, taken without blocking
    from any thread."""

    def __init__(self, limit: int | None) -> None:
        self._limit = limit
        self._taken = 0
        self._lock = threading.Lock()

    @property
    def taken(self) -> int:
        return self._taken

    def try_take(self) -> bool:
        with self._lock:
            if self._limit is not None and self._taken >= self._limit:
                return False
            self._taken += 1
            return True

    def give_back(self) -> int:
        """Release one slot and return how many remain taken."""
        with self._lock:
            self._taken -= 1
            return self._taken


class RouteJobs:
    """Coroutines a network callback starts on the loop, owned until they end.

    At most *limit* run at once (None: no limit), and none is admitted once
    closed. `close()` cancels every job still running and returns only when
    each has ended, so no job reaches a dependency, such as the store, its
    owner then releases. *released*, from any thread, is told how many slots
    remain taken each time one is released.
    """

    def __init__(
        self,
        limit: int | None,
        log: logging.Logger,
        released: Callable[[int], None] | None = None,
    ) -> None:
        self._slots = Slots(limit)
        self._released = released
        self._lock = threading.Lock()
        self._closed = False
        self._tasks: set[asyncio.Task[Any]] = set()
        self._log = log

    @property
    def taken(self) -> int:
        """Jobs admitted and not yet ended, those not yet started included."""
        return self._slots.taken

    def submit(
        self, loop: asyncio.AbstractEventLoop, job: Callable[[], Awaitable[Any]]
    ) -> bool:
        """From any thread: start *job* on *loop*; False when full or closed."""
        with self._lock:
            if self._closed or not self._slots.try_take():
                return False
        try:
            loop.call_soon_threadsafe(self._start, job)
        except RuntimeError:
            self._give_back()
            return False
        return True

    def _give_back(self) -> None:
        remaining = self._slots.give_back()
        if self._released is not None:
            self._released(remaining)

    def _start(self, job: Callable[[], Awaitable[Any]]) -> None:
        # On the loop. A job admitted before close() but not yet started never
        # starts after it.
        if self._closed:
            self._give_back()
            return
        try:
            task = asyncio.ensure_future(job())
        except Exception:
            self._give_back()
            self._log.exception("[route-jobs] a job could not start")
            return
        self._tasks.add(task)
        task.add_done_callback(self._finished)

    def _finished(self, task: asyncio.Task[Any]) -> None:
        self._tasks.discard(task)
        self._give_back()
        if not task.cancelled() and task.exception() is not None:
            self._log.error("[route-jobs] a job failed", exc_info=task.exception())

    def open(self) -> None:
        """Admit jobs again, for a route that is serving."""
        with self._lock:
            self._closed = False

    async def close(self) -> None:
        """Admit nothing more; cancel every running job and wait for each."""
        with self._lock:
            self._closed = True
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
