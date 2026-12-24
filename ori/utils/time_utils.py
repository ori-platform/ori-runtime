# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
import time

from ori.utils.platform import runtime_platform


def now_ms() -> int:
    """Return current Unix time in milliseconds."""
    return int(time.time() * 1000)


def monotonic_ms() -> int:
    """Return a monotonic clock in milliseconds, for ages and deadlines only."""
    return int(time.monotonic() * 1000)


def signing_clock_id() -> int | None:
    """The clock the contract names for this host, or None where it names none.

    CLOCK_BOOTTIME on Linux and Android and CLOCK_MONOTONIC on macOS, each of
    which keeps counting while the host is suspended. Never a wall clock, and
    never a clock that stops during suspend.
    """
    platform = runtime_platform()
    if platform.startswith("linux") or platform == "android":
        return getattr(time, "CLOCK_BOOTTIME", None)
    if platform == "darwin":
        return getattr(time, "CLOCK_MONOTONIC", None)
    return None


def signing_clock_ns() -> int | None:
    """Nanoseconds on the signing clock, or None when it cannot be read."""
    clock_id = signing_clock_id()
    if clock_id is None:
        return None
    try:
        return time.clock_gettime_ns(clock_id)
    except OSError:
        return None
