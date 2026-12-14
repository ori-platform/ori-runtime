# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A clock for the ADS1115 sampling window that only the adapter moves.

The adapter paces each window with `time.monotonic` and `time.sleep` and
refuses a window that overran its nominal length. On a loaded machine the real
clock overruns it, and that refusal then replaces whatever outcome a test
asserts. Under this clock time advances by what the adapter sleeps, plus a
microsecond per reading, so a paced window lasts its nominal length and an
unpaced loop still ends. Only the adapter module's `time` is replaced; the
event loop and every other module keep the real clock.
"""

from __future__ import annotations

import pytest

from ori.hal import i2c_adapter as i2c_module


class WindowClock:
    """`monotonic` and `sleep` over a virtual time the sleeps advance."""

    TICK = 1e-6

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        self.now += self.TICK
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += max(0.0, seconds)


def hold_window_clock(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Give the adapter a `WindowClock`, unless the test needs the real one.

    Tests marked ``real_clock`` keep the real clock: those on real hardware
    (``_needs_hardware`` marks them) and any that sleep inside the window.
    """
    if request.node.get_closest_marker("real_clock"):
        return
    monkeypatch.setattr(i2c_module, "time", WindowClock())
