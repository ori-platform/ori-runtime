# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Keep an ingress refusal summary inside the test that caused it.

`IngressBound` defers a repeated refusal's log line to a timer up to a second
later, so without this a test's summary can be written during the next test on
the same worker and counted by that test's log assertions. Every bound built
once pytest is configured is tracked; at teardown its pending timers are
stopped and their lines written at once.
"""

from __future__ import annotations

import weakref
from typing import Any

from ori.gateway.payload_bounds import IngressBound

_bounds: weakref.WeakSet[IngressBound] = weakref.WeakSet()
_original_init = IngressBound.__init__


def _tracking_init(self: IngressBound, *args: Any, **kwargs: Any) -> None:
    _original_init(self, *args, **kwargs)
    _bounds.add(self)


def track_ingress_bounds() -> None:
    """Record every IngressBound built from now on; idempotent."""
    if IngressBound.__init__ is not _tracking_init:
        IngressBound.__init__ = _tracking_init  # type: ignore[method-assign]


def flush_pending_ingress_logs() -> None:
    """Write every deferred refusal summary now, and leave no timer running."""
    for bound in list(_bounds):
        for reason, timer in list(bound._flush.items()):
            if timer is None:
                continue
            timer.cancel()
            # A timer already firing finishes its own line before this returns.
            timer.join()
            if bound._flush[reason] is timer:
                bound._flush_pending(reason)
