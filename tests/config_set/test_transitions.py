# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Transition rules the corpus has no step for."""

from __future__ import annotations

from ori.config_set.record import AcceptedProvisioning, BindingPosition, Latched
from ori.config_set.transitions import BindingArrival, binding_freshness

H1, H2, H3 = ("1" * 64), ("2" * 64), ("3" * 64)


def test_a_binding_no_fresher_than_the_pending_one_is_stale() -> None:
    state = Latched(
        device_id="edge-1",
        provisioning=AcceptedProvisioning(7, "a" * 64),
        accepted=BindingPosition(1, H1, 7, None),
        pending=BindingPosition(3, H2, 8, H1),
    )
    for seq in (2, 3):
        arrival = BindingArrival("edge-1", BindingPosition(seq, H3, 7, H1))
        assert binding_freshness(state, arrival) == "stale", seq
    fresher = BindingArrival("edge-1", BindingPosition(4, H3, 7, H1))
    assert binding_freshness(state, fresher) is None
