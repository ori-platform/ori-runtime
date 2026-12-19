# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A reply admission refuses approves nothing and invites no retry.

A refused reply (tier-c-approvers/v1: unauthenticated, revoked, enrolled after
the proposal) can never be admitted, so the operator is not told to reply
again; the proposal stays open to its deadline and ends at its safe default.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from types import SimpleNamespace

import pytest

from ori.reasoning import tier_c_admission as adm
from ori.security.approvers.registry import ApproverRegistry
from ori.state.store import StateStore
from tests.test_tier_c_governed_approval import (
    _dispatcher,
    _Operator,
    _propose,
    _settle,
)

pytestmark = pytest.mark.asyncio


async def test_a_refused_reply_is_not_an_approval_and_asks_for_none_again(
    tmp_path: Path,
) -> None:
    store = StateStore(db_path=str(tmp_path / "s.db"))
    await store.open()
    journal: list[str] = []
    operator = _Operator()
    try:
        dispatcher = await _dispatcher(store, operator, journal)
        approvers = dispatcher._approvers
        assert approvers is not None
        seeded = approvers()
        assert seeded is not None
        # The same registry, no longer counting `sms` as authenticated.
        unauthenticated = ApproverRegistry(
            dataclasses.replace(
                seeded.registry.context,
                possession_phone_channels=frozenset(),
                authorizing_phone_channels=frozenset(),
            ),
            clock=lambda: 1_000_000,
        )
        dispatcher._approvers = lambda: SimpleNamespace(registry=unauthenticated)
        outcome = await _propose(dispatcher, store, timeout=1)
        await _settle(dispatcher)
        (row,) = await store.get_tier_c_proposals()
    finally:
        await store.close()
    assert not outcome.approved
    assert "act:trip_relay" not in journal
    assert row["decision_state"] == adm.PROPOSAL_EXPIRED
    assert not [n for n in operator.notices if "reply again" in n]
