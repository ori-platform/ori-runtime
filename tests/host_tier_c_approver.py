# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""An enrolled SMS approver for tests of the legacy approval workflow.

Those tests patch `_listen_for_response` with text replies. Under
tier-c-approvers/v1 a host-state Tier C reply approves only as an enrolled
approver's text the modem stored, so here a remote text reply stands for
that approver's modem text, and the ask goes to them. A console reply is still the
console, and still cannot approve. `tests/test_host_tier_c_approvers.py`
drives the real rule through a real store.
"""

from __future__ import annotations

from typing import Any

import pytest

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.reasoning import tier_c_approvers
from ori.reasoning.action_dispatcher import _dispatcher as dispatcher_module
from ori.security.approvers.forms import PhoneIngress

APPROVER = "+2348012345678"


def install(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enrol APPROVER on an authenticated `sms` channel for every dispatcher."""

    async def enrolled(_store: Any, _provider: Any) -> tuple[str, ...]:
        return (APPROVER,)

    monkeypatch.setattr(tier_c_approvers, "sms_approvers", enrolled)
    monkeypatch.setattr(tier_c_approvers, "channel_authenticated", lambda _p: True)
    monkeypatch.setattr(
        tier_c_approvers,
        "authenticated_ingresses",
        lambda _p: frozenset({PhoneIngress.MODEM}),
    )
    real = tier_c_approvers.may_approve

    async def as_approver(
        tier: str,
        console: bool,
        inbound: InboundApprovalResponse | None,
        provider: Any,
        store: Any,
    ) -> bool:
        if inbound is None and not console:
            inbound = InboundApprovalResponse(
                body="",
                channel="sms",
                from_number=APPROVER,
                received_at_ms=0,
                ingress=PhoneIngress.MODEM,
            )
        return await real(tier, console, inbound, provider, store)

    monkeypatch.setattr(dispatcher_module, "may_approve", as_approver)
    listen = dispatcher_module.ActionDispatcher._listen_for_response

    async def from_approver(
        self: Any,
        from_number: str | tuple[str, ...],
        timeout_seconds: int,
        store: Any = None,
        *,
        proposal_id: str,
        since_ms: int | None = None,
    ) -> Any:
        # The sender's reply to the ask stands for the approver's stored text.
        sender = getattr(self, "_alert_sender", None)
        if isinstance(from_number, tuple) and sender is not None:
            return await sender.listen_for_response(
                from_number=APPROVER, timeout_seconds=timeout_seconds
            )
        return await listen(
            self,
            from_number,
            timeout_seconds,
            store,
            proposal_id=proposal_id,
            since_ms=since_ms,
        )

    monkeypatch.setattr(
        dispatcher_module.ActionDispatcher, "_listen_for_response", from_approver
    )
