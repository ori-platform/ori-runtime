# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A registry with one enrolled SMS approver, made through its real operations.

For tests whose Tier C replies must come from an approver (tier-c-approvers/v1):
recovery, a seeded LAN owner, then an SMS phone enrolled by its own possession
text. Nothing is written to the store directly.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from ori.security.approvers.forms import PhoneIngress, b64
from ori.security.approvers.registry import ApproverRegistry
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.test_approver_registry_engine import Site

APPROVER_PHONE = "+2348012345678"


@dataclass(frozen=True)
class SeededRegistry:
    registry: ApproverRegistry
    owner_credential: str
    sms_credential: str
    sms_value: str


async def seed_sms_approver(
    store: StateStore, value: str = APPROVER_PHONE
) -> SeededRegistry:
    site = Site(store)
    if await store.active_approver_values("sms", site.registry):
        # A restart of the same store: the registry it recovered is kept.
        return SeededRegistry(site.registry, "", "", value)
    owner = await site.seeded()
    return await _enrol_sms(site, owner, value)


def admitting(seeded: SeededRegistry) -> dict[str, Any]:
    """What an admission of a reply from *seeded*'s SMS approver presents."""
    return {
        "registry": seeded.registry,
        "presented": seeded.sms_value,
        "authenticated": True,
        "ingress_channel": "sms",
    }


async def enrol_sms_approver(
    store: StateStore, seeded: SeededRegistry, value: str
) -> SeededRegistry:
    """Another SMS approver, authorised by the seeded owner, enrolled now."""
    site = Site(store)
    return await _enrol_sms(site, seeded.owner_credential, value)


async def _enrol_sms(site: Site, owner: str, value: str) -> SeededRegistry:
    challenge = await site.issue(
        "enrol", {"approver_id": None, "channel": "sms", "value": value}
    )
    (candidate,) = challenge["candidates"]
    await site.op(
        "enrol",
        {
            "challenge_id": challenge["challenge_id"],
            "candidate": candidate,
            "authorization": site.authorization(challenge, owner, "owner"),
            "possession": None,
        },
    )
    code = b64(b"\x01" * 16)
    outcome = await site.op(
        "phone_text",
        "sms",
        value,
        f"ORI-POSSESS-V1 {challenge['challenge_id']} {code}",
        True,
    )
    assert outcome.result["outcome"] == "enrolled", outcome.result
    return SeededRegistry(site.registry, owner, str(candidate["credential_id"]), value)


async def answering_approver(
    store: StateStore, operator: Any, value: str = APPROVER_PHONE
) -> SeededRegistry:
    """Seed *value* as the SMS approver, and relay *operator*'s answers as texts
    from it, as the SMS webhook stores them.

    *operator* keeps the `listen_for_response` shape the dispatcher once
    called: each answer it gives is stored once the previous one was read, so
    the dispatcher hears one reply per listen, as before.
    """
    seeded = await seed_sms_approver(store, value)
    task = asyncio.get_running_loop().create_task(_relay(store, operator, value))
    _RELAYS.add(task)
    task.add_done_callback(_RELAYS.discard)
    return seeded


_RELAYS: set[asyncio.Task[None]] = set()


async def _relay(store: StateStore, operator: Any, value: str) -> None:
    try:
        while True:
            reply = await operator.listen_for_response(
                from_number=value, timeout_seconds=3600
            )
            if reply is None:
                await asyncio.sleep(0.01)
                continue
            body = reply.body if hasattr(reply, "body") else str(reply)
            stored_at = now_ms()
            await store.store_incoming_message(
                "sms", value, body, stored_at, ingress=PhoneIngress.MODEM
            )
            while await _unread(store, value, body, stored_at):
                await asyncio.sleep(0.01)
    except Exception:
        return


async def _unread(store: StateStore, value: str, body: str, stored_at: int) -> bool:
    """Whether the reply the relay stored is still unread. Only that row: a
    reply a listener leaves for another proposal never holds the relay."""

    def read(conn: Any) -> bool:
        row = conn.execute(
            "SELECT 1 FROM inbound_messages WHERE channel = 'sms' "
            "AND from_number = ? AND message = ? AND received_at = ? "
            "AND consumed_at IS NULL LIMIT 1",
            (value, body, stored_at),
        ).fetchone()
        return row is not None

    return bool(await store._run_read(read))
