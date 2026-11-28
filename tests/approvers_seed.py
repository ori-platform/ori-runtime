# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A registry with one enrolled SMS approver, made through its real operations.

For tests whose Tier C replies must come from an approver (tier-c-approvers/v1):
recovery, a seeded LAN owner, then an SMS phone enrolled by its own possession
text. Nothing is written to the store directly.
"""

from __future__ import annotations

from dataclasses import dataclass

from ori.security.approvers.forms import b64
from ori.security.approvers.registry import ApproverRegistry
from ori.state.store import StateStore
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
    owner = await site.seeded()
    return await _enrol_sms(site, owner, value)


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
