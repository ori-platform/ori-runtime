# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""lan-app-api/v2's runtime pre-admission of a relayed Tier C reply.

Steps 1 to 12 run in the contract's order and each refusal carries its reason.
Every read of registry and proposal state goes through the caller's
`ReplyState`, which the caller binds to the admission transaction, so the
verdict and the admission see one state. A `yes` that passes is only eligible
for tier-c-approval/v1 admission; a `no` that passes records refusal.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Protocol

from ori.security.approvers.forms import (
    SPKI_PREFIX,
    canonical,
    canonical_b64,
    is_device_id,
    is_id,
    lan_key,
)
from ori.security.approvers.registry import ApproverRegistry, RegistryRefusedError
from ori.security.signature_suite import (
    Policy,
    SignatureSetRefusedError,
    check_policy,
    component_verifies,
    parse_signature_set,
    signing_input,
)

#: The channel a relayed LAN reply is admitted on, as tier-c-approvers names it.
LAN_CHANNEL: Final = "lan_ed25519"
PURPOSE: Final = "lan_tier_c_reply"
DOMAIN: Final = b"ori.lan.reply.v2"

#: The policy this release operates under for the reply: step S1.
LAN_REPLY_POLICY: Final = Policy(
    generation=1,
    accepted=frozenset({"ed25519", "ml-dsa-65"}),
    required=frozenset({"ed25519"}),
)

REPLY_MEMBERS: Final = frozenset(
    {
        "v",
        "site_id",
        "device_id",
        "identity_epoch",
        "proposal_id",
        "authority_snapshot_digest",
        "reply",
        "client_nonce",
        "app_signatures",
    }
)
_PROPOSAL_ID = re.compile(r"[A-Z0-9]{8}\Z")
_SNAPSHOT_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class LanCredential:
    """An active LAN credential: its ID, enrolment sequence and key set."""

    credential_id: str
    sequence: int
    signing_keys: Mapping[str, bytes]


@dataclass(frozen=True)
class OpenProposal:
    """What a reply is checked against: the recorded digest and cutoff."""

    authority_snapshot_digest: str
    cutoff_sequence: int


class ReplyState(Protocol):
    """Registry and proposal state, read inside the admission transaction."""

    def runtime_identity(self) -> tuple[str, str]:
        """The runtime's (device_id, verified site_id)."""
        ...

    def identity_epoch(self) -> str:
        """The registry's current identity epoch."""
        ...

    def credential(self, ed25519_key: bytes) -> LanCredential | None:
        """The active credential holding exactly *ed25519_key*, or None.

        Raises `RegistryRefusedError` when the registry is unavailable.
        """
        ...

    def proposal(self, proposal_id: str) -> OpenProposal | None:
        """The proposal open in the current epoch under *proposal_id*, or None."""
        ...


@dataclass(frozen=True)
class ReplyVerdict:
    """The deciding check and its result.

    The result is `eligible` (a `yes` that passed), `refusal` (a `no` that
    passed), or the contract's refusal reason.
    """

    check: str
    result: str
    credential: LanCredential | None = None

    @property
    def passed(self) -> bool:
        """Every step passed: true for a signed `no` as for a `yes`."""
        return self.check == "admitted"


def _refused(check: str, reason: str) -> ReplyVerdict:
    return ReplyVerdict(check, reason)


def _shape(reply: object, app_spki_b64: object) -> bytes | None:
    """The forwarded raw Ed25519 key when step 1 passes, else None."""
    if not isinstance(reply, dict) or set(reply) != REPLY_MEMBERS:
        return None
    if type(reply["v"]) is not int or reply["v"] != 2:
        return None
    if not (
        is_id(reply["site_id"])
        and is_device_id(reply["device_id"])
        and canonical_b64(reply["identity_epoch"], 16) is not None
        and isinstance(reply["proposal_id"], str)
        and _PROPOSAL_ID.match(reply["proposal_id"])
        and isinstance(reply["authority_snapshot_digest"], str)
        and _SNAPSHOT_DIGEST.match(reply["authority_snapshot_digest"])
        and reply["reply"] in ("yes", "no")
        and canonical_b64(reply["client_nonce"], 16) is not None
    ):
        return None
    spki = canonical_b64(app_spki_b64, len(SPKI_PREFIX) + 32)
    if spki is None or not spki.startswith(SPKI_PREFIX):
        return None
    return spki[len(SPKI_PREFIX) :]


def reply_message(reply: Mapping[str, Any]) -> bytes:
    """The message each component signs: domain, NUL, Profile 2 canonical JSON
    of the reply without `app_signatures`."""
    signed = {k: v for k, v in reply.items() if k != "app_signatures"}
    return DOMAIN + b"\0" + canonical(signed)


def pre_admit(
    reply: object, app_spki_b64: object, policy: Policy, state: ReplyState
) -> ReplyVerdict:
    """lan-app-api/v2 *Runtime pre-admission*, steps 1 to 12, in order.

    *reply* is the reply object as parsed with duplicate members refused.
    Raises when a state read fails other than as an unavailable registry, or
    when the backend lacks an algorithm; the caller then admits nothing.
    """
    key = _shape(reply, app_spki_b64)
    if key is None or not isinstance(reply, dict):
        return _refused("runtime_shape", "malformed")
    try:
        components = parse_signature_set(reply["app_signatures"])
    except SignatureSetRefusedError as refused:
        return _refused("runtime_signature_set", refused.reason)
    try:
        check_policy(components, policy)
    except SignatureSetRefusedError as refused:
        check = (
            "runtime_accepted_algorithms"
            if refused.reason == "algorithm_not_accepted"
            else "runtime_required_components"
        )
        return _refused(check, refused.reason)
    try:
        credential = state.credential(key)
    except RegistryRefusedError:
        credential = None
    if credential is None:
        return _refused("runtime_active_key", "credential_unavailable")
    if any(name not in credential.signing_keys for name, _ in components):
        return _refused("runtime_signer_key", "unknown_signer")
    data = signing_input(components, reply_message(reply))
    # Every component is verified; none compensates for another.
    verdicts = [
        component_verifies(name, credential.signing_keys[name], signature, data)
        for name, signature in components
    ]
    if not all(verdicts):
        return _refused("runtime_app_signatures", "bad_signature")
    if (reply["device_id"], reply["site_id"]) != state.runtime_identity():
        return _refused("runtime_site_device", "proposal_mismatch")
    if reply["identity_epoch"] != state.identity_epoch():
        return _refused("runtime_epoch", "credential_unavailable")
    proposal = state.proposal(reply["proposal_id"])
    if proposal is None:
        return _refused("runtime_proposal_id", "proposal_mismatch")
    if reply["authority_snapshot_digest"] != proposal.authority_snapshot_digest:
        return _refused("runtime_snapshot_digest", "proposal_mismatch")
    if credential.sequence > proposal.cutoff_sequence:
        return _refused("runtime_cutoff", "credential_unavailable")
    result = "eligible" if reply["reply"] == "yes" else "refusal"
    return ReplyVerdict("admitted", result, credential)


def carried_over_credential(
    registry: ApproverRegistry, conn: sqlite3.Connection, ed25519_key: bytes
) -> LanCredential | None:
    """The v1 registry's active credential holding exactly *ed25519_key*.

    It is read as tier-c-approvers/v2 *Carry-over from v1* states, so its key
    set is its Ed25519 key alone. Raises `RegistryRefusedError` when the
    registry is unavailable.
    """
    for credential in registry.active_lan_credentials(conn):
        if lan_key(credential["value"]) == ed25519_key:
            return LanCredential(
                str(credential["credential_id"]),
                int(credential["sequence"]),
                {"ed25519": ed25519_key},
            )
    return None


@dataclass(frozen=True)
class RegistryReplyState:
    """`ReplyState` over the v1 registry, on the admission transaction's
    connection; *proposals* reads an open proposal on that connection."""

    registry: ApproverRegistry
    conn: sqlite3.Connection
    proposals: Callable[[str], OpenProposal | None]

    def runtime_identity(self) -> tuple[str, str]:
        context = self.registry.context
        return context.device_id, context.verified_site_id or ""

    def identity_epoch(self) -> str:
        return self.registry.current_epoch(self.conn)

    def credential(self, ed25519_key: bytes) -> LanCredential | None:
        return carried_over_credential(self.registry, self.conn, ed25519_key)

    def proposal(self, proposal_id: str) -> OpenProposal | None:
        return self.proposals(proposal_id)
