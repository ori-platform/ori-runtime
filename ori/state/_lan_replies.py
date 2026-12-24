# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Relayed LAN Tier C replies (lan-app-api/v2), on the store's writer.

A reply is recorded before the broker is acknowledged, and only when the
twelve pre-admission steps pass in the recording transaction, so only an
active credential's signed reply holds one of a proposal's slots. Consumption
runs the steps again and surfaces only a reply that still passes them; a
surfaced `yes` or `no` is decided again at its admission (`lan_admission`).
The key (proposal, forwarded key, nonce) makes a republished reply idempotent
and refuses a used nonce carrying other bytes.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from dataclasses import dataclass
from typing import Any, Final, Literal

from ori.security.approvers.forms import canonical, lan_key, spki_sha256
from ori.security.approvers.lan_reply import (
    LAN_CHANNEL,
    LAN_REPLY_POLICY,
    OpenProposal,
    RegistryReplyState,
    ReplyVerdict,
    pre_admit,
)
from ori.security.approvers.registry import (
    Admission,
    ApproverRegistry,
    Cutoff,
    RegistryRefusedError,
)
from ori.state._core import StoreCore
from ori.utils.strict_json import unique_members
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

#: Replies kept per open proposal; a relay past it is refused unrecorded.
LAN_REPLIES_PER_PROPOSAL: Final = 16
_KEY_PREFIX: Final = "lan:"


@dataclass(frozen=True)
class SurfacedLanReply:
    """A recorded reply that passed every pre-admission step on consumption."""

    key: str
    answer: str  # "yes" or "no"
    app_spki_b64: str
    received_at_ms: int


@dataclass(frozen=True)
class ProjectedProposal:
    """An open proposal as the LAN relay shows it (gateway-api/v2 `lan_proposal`)."""

    proposal_id: str
    action: str
    zone_id: str
    authority_snapshot_digest: str
    created_at_ms: int
    expires_at_ms: int


def _snapshot_digest(authority_json: object) -> str:
    """The digest of a proposal's recorded authority snapshot bytes."""
    return "sha256:" + hashlib.sha256(str(authority_json).encode("utf-8")).hexdigest()


def open_proposal(
    conn: sqlite3.Connection, proposal_id: str, epoch: str
) -> OpenProposal | None:
    """The proposal still open under *proposal_id* in identity *epoch*, as
    step 10 reads it."""
    row = conn.execute(
        "SELECT authority_json, cutoff_credential_sequence FROM tier_c_proposals"
        " WHERE proposal_id = ? AND decision_state = 'proposed'"
        " AND cutoff_identity_epoch = ?",
        (proposal_id, epoch),
    ).fetchone()
    if row is None or row[1] is None:
        return None
    return OpenProposal(_snapshot_digest(row[0]), int(row[1]))


def _decide(
    conn: sqlite3.Connection, registry: ApproverRegistry, reply: Any, spki: str
) -> ReplyVerdict:
    # Read at step 10 only, so an unavailable registry is refused at step 5.
    state = RegistryReplyState(
        registry,
        conn,
        lambda pid: open_proposal(conn, pid, registry.current_epoch(conn)),
    )
    return pre_admit(reply, spki, LAN_REPLY_POLICY, state)


def lan_admission(
    conn: sqlite3.Connection,
    registry: ApproverRegistry,
    proposal: sqlite3.Row,
    key: str,
    answer: Literal["yes", "no"],
) -> Admission:
    """The credential a surfaced LAN reply giving *answer* admits under,
    decided again here; a recorded reply giving the other answer is refused.

    Runs inside the admission transaction: the twelve steps, then the
    registry's own admission check against the proposal's cutoff. Raises
    `RegistryRefusedError` with the refusal reason otherwise.
    """
    stored = _stored(conn, key)
    if stored is None:
        raise RegistryRefusedError("credential_unavailable")
    reply, spki = stored
    verdict = _decide(conn, registry, reply, spki)
    if not verdict.passed:
        raise RegistryRefusedError(verdict.result)
    wanted = "eligible" if answer == "yes" else "refusal"
    if verdict.result != wanted or reply.get("proposal_id") != str(
        proposal["proposal_id"]
    ):
        raise RegistryRefusedError("proposal_mismatch")
    assert verdict.credential is not None
    return registry.admission(
        conn,
        Cutoff(
            int(proposal["cutoff_credential_sequence"]),
            str(proposal["cutoff_identity_epoch"]),
        ),
        channel=LAN_CHANNEL,
        presented=verdict.credential.credential_id,
        authenticated=True,
    )


def _stored(conn: sqlite3.Connection, key: str) -> tuple[dict[str, Any], str] | None:
    number = key[len(_KEY_PREFIX) :]
    if not key.startswith(_KEY_PREFIX) or not (number.isascii() and number.isdigit()):
        return None
    row = conn.execute(
        "SELECT reply_json, app_spki_b64 FROM lan_tier_c_replies WHERE id = ?",
        (int(number),),
    ).fetchone()
    if row is None:
        return None
    return json.loads(row[0], object_pairs_hook=unique_members()), str(row[1])


class LanReplyStore(StoreCore):
    """Record, deduplicate and consume relayed LAN replies."""

    async def record_lan_reply(
        self, reply: Any, app_spki_b64: str, registry: ApproverRegistry
    ) -> str:
        """Record a relayed reply once: `recorded`, `duplicate` (the same
        bytes again), `nonce_conflict`, `not_open`, `full`, or `refused` when
        pre-admission refuses it now; `malformed` when it names no proposal or
        nonce to key it by."""
        return await self._run_write(
            self._record_lan_reply_sync, reply, app_spki_b64, registry
        )

    def _record_lan_reply_sync(
        self, reply: Any, app_spki_b64: str, registry: ApproverRegistry
    ) -> str:
        assert self._conn is not None
        conn = self._conn
        if not isinstance(reply, dict):
            return "malformed"
        proposal_id = reply.get("proposal_id")
        nonce = reply.get("client_nonce")
        if not all(isinstance(v, str) for v in (proposal_id, nonce, app_spki_b64)):
            return "malformed"
        try:
            body = canonical(reply).decode("utf-8")
        except (TypeError, ValueError):
            return "malformed"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM lan_tier_c_replies WHERE proposal_id NOT IN"
                " (SELECT proposal_id FROM tier_c_proposals"
                "  WHERE decision_state = 'proposed')"
            )
            held = conn.execute(
                "SELECT reply_sha256 FROM lan_tier_c_replies"
                " WHERE proposal_id = ? AND app_spki_b64 = ? AND client_nonce = ?",
                (proposal_id, app_spki_b64, nonce),
            ).fetchone()
            if held is not None:
                result = "duplicate" if held[0] == digest else "nonce_conflict"
            elif (
                conn.execute(
                    "SELECT 1 FROM tier_c_proposals"
                    " WHERE proposal_id = ? AND decision_state = 'proposed'",
                    (proposal_id,),
                ).fetchone()
                is None
            ):
                result = "not_open"
            elif not _decide(conn, registry, reply, app_spki_b64).passed:
                result = "refused"
            elif (
                conn.execute(
                    "SELECT count(*) FROM lan_tier_c_replies WHERE proposal_id = ?",
                    (proposal_id,),
                ).fetchone()[0]
                >= LAN_REPLIES_PER_PROPOSAL
            ):
                result = "full"
            else:
                conn.execute(
                    "INSERT INTO lan_tier_c_replies (proposal_id, app_spki_b64,"
                    " client_nonce, reply_json, reply_sha256, received_at_ms)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (proposal_id, app_spki_b64, nonce, body, digest, now_ms()),
                )
                result = "recorded"
            conn.commit()
            return result
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    async def consume_lan_reply(
        self, proposal_id: str, registry: ApproverRegistry | None
    ) -> SurfacedLanReply | None:
        """The earliest recorded reply for *proposal_id* that passes every
        pre-admission step, consumed; each refused one is consumed and logged
        on the way. None when there is none, or without a registry."""
        if registry is None:
            return None
        return await self._run_write(
            self._consume_lan_reply_sync, proposal_id, registry
        )

    def _consume_lan_reply_sync(
        self, proposal_id: str, registry: ApproverRegistry
    ) -> SurfacedLanReply | None:
        assert self._conn is not None
        conn = self._conn
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT id, reply_json, app_spki_b64, received_at_ms"
                " FROM lan_tier_c_replies"
                " WHERE proposal_id = ? AND consumed_at_ms IS NULL ORDER BY id",
                (proposal_id,),
            ).fetchall()
            surfaced = None
            for row_id, body, spki, received in rows:
                conn.execute(
                    "UPDATE lan_tier_c_replies SET consumed_at_ms = ? WHERE id = ?",
                    (now_ms(), row_id),
                )
                reply = json.loads(body, object_pairs_hook=unique_members())
                verdict = _decide(conn, registry, reply, str(spki))
                if not verdict.passed:
                    logger.warning(
                        "[tier-c] LAN reply %s for proposal %s refused at %s: %s",
                        row_id,
                        proposal_id,
                        verdict.check,
                        verdict.result,
                    )
                    continue
                surfaced = SurfacedLanReply(
                    f"{_KEY_PREFIX}{row_id}",
                    "yes" if verdict.result == "eligible" else "no",
                    str(spki),
                    int(received),
                )
                break
            conn.commit()
            return surfaced
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    async def lan_projection(
        self, registry: ApproverRegistry, at_ms: int
    ) -> list[ProjectedProposal]:
        """Every proposal a LAN app may answer at *at_ms*: open in the current
        identity epoch and not yet expired. Raises `RegistryRefusedError` when
        the registry is unavailable, and then nothing is projected."""
        return await self._run_read(self._lan_projection_sync, registry, at_ms)

    def _lan_projection_sync(
        self, conn: sqlite3.Connection, registry: ApproverRegistry, at_ms: int
    ) -> list[ProjectedProposal]:
        epoch = registry.current_epoch(conn)
        rows = conn.execute(
            "SELECT proposal_id, action, zone_id, authority_json, created_at_ms,"
            " expires_at_ms FROM tier_c_proposals"
            " WHERE decision_state = 'proposed' AND cutoff_identity_epoch = ?"
            " AND expires_at_ms > ? ORDER BY created_at_ms, proposal_id",
            (epoch, at_ms),
        ).fetchall()
        return [
            ProjectedProposal(
                str(pid),
                str(action),
                str(zone or ""),
                _snapshot_digest(authority),
                int(created),
                int(expires),
            )
            for pid, action, zone, authority, created, expires in rows
        ]

    async def lan_disclosure(
        self,
        registry: ApproverRegistry,
        *,
        site_id: str,
        spki_hex: str,
        proposal_ids: list[str],
        at_ms: int,
    ) -> tuple[list[str], str | None]:
        """gateway-api/v2 *LAN Tier C Reply Relay* disclosure: the requested
        proposals the key may see, and the identity epoch when any.

        An ID is allowed only for an active `lan_ed25519` credential whose SPKI
        digest is *spki_hex*, in a registry bound to this device and the
        verified site *site_id*, enrolled within the proposal's cutoff, while
        the proposal is open in the current epoch and unexpired. Raises
        `RegistryRefusedError` when the registry is unavailable.
        """
        return await self._run_read(
            self._lan_disclosure_sync, registry, site_id, spki_hex, proposal_ids, at_ms
        )

    def _lan_disclosure_sync(
        self,
        conn: sqlite3.Connection,
        registry: ApproverRegistry,
        site_id: str,
        spki_hex: str,
        proposal_ids: list[str],
        at_ms: int,
    ) -> tuple[list[str], str | None]:
        if site_id != registry.context.verified_site_id:
            return [], None
        # One snapshot for the whole decision, so no allow rests on a key and
        # a proposal read at different instants.
        began = not conn.in_transaction
        if began:
            conn.execute("BEGIN")
        try:
            return self._disclosed(conn, registry, spki_hex, proposal_ids, at_ms)
        finally:
            if began:
                conn.rollback()

    @staticmethod
    def _disclosed(
        conn: sqlite3.Connection,
        registry: ApproverRegistry,
        spki_hex: str,
        proposal_ids: list[str],
        at_ms: int,
    ) -> tuple[list[str], str | None]:
        epoch = registry.current_epoch(conn)
        sequence = next(
            (
                int(credential["sequence"])
                for credential in registry.active_lan_credentials(conn)
                if (raw := lan_key(credential["value"])) is not None
                and spki_sha256(raw) == spki_hex
            ),
            None,
        )
        if sequence is None or not proposal_ids:
            return [], None
        marks = ",".join("?" * len(proposal_ids))
        rows = conn.execute(
            "SELECT proposal_id FROM tier_c_proposals"
            " WHERE decision_state = 'proposed' AND cutoff_identity_epoch = ?"
            " AND expires_at_ms > ? AND cutoff_credential_sequence >= ?"
            f" AND proposal_id IN ({marks})",
            (epoch, at_ms, sequence, *proposal_ids),
        ).fetchall()
        allowed = sorted(str(row[0]) for row in rows)
        return allowed, (epoch if allowed else None)
