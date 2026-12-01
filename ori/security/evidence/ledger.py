# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The runtime's delivery ledger, per `ori-specs/evidence-exchange/v2`.

A chain row is evidence. Getting it to the off-device authority is a separate
problem with separate failure modes, and this is where that problem lives: what
was sealed, in what order, what the gateway says it holds, what the authority
says it accepted, and what failed locally.

The runtime does not implement an authoritative store. Cross-device ordering,
receipt issuance and gap analysis belong to the authority. What the device owns
is its own outbound sequence and an honest record of what it could not do.

Two distinctions carry most of the weight here.

**Custody is not delivery.** A gateway acknowledging custody has said it holds
the bytes durably. Only a receipt signed by the authority says the evidence
arrived. They are separate columns because conflating them would let a stalled
gateway look like successful delivery — and the gateway is the party whose
stalling the evidence exists to detect.

**A gap is something this device observed.** The runtime can record that it
failed to seal or failed to send. It cannot record that something was deleted
in transit, because it cannot see that, and a row implying otherwise would be
fabricating evidence of tampering. Completeness rests on the authority
comparing what it received against the checkpoints this device signs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ori.security.evidence._ledger_schema import CUSTODY_FINAL_TRIGGER, SCHEMA
from ori.security.evidence.canonical import canonical_json
from ori.security.evidence.chain import ENVELOPE_FIELDS, SCHEMA_VERSION
from ori.security.evidence.custody_keys import is_well_formed_key_id
from ori.security.evidence.device_key import EvidenceDeviceKey
from ori.security.evidence.disposition import DispositionValue, VerifiedDisposition
from ori.security.evidence.ingest import REJECT_REASONS
from ori.security.evidence.registration import reoffer_due
from ori.security.evidence.store import EvidenceConnection, EvidenceStoreFaultError

ENVELOPE_VERSION = 1
ENVELOPE_DOMAIN = b"ori.evidence_delivery_envelope.v1\x00"
CHECKPOINT_VERSION = 1
CHECKPOINT_DOMAIN = b"ori.evidence_checkpoint.v1\x00"
DEFAULT_CHECKPOINT_INTERVAL_S = 900.0

# Delivery state is two independent facts, not one progression. A row can hold
# custody without a receipt, and — after a gateway restart replays it — a
# receipt without recorded custody.
CUSTODY_NONE = "none"
CUSTODY_HELD = "held"
RECEIPT_NONE = "none"
RECEIPT_ACCEPTED = "accepted"
_RECEIPT_STATES = frozenset({RECEIPT_NONE, RECEIPT_ACCEPTED})
_CUSTODY_STATES = frozenset({CUSTODY_NONE, CUSTODY_HELD})

# What this device can honestly say went wrong about *delivery*.
#
# Failing before an envelope is sealed is deliberately not here. It allocates
# no sequence and produces no envelope, so there is nothing that could be
# missing in transit — the contract calls that an evidence/v3 attestation gap,
# recorded against the action row, and duplicating it here would report one
# failure as two in different registers.

logger = logging.getLogger(__name__)

FAILURE_SEND = "send_failed"
FAILURE_REASONS = frozenset(
    {
        "unreachable",
        "timeout",
        "refused",
        "queue_full",
        "auth_failed",
        "malformed_response",
        "internal_error",
    }
)
# What a courier's acknowledgement can say about an envelope this device sealed.
COURIER_ANSWERS = frozenset({"queued", "queue_full", "refused"})

# The largest integer every JSON reader holds exactly; a courier's signed time
# far in the past is still an age, never an unrepresentable one.
_MAX_AGE_MS = 2**53 - 1

_PUBKEY_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_JSON_INTEGER_MAX = 2**53 - 1
_SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


#: The column the outbox gains for a withdrawn registration copy, which the
#: registration schema cannot declare because the table predates it.
OUTBOX_WITHDRAWAL_COLUMN = "withdrawn_at_ms"

#: Rows the refusal history keeps; older rows are dropped by trigger.
INGEST_REFUSAL_RETENTION = 200

#: Closed outbox vocabulary; the delivery envelope has its own table.
OUTBOX_CHECKPOINT = "checkpoint"
OUTBOX_ANCHOR_REGISTRATION = "anchor_registration"
OUTBOX_ARTIFACT_TYPES = frozenset({OUTBOX_CHECKPOINT, OUTBOX_ANCHOR_REGISTRATION})
RETIRE_QUEUED = "queued"
RETIRE_REFUSED = "refused"

#: Where a faulted copy is held, and why it cannot be carried.
FAULT_HOLDER_OUTBOX = "outbox"
FAULT_HOLDER_OBLIGATION = "obligation"
FAULT_HOLDER_ENVELOPE = "envelope"
FAULT_UNREADABLE = "unreadable"
FAULT_DIGEST_MISMATCH = "digest_mismatch"

OBLIGATION_OPEN = "open"
OBLIGATION_CONFIRMED = "confirmed"
OBLIGATION_SUPERSEDED = "superseded"
OBLIGATION_CLOSED = "closed"
#: The stop each disposition value writes, by scope.
_STOP_SCOPES = {
    "epoch": "epoch_reprovisioning_required",
    "identity": "identity_replacement_required",
}
_OBLIGATION_STATES = frozenset(
    {OBLIGATION_OPEN, OBLIGATION_CONFIRMED, OBLIGATION_SUPERSEDED, OBLIGATION_CLOSED}
)

#: What applying a verified disposition did: applied, or a byte-identical
#: repetition of one already applied, which adds no state.
DISPOSITION_APPLIED = "applied"
DISPOSITION_REPEATED = "repeated"

# The chain row's immutable columns, exactly as evidence/v3 defines them.
# These are what travel, and therefore what "the same evidence" means.
CARRIED_CHAIN_COLUMNS = (
    "seq",
    "event_id",
    "event_type",
    "device_id",
    "emitted_at_ms",
    "payload_json",
    "canonical_json",
    "event_hash",
    "prev_event_hash",
    "signature",
    "created_at_ms",
)

SEALED_COLUMNS = (
    "local_seq",
    "event_id",
    "chain_seq",
    "device_id",
    "anchor_epoch_id",
    "key_id",
    "envelope_json",
    "envelope_digest",
    "chain_row_digest",
    "sealed_at_ms",
)


SIGNATURE_PREFIX = "ed25519:"
_SIGNATURE_BYTES = 64


def _decode_wire_signature(wire: str) -> bytes:
    """Decode `ed25519:<standard base64>`, refusing anything else.

    Verification proves a signature is mathematically valid over some bytes. It
    says nothing about whether the artifact follows the wire contract, and the
    two are easy to conflate: an earlier version split on the prefix and took
    the last part, which returns the whole string unchanged when the prefix is
    absent — so a prefixless signature verified and was accepted. A receiver
    parsing strictly would then reject an artifact this device considered good.

    Strict Base64 for the same reason: permissive decoding accepts whitespace
    and alternative alphabets, so two implementations disagree on whether the
    same artifact is well-formed.
    """
    if not wire.startswith(SIGNATURE_PREFIX):
        raise DeliveryLedgerError(
            f"a signature must carry exactly one {SIGNATURE_PREFIX!r} prefix"
        )
    body = wire[len(SIGNATURE_PREFIX) :]
    if SIGNATURE_PREFIX in body:
        raise DeliveryLedgerError("a signature must carry exactly one prefix")
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception as exc:
        raise DeliveryLedgerError("a signature must be standard Base64") from exc
    if len(raw) != _SIGNATURE_BYTES:
        raise DeliveryLedgerError(
            f"an Ed25519 signature is {_SIGNATURE_BYTES} bytes, not {len(raw)}"
        )
    return raw


class DeliveryLedgerError(RuntimeError):
    """The ledger could not seal, record, or be trusted."""


class DispositionRefusedError(DeliveryLedgerError):
    """A verified disposition this ledger will not apply; `reason` says why."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class RestatementConflictError(DeliveryLedgerError):
    """A verified artifact restates a final record and disagrees with it."""


class NeverHandedOffError(DeliveryLedgerError):
    """Custody claimed for an envelope this runtime never recorded handing off."""


class UnsealedRegistrationError(DeliveryLedgerError):
    """A confirmation names no registration this device sealed."""


def is_store_fault(exc: BaseException) -> bool:
    """Whether *exc* is an operational failure of the store, per evidence-exchange/v3.

    A constraint refusing a write is a receiver defect, never a store fault, and
    neither is misuse of the connection.
    """
    if isinstance(exc, EvidenceStoreFaultError):
        return True
    if isinstance(
        exc,
        (
            sqlite3.IntegrityError,
            sqlite3.ProgrammingError,
            sqlite3.InterfaceError,
            sqlite3.NotSupportedError,
        ),
    ):
        return False
    return isinstance(exc, (sqlite3.DatabaseError, OSError))


def _stored_int(value: object, what: str) -> int:
    """An integer the store holds, or a store fault when it holds anything else."""
    if type(value) is not int:
        raise EvidenceStoreFaultError(f"the stored {what} is not an integer")
    return value


def _retained_refusal(row: sqlite3.Row) -> sqlite3.Row:
    """A retained refusal row, or a store fault when its reason is outside the
    receiver rejection vocabulary: no release writes one, so every reader of
    the refusal ledger goes through here."""
    if _stored_text(row["reason"], "refusal reason") not in REJECT_REASONS:
        raise EvidenceStoreFaultError(
            "a retained refusal names no receiver rejection reason"
        )
    return row


def _stored_time(value: object, what: str) -> int:
    """A time the store holds, inside the contract's integer zone."""
    stored = _stored_int(value, what)
    if not -_JSON_INTEGER_MAX <= stored <= _JSON_INTEGER_MAX:
        raise EvidenceStoreFaultError(f"the stored {what} is outside the integer zone")
    return stored


def _stored_authority_key(value: object, what: str) -> str:
    """An authority `key_id` the store holds: `sha256:` and 64 lowercase hex."""
    key_id = _stored_text(value, what)
    if not _SHA256_RE.fullmatch(key_id):
        raise EvidenceStoreFaultError(f"the stored {what} is not an authority key id")
    return key_id


def _stored_custody_key(value: object) -> str:
    key_id = _stored_text(value, "custody key")
    if not is_well_formed_key_id(key_id):
        raise EvidenceStoreFaultError("the stored custody key is not a custody key id")
    return key_id


def _stored_state(value: object, allowed: frozenset[str], what: str) -> str:
    state = _stored_text(value, what)
    if state not in allowed:
        raise EvidenceStoreFaultError(f"the stored {what} is outside its vocabulary")
    return state


def _held_delivery(row: sqlite3.Row) -> tuple[str, str]:
    """A sealed row's custody and receipt states, each held to its companions.

    A state inside its vocabulary that its own fields contradict is damage:
    read as "not held" it would let a restatement write over the first record.
    """
    custody = _stored_state(row["custody_state"], _CUSTODY_STATES, "custody state")
    custody_fields = (
        row["custody_at_ms"],
        row["custody_key_id"],
        row["custody_recorded_at_ms"],
    )
    if custody == CUSTODY_HELD:
        _stored_time(row["custody_at_ms"], "custody time")
        _stored_custody_key(row["custody_key_id"])
        if row["custody_recorded_at_ms"] is not None:
            _stored_time(row["custody_recorded_at_ms"], "custody record time")
    elif any(field is not None for field in custody_fields):
        raise EvidenceStoreFaultError("custody recorded as none carries a custody")
    receipt = _stored_state(row["receipt_state"], _RECEIPT_STATES, "receipt state")
    if receipt == RECEIPT_ACCEPTED:
        _stored_time(row["receipt_at_ms"], "receipt time")
        _stored_authority_key(row["receipt_key_id"], "receipt key")
    elif row["receipt_at_ms"] is not None or row["receipt_key_id"] is not None:
        raise EvidenceStoreFaultError("a receipt recorded as none carries a receipt")
    return custody, receipt


def _sealed_digests(row: sqlite3.Row) -> tuple[str, str]:
    """A sealed row's envelope and chain row digests, each held to its bytes.

    The envelope digest is the SHA-256 of the stored envelope, and a stored
    envelope that is JSON names its chain row digest, so a damaged column is
    caught against bytes the device signed rather than trusted.
    """
    envelope = _stored_text(row["envelope_json"], "envelope")
    envelope_digest = _stored_text(row["envelope_digest"], "envelope digest")
    chain_row_digest = _stored_text(row["chain_row_digest"], "chain row digest")
    if not _SHA256_RE.fullmatch(envelope_digest):
        raise EvidenceStoreFaultError("a sealed envelope digest is unreadable")
    if "sha256:" + hashlib.sha256(envelope.encode("utf-8")).hexdigest() != (
        envelope_digest
    ):
        raise EvidenceStoreFaultError(
            "a sealed envelope digest disagrees with its bytes"
        )
    try:
        sealed = json.loads(envelope)
    except ValueError:
        sealed = None
    if isinstance(sealed, dict) and sealed.get("chain_row_digest") != chain_row_digest:
        raise EvidenceStoreFaultError("a chain row digest disagrees with its envelope")
    if isinstance(sealed, dict) and any(
        name in row.keys() and sealed.get(name) != row[name]
        for name in ("device_id", "anchor_epoch_id", "local_seq")
    ):
        raise EvidenceStoreFaultError("a sealed row disagrees with its envelope")
    return envelope_digest, chain_row_digest


def _stored_named(value: object, what: str) -> str:
    """Non-empty text: every artifact this device seals names its device and
    epoch, so an empty one is damage, never "names none"."""
    named = _stored_text(value, what)
    if not named:
        raise EvidenceStoreFaultError(f"the stored {what} is empty")
    return named


def _stored_text(value: object, what: str) -> str:
    """Text the store holds, or a store fault when it holds anything else."""
    if type(value) is not str:
        raise EvidenceStoreFaultError(f"the stored {what} is not text")
    return value


def _reoffer_due_row(row: sqlite3.Row, at_ms: int) -> bool:
    """Whether an obligation's next re-offer is due.

    The delay runs from the previous attempted offer of these bytes: the last
    re-offer when there has been one, otherwise the courier copy's last
    handoff attempt. Sealing time is never the anchor. A row with no attempt
    recorded, or whose schedule cannot be computed, is due rather than an
    error in the drain.
    """
    try:
        last = row["last_offer_ms"]
        if last is None:
            last = row["copy_attempt_ms"]
        if last is None:
            return True
        return reoffer_due(int(row["offers"]), int(last), at_ms=at_ms)
    except (TypeError, ValueError, OverflowError):
        return True


def copy_fault(wire: bytes, digest: str) -> str | None:
    """Why a retained copy's bytes cannot be carried as sealed, or None."""
    try:
        wire.decode("utf-8")
    except UnicodeDecodeError:
        return FAULT_UNREADABLE
    if "sha256:" + hashlib.sha256(wire).hexdigest() != digest:
        return FAULT_DIGEST_MISMATCH
    return None


def _copy(row: sqlite3.Row, name: str) -> dict[str, Any]:
    """One retained copy, its text columns read as bytes so none can fail the read.

    `<name>_bytes` is exactly what is stored; `<name>_json` is its text, or
    None when it is not UTF-8; the digest is decoded leniently, so a damaged
    one reads as a digest that matches nothing.
    """
    out = dict(row)
    wire = bytes(out.pop(f"{name}_bytes"))
    out[f"{name}_bytes"] = wire
    try:
        out[f"{name}_json"] = wire.decode("utf-8")
    except UnicodeDecodeError:
        out[f"{name}_json"] = None
    digest_field = "envelope_digest" if name == "envelope" else "artifact_digest"
    out[digest_field] = bytes(out.pop("digest_bytes")).decode("utf-8", "replace")
    return out


# What may be handed to the courier, per route. Each listing selects by its
# fragment and each handoff record updates only where it still holds, in one
# statement, so a row a disposition, fault, retirement or custody has removed
# since it was read is never recorded as handed off, and the publisher sends
# only what was recorded. Named parameters: `:device`, `:open`, `:unheld`.
_COPY_CARRIABLE = """
    b.retired_at_ms IS NULL AND b.withdrawn_at_ms IS NULL
    AND NOT EXISTS (
        SELECT 1 FROM evidence_artifact_fault AS f
         WHERE f.holder = 'outbox' AND f.holder_id = b.id
    )
    AND NOT COALESCE(
        CASE WHEN json_valid(b.artifact_json)
             THEN json_type(b.artifact_json, '$.device_id') = 'text'
              AND json_extract(b.artifact_json, '$.device_id') <> :device
        END, 0)
    AND NOT EXISTS (
        SELECT 1 FROM evidence_offer_stop AS s
         WHERE s.device_id = CASE WHEN json_valid(b.artifact_json)
               THEN json_extract(b.artifact_json, '$.device_id') END
           AND (s.scope = 'identity'
                OR s.anchor_epoch_id = CASE
                   WHEN json_valid(b.artifact_json)
                   THEN json_extract(b.artifact_json, '$.anchor_epoch_id')
                   END)
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_registration_obligation AS o
         WHERE o.artifact_digest = b.artifact_digest
           AND o.suspended_at_ms IS NOT NULL
    )
"""
_OBLIGATION_OFFERABLE = """
    o.state = :open
    AND o.device_id = :device
    AND o.suspended_at_ms IS NULL
    AND NOT EXISTS (
        SELECT 1 FROM evidence_artifact_fault AS f
         WHERE f.holder = 'obligation' AND f.holder_id = o.id
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_outbox AS b
         WHERE b.artifact_digest = o.artifact_digest
           AND b.retired_at_ms IS NULL
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_offer_stop AS s
         WHERE s.device_id = o.device_id
           AND (s.scope = 'identity' OR s.anchor_epoch_id = o.anchor_epoch_id)
    )
"""
_ENVELOPE_CARRIABLE = """
    l.custody_state = :unheld
    AND NOT EXISTS (
        SELECT 1 FROM evidence_artifact_fault AS f
         WHERE f.holder = 'envelope' AND f.holder_id = l.local_seq
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_offer_stop AS s
         WHERE s.device_id = l.device_id
           AND (s.scope = 'identity' OR s.anchor_epoch_id = l.anchor_epoch_id)
    )
"""


class EvidenceDeliveryLedger:
    """Seals chain rows into signed envelopes and tracks what became of them."""

    def __init__(
        self,
        db_path: str | Path,
        device_key: EvidenceDeviceKey,
        device_id: str,
        *,
        anchor_epoch_id: str,
        key_id: str,
    ) -> None:
        if not device_id:
            raise DeliveryLedgerError("a ledger must be bound to a device identity")
        if not anchor_epoch_id or not key_id:
            raise DeliveryLedgerError(
                "an envelope names the epoch and key that signed it; both are required"
            )
        self._key = device_key
        self._device_id = str(device_id)
        self._anchor_epoch_id = str(anchor_epoch_id)
        self._key_id = str(key_id)
        self._db_path = str(db_path)
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        # SQLite's default busy timeout is zero: a concurrent writer gets
        # "database is locked" at once rather than waiting. Every write here is
        # short and bounded, so the store waits, and evidence does not fail
        # because two things happened at once.
        self._store = EvidenceConnection(self._db_path)
        try:
            self._connection.executescript(SCHEMA)
            self._add_outbox_withdrawal_column()
            self._add_courier_answer_column()
        except BaseException:
            # A ledger that failed to open holds no connection, and no lock.
            self._store.close()
            raise
        self._boot_id: int | None = None

    def _add_courier_answer_column(self) -> None:
        """`courier_answer` and its ordering time, on a ledger created before them.

        The courier's standing answer used to share `last_failure` with the
        transport outcome; a row the previous release left there is carried
        over so a refusal episode in progress is not reopened by the upgrade.
        That release never records `queued`, so a rollback cannot end an
        episode; the carry-over preserves what it did record and nothing more.
        An added column carries no CHECK, so stored answers are validated here
        and on every write instead.
        """
        columns = {
            str(row["name"])
            for row in self._connection.execute(
                "PRAGMA table_info(evidence_delivery_ledger)"
            )
        }
        if "courier_answer" not in columns:
            self._connection.execute(
                "ALTER TABLE evidence_delivery_ledger ADD COLUMN courier_answer TEXT"
            )
        if "courier_answer_at_ms" not in columns:
            self._connection.execute(
                "ALTER TABLE evidence_delivery_ledger"
                " ADD COLUMN courier_answer_at_ms INTEGER"
            )
        # Custody recorded by an earlier release has no runtime time; its age
        # is then the courier's account alone.
        if "custody_recorded_at_ms" not in columns:
            self._connection.execute(
                "ALTER TABLE evidence_delivery_ledger"
                " ADD COLUMN custody_recorded_at_ms INTEGER"
            )
        # A ledger created before the column holds the trigger without it. One
        # transaction, so no write ever meets the table with no trigger at all;
        # a failure closes the connection, which rolls the swap back.
        with self._store.transaction() as connection:
            connection.execute(
                "DROP TRIGGER IF EXISTS evidence_ledger_custody_is_final"
            )
            connection.execute(CUSTODY_FINAL_TRIGGER)
        # On every open, not only the first: a release rolled back to records
        # the courier's answer in last_failure, and a roll-forward must carry
        # it over or the episode it opened is reopened by the next refusal.
        # The answer and its ordering time move in one statement, and the time
        # never goes back: the carried answer is later than the one standing,
        # so a delayed acknowledgement signed between them must not displace it.
        self._connection.execute(
            """
            UPDATE evidence_delivery_ledger
               SET courier_answer = last_failure,
                   last_failure = NULL,
                   courier_answer_at_ms = CASE
                       WHEN courier_answer_at_ms IS NULL THEN last_attempt_ms
                       WHEN last_attempt_ms IS NULL THEN courier_answer_at_ms
                       ELSE MAX(courier_answer_at_ms, last_attempt_ms)
                   END
             WHERE last_failure IN ('refused', 'queue_full')
            """
        )
        placeholders = ", ".join("?" for _ in COURIER_ANSWERS)
        row = self._connection.execute(
            "SELECT COUNT(*) FROM evidence_delivery_ledger"
            " WHERE courier_answer IS NOT NULL"
            f" AND courier_answer NOT IN ({placeholders})",
            tuple(sorted(COURIER_ANSWERS)),
        ).fetchone()
        self._courier_answer_faults = int(row[0])
        if self._courier_answer_faults:
            logger.critical(
                "[evidence] %d delivery ledger row(s) hold a courier answer this "
                "release does not recognise; their acknowledgements are refused "
                "until the rows are repaired",
                self._courier_answer_faults,
            )

    def courier_answer_faults(self) -> int:
        """Rows found at open holding a courier answer outside the closed set."""
        return self._courier_answer_faults

    def _add_outbox_withdrawal_column(self) -> None:
        """`withdrawn_at_ms` on an outbox created before the column existed.

        Added rather than folded into the retirement outcome: the shipped
        table's CHECK admits only `queued` and `refused`, and a withdrawn
        courier copy was neither.
        """
        columns = {
            str(row["name"])
            for row in self._connection.execute("PRAGMA table_info(evidence_outbox)")
        }
        if "withdrawn_at_ms" not in columns:
            self._connection.execute(
                "ALTER TABLE evidence_outbox ADD COLUMN withdrawn_at_ms INTEGER"
            )
        self._connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS evidence_outbox_withdrawal_is_final
            BEFORE UPDATE ON evidence_outbox
            WHEN OLD.withdrawn_at_ms IS NOT NULL
             AND NEW.withdrawn_at_ms IS NOT OLD.withdrawn_at_ms
            BEGIN
                SELECT RAISE(ABORT, 'a withdrawn courier copy cannot be restored');
            END
            """
        )
        # Every drain reads the few copies still waiting from an outbox that
        # only grows; retired rows are the bulk and are never read again.
        self._connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_evidence_outbox_waiting
                ON evidence_outbox (id)
             WHERE retired_at_ms IS NULL AND withdrawn_at_ms IS NULL
            """
        )

    @property
    def boot_id(self) -> int:
        """The boot this ledger is signing checkpoints under.

        Allocated on first use rather than at open. Only checkpoints carry a
        boot id, so opening a ledger to read it — a diagnostic tool, an
        operator inspecting delivery state — must not consume one: the counter
        means "this device restarted", and a read is not a restart. Allocating
        at open also made construction a write, which turned every reader into
        a writer contending for the same lock.
        """
        if self._boot_id is None:
            self._boot_id = self._allocate_boot_id()
        return self._boot_id

    def _allocate_boot_id(self) -> int:
        """Claim the next boot, durably, before anything is signed under it.

        Claimed once per ledger instance and then held: several checkpoints
        within one run are one boot, and re-allocating per checkpoint would
        make an ordinary interval look like a restart.
        """
        with self._store.transaction() as connection:
            row = connection.execute(
                "SELECT boot_id FROM evidence_boot_counter WHERE id = 1"
            ).fetchone()
            if row is None:
                boot_id = 1
                connection.execute(
                    "INSERT INTO evidence_boot_counter (id, boot_id) VALUES (1, ?)",
                    (boot_id,),
                )
            else:
                boot_id = int(row["boot_id"]) + 1
                connection.execute(
                    "UPDATE evidence_boot_counter SET boot_id = ? WHERE id = 1",
                    (boot_id,),
                )
        return boot_id

    def checkpoint(self, *, issued_at_ms: int) -> dict[str, Any]:
        """A device-signed assertion of the highest `local_seq` sealed.

        This is what turns unexplained silence into a missed obligation, so it
        is signed by the device key and never carried on the runtime-gateway
        HMAC envelope. The gateway holds that shared secret, which would make
        an HMAC-authenticated checkpoint forgeable by exactly the party the
        checkpoint exists to constrain: a stalling gateway could manufacture
        checkpoints proving nothing was missing.

        `issued_at_ms` is signed diagnostic evidence of what the device
        believed the time was. It is never the input to any deadline — the
        authority measures against its own clock, because deriving the deadline
        from a device-supplied timestamp would hand the schedule to the party
        being measured.
        """
        checkpoint: dict[str, Any] = {
            "v": CHECKPOINT_VERSION,
            "device_id": self._device_id,
            "high_water_seq": self.high_water_seq(),
            "anchor_epoch_id": self._anchor_epoch_id,
            "boot_id": self.boot_id,
            "key_id": self._key_id,
            "issued_at_ms": int(issued_at_ms),
        }
        import base64

        signature = self._key.sign(CHECKPOINT_DOMAIN + canonical_json(checkpoint))
        checkpoint["signature"] = "ed25519:" + base64.b64encode(signature).decode(
            "ascii"
        )
        return checkpoint

    def issue_checkpoint(self, *, issued_at_ms: int) -> sqlite3.Row:
        """Sign a checkpoint and retain it for the courier, durably.

        Signing without retaining would produce an obligation the authority
        never hears of, and a shutdown checkpoint that is signed and dropped
        makes an orderly stop indistinguishable from a crash.
        """
        checkpoint = self.checkpoint(issued_at_ms=issued_at_ms)
        return self.queue_artifact(
            OUTBOX_CHECKPOINT, canonical_json(checkpoint), created_at_ms=issued_at_ms
        )

    # -- outbox ----------------------------------------------------------

    def queue_artifact(
        self, artifact_type: str, wire: bytes, *, created_at_ms: int
    ) -> sqlite3.Row:
        """Retain one signed artifact's exact bytes for carriage. Idempotent."""
        if artifact_type not in OUTBOX_ARTIFACT_TYPES:
            raise DeliveryLedgerError(
                f"{artifact_type!r} is not an artifact this outbox carries"
            )
        try:
            decoded = json.loads(wire)
        except ValueError as exc:
            raise DeliveryLedgerError("a queued artifact must be JSON") from exc
        if not isinstance(decoded, dict) or decoded.get("device_id") != self._device_id:
            raise DeliveryLedgerError(
                "a queued artifact must name the device this ledger is bound to"
            )
        digest = "sha256:" + hashlib.sha256(wire).hexdigest()
        self._connection.execute(
            """
            INSERT OR IGNORE INTO evidence_outbox (
                artifact_type, artifact_json, artifact_digest, created_at_ms
            ) VALUES (?, ?, ?, ?)
            """,
            (artifact_type, wire.decode("utf-8"), digest, int(created_at_ms)),
        )
        row = self.find_artifact(digest)
        if row is None:  # pragma: no cover - the insert committed
            raise DeliveryLedgerError("the queued artifact could not be read back")
        return row

    def find_artifact(self, artifact_digest: str) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_outbox WHERE artifact_digest = ?",
            (str(artifact_digest),),
        ).fetchone()
        return row

    def pending_artifacts(
        self,
        limit: int = 100,
        *,
        artifact_type: str | None = None,
        after_id: int = 0,
        only_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Queued artifacts no acknowledgement has retired, oldest first.

        Narrowed by type and by position in the SQL itself, so every row the
        limit admits is one the caller can carry; and by `only_id` to ask
        whether one copy is still carriable, under the same conditions.

        Text columns are read as bytes (`_copy`): a row whose bytes are not
        UTF-8 must not make this query fail. A copy with a recorded fault is
        not carried.

        A copy an evidence disposition has stopped is not carried: a
        checkpoint or registration whose epoch, or whose identity, is under an
        offer stop, and a registration a `retained_pending` suspended. Nor is
        a copy sealed under another device identity, which the courier can
        only refuse. The outbox holds only those two types, so a delivery
        envelope's handoff is unaffected by any stop.

        A copy is another identity's only when its bytes are a JSON object
        naming a text `device_id` other than this one. Anything else -- bytes
        that are not JSON, a non-object, a missing or non-text `device_id` --
        is carried, so the courier's refusal can retire it, and bytes that are
        not JSON are never read as JSON here: one such row must not make this
        query, and with it the route, fail.
        """
        rows = self._connection.execute(
            f"""
                SELECT b.id, b.artifact_type, b.created_at_ms, b.attempts,
                       b.last_attempt_ms,
                       CAST(b.artifact_json AS BLOB) AS artifact_bytes,
                       CAST(b.artifact_digest AS BLOB) AS digest_bytes
                  FROM evidence_outbox AS b
                 WHERE {_COPY_CARRIABLE}
                   AND b.id > :after
                   AND (:only IS NULL OR b.id = :only)
                   AND (:type IS NULL OR b.artifact_type = :type)
                 ORDER BY b.id
                 LIMIT :limit
                """,
            {
                "device": self._device_id,
                "after": int(after_id),
                "only": only_id,
                "type": artifact_type,
                "limit": int(limit),
            },
        )
        return [_copy(row, "artifact") for row in rows]

    def foreign_identity_pending_count(self) -> int:
        """Unretired copies sealed under another device identity, never carried."""
        row = self._connection.execute(
            """
            SELECT COUNT(*) AS n FROM evidence_outbox
             WHERE retired_at_ms IS NULL AND withdrawn_at_ms IS NULL
               AND COALESCE(
                   CASE WHEN json_valid(artifact_json)
                        THEN json_type(artifact_json, '$.device_id') = 'text'
                         AND json_extract(artifact_json, '$.device_id') <> ?
                   END, 0)
            """,
            (self._device_id,),
        ).fetchone()
        return int(row["n"])

    def record_artifact_fault(
        self, holder: str, holder_id: int, *, reason: str, at_ms: int
    ) -> None:
        """Take a copy that cannot be carried as sealed off the route, once."""
        self._connection.execute(
            """
            INSERT OR IGNORE INTO evidence_artifact_fault (
                holder, holder_id, reason, observed_at_ms
            ) VALUES (?, ?, ?, ?)
            """,
            (str(holder), int(holder_id), str(reason), int(at_ms)),
        )

    def note_artifact_attempt(self, artifact_digest: str, *, at_ms: int) -> bool:
        """Record a handoff attempt; False when the copy is no longer carriable.

        Carriable as `pending_artifacts` lists it, checked in the same
        statement, so every recorded attempt was recorded before any stop
        covering the copy, and a courier acknowledgement can answer only such
        a handoff. Bytes already on their way when a stop lands still reach
        the courier.
        """
        cursor = self._connection.execute(
            f"""
            UPDATE evidence_outbox AS b
               SET attempts = attempts + 1, last_attempt_ms = :at
             WHERE b.artifact_digest = :digest AND {_COPY_CARRIABLE}
            """,
            {
                "at": int(at_ms),
                "digest": str(artifact_digest),
                "device": self._device_id,
            },
        )
        return cursor.rowcount > 0

    def retire_artifact(
        self, artifact_digest: str, *, outcome: str, at_ms: int
    ) -> bool:
        """Release an artifact the courier's queue now owns, or has refused.

        Returns False when nothing was retired: an unknown digest, or one
        already retired, which is what a re-delivered acknowledgement produces.
        """
        if outcome not in (RETIRE_QUEUED, RETIRE_REFUSED):
            raise DeliveryLedgerError(f"{outcome!r} is not a retirement outcome")
        cursor = self._connection.execute(
            """
            UPDATE evidence_outbox
               SET retired_at_ms = ?, retire_outcome = ?
             WHERE artifact_digest = ? AND retired_at_ms IS NULL
            """,
            (int(at_ms), outcome, str(artifact_digest)),
        )
        return cursor.rowcount == 1

    # -- registration obligation -----------------------------------------

    def open_registration_obligation(self, anchor_epoch_id: str) -> sqlite3.Row | None:
        """The open confirmation obligation for *anchor_epoch_id*, if any."""
        row: sqlite3.Row | None = self._connection.execute(
            """
            SELECT * FROM evidence_registration_obligation
             WHERE anchor_epoch_id = ? AND state = ?
            """,
            (str(anchor_epoch_id), OBLIGATION_OPEN),
        ).fetchone()
        return row

    def current_registration_obligation(
        self, anchor_epoch_id: str
    ) -> sqlite3.Row | None:
        """The latest attempt for *anchor_epoch_id* that a replacement has not superseded."""
        row: sqlite3.Row | None = self._connection.execute(
            """
            SELECT * FROM evidence_registration_obligation
             WHERE anchor_epoch_id = ? AND state <> ?
             ORDER BY id DESC
             LIMIT 1
            """,
            (str(anchor_epoch_id), OBLIGATION_SUPERSEDED),
        ).fetchone()
        return row

    def offers_stopped(self, anchor_epoch_id: str) -> bool:
        """Whether a disposition stopped this identity's, or this epoch's, offers."""
        row = self._connection.execute(
            """
            SELECT 1 FROM evidence_offer_stop
             WHERE device_id = ?
               AND (scope = 'identity' OR anchor_epoch_id = ?)
             LIMIT 1
            """,
            (self._device_id, str(anchor_epoch_id)),
        ).fetchone()
        return row is not None

    def offer_stop_scope(self, anchor_epoch_id: str) -> str | None:
        """`identity` or `epoch` when a stop covers this epoch; identity wins."""
        if self._identity_stopped():
            return "identity"
        row = self._connection.execute(
            """
            SELECT 1 FROM evidence_offer_stop
             WHERE device_id = ? AND scope = 'epoch' AND anchor_epoch_id = ?
             LIMIT 1
            """,
            (self._device_id, str(anchor_epoch_id)),
        ).fetchone()
        return "epoch" if row is not None else None

    def registration_confirmed(self, anchor_epoch_id: str, pubkey_hex: str) -> bool:
        """Whether a verified confirmation of a registration sealed here is held."""
        row = self._connection.execute(
            """
            SELECT 1 FROM evidence_registration_confirmation
             WHERE anchor_epoch_id = ? AND device_id = ? AND pubkey_hex = ?
            """,
            (str(anchor_epoch_id), self._device_id, str(pubkey_hex).lower()),
        ).fetchone()
        return row is not None

    def registration_sealed(self, anchor_epoch_id: str, pubkey_hex: str) -> bool:
        """Whether this device sealed a registration for this epoch and key."""
        row = self._connection.execute(
            """
            SELECT 1 FROM evidence_registration_obligation
             WHERE anchor_epoch_id = ? AND device_id = ? AND pubkey_hex = ?
             LIMIT 1
            """,
            (str(anchor_epoch_id), self._device_id, str(pubkey_hex).lower()),
        ).fetchone()
        return row is not None

    def _require_intact_obligations(self) -> None:
        """Every registration obligation, held to the sealed bytes it carries.

        Read before a decision that rests on whether a registration was
        sealed, or on an obligation's state: a damaged epoch, device or key
        column matches nothing, and answering "never sealed" for it would
        retire a valid confirmation. Obligations are few, one per attempt.
        """
        rows = self._connection.execute(
            "SELECT * FROM evidence_registration_obligation"
        ).fetchall()
        for row in rows:
            state = _stored_state(row["state"], _OBLIGATION_STATES, "obligation state")
            if (state == OBLIGATION_OPEN) != (row["closed_at_ms"] is None):
                raise EvidenceStoreFaultError(
                    "an obligation's closing disagrees with it"
                )
            if row["closed_at_ms"] is not None:
                _stored_time(row["closed_at_ms"], "obligation closing time")
            if row["suspended_at_ms"] is not None:
                _stored_time(row["suspended_at_ms"], "obligation suspension time")
            if (state == OBLIGATION_CLOSED) != (row["closed_reason"] is not None):
                raise EvidenceStoreFaultError(
                    "an obligation's reason disagrees with it"
                )
            wire = _stored_text(row["artifact_json"], "sealed registration")
            digest = _stored_text(row["artifact_digest"], "registration digest")
            if "sha256:" + hashlib.sha256(wire.encode("utf-8")).hexdigest() != digest:
                raise EvidenceStoreFaultError(
                    "a sealed registration disagrees with its digest"
                )
            try:
                sealed = json.loads(wire)
            except ValueError as exc:
                raise EvidenceStoreFaultError(
                    "a sealed registration cannot be read"
                ) from exc
            if (
                not isinstance(sealed, dict)
                or sealed.get("anchor_epoch_id") != row["anchor_epoch_id"]
                or sealed.get("device_id") != row["device_id"]
                or str(sealed.get("pubkey_hex", "")).lower() != row["pubkey_hex"]
                or sealed.get("commissioning_digest") != row["commissioning_reference"]
                or not _PUBKEY_HEX_RE.fullmatch(
                    _stored_text(row["pubkey_hex"], "registration key")
                )
            ):
                raise EvidenceStoreFaultError(
                    "an obligation's columns disagree with its sealed registration"
                )

    def record_current_anchor(self, *, posture: str, recorded_at_ms: int) -> None:
        """Record the anchor this ledger seals under, for a local tool to bind to.

        In the same transaction, the active-epoch projection follows the
        sealing epoch to its held confirmation record (evidence-exchange/v3,
        The projection follows the sealing epoch). An epoch with no record
        leaves the projection as it is.
        """
        with self._application():
            self._record_current_anchor(posture, recorded_at_ms)
            self._project_held_confirmation()

    def _record_current_anchor(self, posture: str, recorded_at_ms: int) -> None:
        self._connection.execute(
            """
            INSERT INTO evidence_current_anchor (
                id, device_id, anchor_epoch_id, key_id, pubkey_hex, posture,
                recorded_at_ms
            ) VALUES (1, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                device_id       = excluded.device_id,
                anchor_epoch_id = excluded.anchor_epoch_id,
                key_id          = excluded.key_id,
                pubkey_hex      = excluded.pubkey_hex,
                posture         = excluded.posture,
                recorded_at_ms  = excluded.recorded_at_ms
            """,
            (
                self._device_id,
                self._anchor_epoch_id,
                self._key_id,
                self._key.public_key_hex,
                str(posture),
                int(recorded_at_ms),
            ),
        )

    def _project_held_confirmation(self) -> None:
        """Rewrite the projection from the sealing epoch's confirmation record."""
        epoch = self._anchor_epoch_id
        held = self._connection.execute(
            "SELECT device_id, pubkey_hex, actor, confirmed_at_ms, key_id"
            " FROM evidence_registration_confirmation WHERE anchor_epoch_id = ?",
            (epoch,),
        ).fetchone()
        if held is None:
            return
        # Held to what its apply checked: this device, a registration sealed
        # under that key, well-formed members. Anything else is damage.
        pubkey = _stored_text(held["pubkey_hex"], "confirmation key")
        if _stored_text(
            held["device_id"], "confirmation device"
        ) != self._device_id or not self.registration_sealed(epoch, pubkey):
            raise EvidenceStoreFaultError(
                "a recorded confirmation names another device or key"
            )
        self._apply_verified_epoch(
            self._device_id,
            anchor_epoch_id=epoch,
            pubkey_hex=pubkey,
            actor=_stored_text(held["actor"], "confirmation actor"),
            confirmed_at_ms=_stored_time(held["confirmed_at_ms"], "confirmation time"),
            key_id=_stored_authority_key(held["key_id"], "confirmation key"),
        )

    def seal_registration(
        self, registration: dict[str, Any], *, sealed_at_ms: int
    ) -> sqlite3.Row:
        """Retain a signed registration as its obligation and its courier copy.

        One transaction, so the obligation never exists without the handoff
        copy or the reverse. An open obligation for the same epoch under a
        different reference is superseded in the same transaction: the
        replacement reference is what the operator recorded with ``--force``.
        """
        if registration.get("device_id") != self._device_id:
            raise DeliveryLedgerError(
                "a registration must name the device this ledger is bound to"
            )
        wire = canonical_json(registration)
        digest = "sha256:" + hashlib.sha256(wire).hexdigest()
        epoch = str(registration["anchor_epoch_id"])
        reference = str(registration["commissioning_digest"])
        with self._store.transaction():
            current = self.open_registration_obligation(epoch)
            if current is not None and str(current["commissioning_reference"]) == (
                reference
            ):
                return current
            if current is not None:
                self._connection.execute(
                    """
                    UPDATE evidence_registration_obligation
                       SET state = ?, closed_at_ms = ?
                     WHERE id = ?
                    """,
                    (OBLIGATION_SUPERSEDED, int(sealed_at_ms), int(current["id"])),
                )
                # The superseded registration's courier copy is withdrawn with
                # it: carrying bytes the operator replaced would ask the
                # authority to retain the reference they corrected.
                self._connection.execute(
                    """
                    UPDATE evidence_outbox
                       SET withdrawn_at_ms = ?
                     WHERE artifact_digest = ?
                       AND retired_at_ms IS NULL
                       AND withdrawn_at_ms IS NULL
                    """,
                    (int(sealed_at_ms), str(current["artifact_digest"])),
                )
            self._connection.execute(
                """
                INSERT INTO evidence_registration_obligation (
                    device_id, anchor_epoch_id, pubkey_hex, commissioning_reference,
                    artifact_json, artifact_digest, sealed_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._device_id,
                    epoch,
                    str(registration["pubkey_hex"]).lower(),
                    reference,
                    wire.decode("utf-8"),
                    digest,
                    int(sealed_at_ms),
                ),
            )
            self._connection.execute(
                """
                INSERT OR IGNORE INTO evidence_outbox (
                    artifact_type, artifact_json, artifact_digest, created_at_ms
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    OUTBOX_ANCHOR_REGISTRATION,
                    wire.decode("utf-8"),
                    digest,
                    int(sealed_at_ms),
                ),
            )
        sealed = self.open_registration_obligation(epoch)
        if sealed is None:  # pragma: no cover - the insert committed
            raise DeliveryLedgerError("the sealed registration could not be read back")
        return sealed

    def registration_reoffers_due(
        self, *, at_ms: int, limit: int = 100, only_id: int | None = None
    ) -> list[dict[str, Any]]:
        """Open obligations whose courier copy is retired and whose delay has run.

        While the handoff copy is still pending the outbox carries it on its
        own schedule; offering the obligation as well would carry it twice.
        Each epoch's obligation is independent: one left open under an earlier
        epoch is re-offered under the same rules until it resolves, because
        evidence sealed under that epoch is accepted only once it is confirmed.

        Whether the delay has run is computed here, not in SQL, so candidates
        are read page by page until `limit` due ones are found: a page of
        obligations not yet due must not hide one that is. `only_id` asks
        whether one obligation is still due to be offered.
        """
        due: list[dict[str, Any]] = []
        after_id = 0
        while len(due) < limit:
            rows = self._connection.execute(
                f"""
                SELECT o.id, o.device_id, o.anchor_epoch_id, o.sealed_at_ms,
                       o.offers, o.last_offer_ms,
                       (SELECT MAX(b.last_attempt_ms) FROM evidence_outbox AS b
                         WHERE b.artifact_digest = o.artifact_digest)
                         AS copy_attempt_ms,
                       CAST(o.artifact_json AS BLOB) AS artifact_bytes,
                       CAST(o.artifact_digest AS BLOB) AS digest_bytes
                  FROM evidence_registration_obligation AS o
                 WHERE {_OBLIGATION_OFFERABLE}
                   AND o.id > :after
                   AND (:only IS NULL OR o.id = :only)
                 ORDER BY o.id
                 LIMIT :limit
                """,
                {
                    "open": OBLIGATION_OPEN,
                    "device": self._device_id,
                    "after": after_id,
                    "only": only_id,
                    "limit": int(limit),
                },
            ).fetchall()
            if not rows:
                break
            after_id = int(rows[-1]["id"])
            due.extend(
                _copy(row, "artifact") for row in rows if _reoffer_due_row(row, at_ms)
            )
        return due[:limit]

    def _apply_verified_disposition(
        self, disposition: VerifiedDisposition, *, at_ms: int
    ) -> str:
        """The checks local state decides, and the effect, in one transaction.

        Not a public boundary: it trusts the signature it is told was checked.
        It checks everything local state can decide -- the device, that the
        triggering digest names an artifact this device sealed for delivery
        under the epoch the disposition names, and whether the effect is
        already in force -- and raises `DispositionRefusedError` otherwise,
        changing nothing.
        """
        with self._application():
            return self._apply_disposition_in_transaction(disposition, at_ms)

    def _apply_disposition_in_transaction(
        self, disposition: VerifiedDisposition, at_ms: int
    ) -> str:
        applied = self._connection.execute(
            "SELECT 1 FROM evidence_disposition WHERE digest = ?",
            (str(disposition.digest),),
        ).fetchone()
        if applied is not None:
            return DISPOSITION_REPEATED
        if disposition.device_id != self._device_id:
            raise DispositionRefusedError(
                "binding_mismatch", "the disposition names another device"
            )
        self._require_intact_obligations()
        self._require_intact_stops()
        sealed = self.sealed_artifact(disposition.triggering_digest)
        if sealed is None:
            raise DispositionRefusedError(
                "binding_mismatch",
                "the disposition names an artifact this device did not seal",
            )
        artifact_type, artifact_epoch, artifact_device = sealed
        if artifact_device != self._device_id:
            raise DispositionRefusedError(
                "binding_mismatch",
                "the disposition names an artifact another device identity sealed",
            )
        if disposition.anchor_epoch_id not in ("", artifact_epoch):
            raise DispositionRefusedError(
                "binding_mismatch",
                "the disposition names an epoch its artifact does not",
            )
        value = disposition.value
        registration = artifact_type == OUTBOX_ANCHOR_REGISTRATION
        if value is DispositionValue.RETAINED_PENDING and not registration:
            raise DispositionRefusedError(
                "binding_mismatch", "retained_pending names no anchor registration"
            )

        row: sqlite3.Row | None = None
        if registration and value in (
            DispositionValue.RETAINED_PENDING,
            DispositionValue.ARTIFACT_TERMINAL,
        ):
            row = self._connection.execute(
                "SELECT * FROM evidence_registration_obligation WHERE artifact_digest = ?",
                (str(disposition.triggering_digest),),
            ).fetchone()
            if (
                row is None
                or _stored_state(row["state"], _OBLIGATION_STATES, "obligation state")
                != OBLIGATION_OPEN
            ):
                raise DispositionRefusedError(
                    "superseded", "that registration is already confirmed or closed"
                )
        if value is DispositionValue.EPOCH_REPROVISIONING_REQUIRED and (
            self.offers_stopped(artifact_epoch)
        ):
            raise DispositionRefusedError(
                "superseded", "offers under that epoch are already stopped"
            )
        if value is DispositionValue.IDENTITY_REPLACEMENT_REQUIRED and (
            self._identity_stopped()
        ):
            raise DispositionRefusedError(
                "superseded", "offers for this identity are already stopped"
            )

        if value is DispositionValue.RETAINED_PENDING:
            assert row is not None
            if row["suspended_at_ms"] is None:
                self._connection.execute(
                    "UPDATE evidence_registration_obligation"
                    " SET suspended_at_ms = ? WHERE id = ?",
                    (int(at_ms), int(row["id"])),
                )
        elif value is DispositionValue.ARTIFACT_TERMINAL and row is not None:
            self._connection.execute(
                """
                UPDATE evidence_registration_obligation
                   SET state = ?, closed_at_ms = ?, closed_reason = ?
                 WHERE id = ?
                """,
                (OBLIGATION_CLOSED, int(at_ms), value.value, int(row["id"])),
            )
            self._connection.execute(
                """
                UPDATE evidence_outbox
                   SET withdrawn_at_ms = ?
                 WHERE artifact_digest = ?
                   AND retired_at_ms IS NULL
                   AND withdrawn_at_ms IS NULL
                """,
                (int(at_ms), str(disposition.triggering_digest)),
            )
        elif value in (
            DispositionValue.EPOCH_REPROVISIONING_REQUIRED,
            DispositionValue.IDENTITY_REPLACEMENT_REQUIRED,
        ):
            identity = value is DispositionValue.IDENTITY_REPLACEMENT_REQUIRED
            self._connection.execute(
                """
                INSERT INTO evidence_offer_stop (
                    scope, device_id, anchor_epoch_id, disposition,
                    artifact_digest, stopped_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "identity" if identity else "epoch",
                    self._device_id,
                    None if identity else artifact_epoch,
                    value.value,
                    str(disposition.triggering_digest),
                    int(at_ms),
                ),
            )
        self._connection.execute(
            """
            INSERT INTO evidence_disposition (
                digest, triggering_digest, artifact_type, device_id,
                anchor_epoch_id, scope, disposition, decided_at_ms, key_id,
                observed_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(disposition.digest),
                str(disposition.triggering_digest),
                artifact_type,
                self._device_id,
                artifact_epoch,
                disposition.scope.value,
                value.value,
                int(disposition.decided_at_ms),
                str(disposition.key_id),
                int(at_ms),
            ),
        )
        return DISPOSITION_APPLIED

    def sealed_artifact(self, digest: str) -> tuple[str, str, str] | None:
        """The type, epoch and device of an artifact sealed for delivery here.

        Answered from the tables that hold every sealed artifact for the life
        of the identity, none of which permits deletion: registrations and
        checkpoints in the outbox, envelopes in the delivery ledger. The device
        is the one the artifact names, which is not necessarily this ledger's:
        the same files can outlive a change of device identity.
        """
        row = self._connection.execute(
            "SELECT artifact_type, artifact_json FROM evidence_outbox"
            " WHERE artifact_digest = ?",
            (str(digest),),
        ).fetchone()
        if row is not None:
            # A sealed copy that cannot be read is the store failing, and an
            # answer of "never sealed" would retire a valid disposition.
            try:
                artifact = json.loads(_stored_text(row["artifact_json"], "artifact"))
            except ValueError as exc:
                raise EvidenceStoreFaultError(
                    "a sealed artifact's stored bytes cannot be read"
                ) from exc
            if not isinstance(artifact, dict):
                raise EvidenceStoreFaultError(
                    "a sealed artifact's stored bytes are not an object"
                )
            # A registration's courier copy always has its obligation beside
            # it, and a checkpoint never does: a type that disagrees is damage.
            artifact_type = _stored_state(
                row["artifact_type"], OUTBOX_ARTIFACT_TYPES, "artifact type"
            )
            obligation = self._connection.execute(
                "SELECT 1 FROM evidence_registration_obligation"
                " WHERE artifact_digest = ?",
                (str(digest),),
            ).fetchone()
            if (artifact_type == OUTBOX_ANCHOR_REGISTRATION) != (
                obligation is not None
            ):
                raise EvidenceStoreFaultError(
                    "a sealed artifact's type disagrees with its obligation"
                )
            # Every artifact this device seals names its device and epoch, so
            # one that does not is damaged, never another identity's.
            return (
                _stored_state(
                    row["artifact_type"], OUTBOX_ARTIFACT_TYPES, "artifact type"
                ),
                _stored_named(artifact.get("anchor_epoch_id"), "artifact epoch"),
                _stored_named(artifact.get("device_id"), "artifact device"),
            )
        envelope = self._connection.execute(
            "SELECT local_seq, device_id, anchor_epoch_id, envelope_json,"
            " envelope_digest, chain_row_digest"
            " FROM evidence_delivery_ledger WHERE envelope_digest = ?",
            (str(digest),),
        ).fetchone()
        if envelope is not None:
            _sealed_digests(envelope)
            return (
                "delivery_envelope",
                _stored_named(envelope["anchor_epoch_id"], "envelope epoch"),
                _stored_named(envelope["device_id"], "envelope device"),
            )
        return None

    def _require_intact_stops(self) -> None:
        """Each stop's scope, epoch and disposition agree, as only a disposition
        writes them; a stop that disagrees is damage, never a stop in force."""
        for row in self._connection.execute("SELECT * FROM evidence_offer_stop"):
            scope = _stored_state(row["scope"], frozenset(_STOP_SCOPES), "stop scope")
            if (scope == "epoch") != (row["anchor_epoch_id"] is not None) or (
                _stored_text(row["disposition"], "stop disposition")
                != _STOP_SCOPES[scope]
            ):
                raise EvidenceStoreFaultError("a stop disagrees with itself")
            if scope == "epoch":
                _stored_named(row["anchor_epoch_id"], "stop epoch")

    def _identity_stopped(self) -> bool:
        row = self._connection.execute(
            "SELECT 1 FROM evidence_offer_stop"
            " WHERE device_id = ? AND scope = 'identity' LIMIT 1",
            (self._device_id,),
        ).fetchone()
        return row is not None

    def last_disposition(self) -> sqlite3.Row | None:
        """The most recently applied disposition, if any."""
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT disposition, scope, observed_at_ms FROM evidence_disposition"
            " ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        return row

    def note_registration_offer(self, artifact_digest: str, *, at_ms: int) -> bool:
        """Record one re-offer of an open obligation's sealed bytes.

        False when none is recorded: the obligation is no longer offerable as
        `registration_reoffers_due` selects it, checked in the same statement.
        """
        cursor = self._connection.execute(
            f"""
            UPDATE evidence_registration_obligation AS o
               SET offers = offers + 1, last_offer_ms = :at
             WHERE o.artifact_digest = :digest AND {_OBLIGATION_OFFERABLE}
            """,
            {
                "at": int(at_ms),
                "digest": str(artifact_digest),
                "open": OBLIGATION_OPEN,
                "device": self._device_id,
            },
        )
        return cursor.rowcount > 0

    # -- ingest refusals -------------------------------------------------

    def record_ingest_refusal(
        self, *, artifact_type: str, reason: str, detail: str, observed_at_ms: int
    ) -> None:
        """Retain one refused authority artifact for the operator's diagnosis."""
        self._connection.execute(
            """
            INSERT INTO evidence_ingest_refusals
                (artifact_type, reason, detail, observed_at_ms)
            VALUES (?, ?, ?, ?)
            """,
            (str(artifact_type), str(reason), str(detail)[:256], int(observed_at_ms)),
        )

    def ingest_refusals(
        self, limit: int = INGEST_REFUSAL_RETENTION
    ) -> list[sqlite3.Row]:
        """Retained refusals, oldest first, each holding a vocabulary reason."""
        return [
            _retained_refusal(row)
            for row in self._connection.execute(
                "SELECT * FROM evidence_ingest_refusals ORDER BY id LIMIT ?",
                (int(limit),),
            )
        ]

    def ingest_refusal_summary(self) -> tuple[int, sqlite3.Row | None]:
        """How many refusals are retained, and the most recent one."""
        count = int(
            self._connection.execute(
                "SELECT COUNT(*) AS n FROM evidence_ingest_refusals"
            ).fetchone()["n"]
        )
        last: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_ingest_refusals ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return count, None if last is None else _retained_refusal(last)

    def close(self) -> None:
        self._store.close()

    @property
    def _connection(self) -> sqlite3.Connection:
        """The store's live connection, reopened when a failure discarded it."""
        return self._store.connection

    @_connection.setter
    def _connection(self, connection: sqlite3.Connection) -> None:
        self._store.connection = connection

    @contextmanager
    def _application(self) -> Iterator[None]:
        """One transaction for every read and write applying one artifact.

        Anything raised inside it, or by its commit, rolls every write back,
        so an artifact is applied whole or not at all.
        """
        with self._store.transaction():
            yield

    # -- sealing ---------------------------------------------------------

    def seal(
        self, chain_row: sqlite3.Row | dict[str, Any], *, sealed_at_ms: int
    ) -> sqlite3.Row:
        """Wrap one chain row in a signed delivery envelope. Idempotent.

        Allocation and signing happen in one transaction, and they have to:
        the envelope carries `local_seq`, so it cannot be signed before that
        number exists, and the number cannot be allocated and then abandoned
        without leaving a hole in a sequence the contract requires to be
        gapless by construction.
        """
        row = dict(chain_row)
        event_id = str(row.get("event_id", ""))
        if not event_id:
            raise DeliveryLedgerError(
                "a chain row without an event_id cannot be sealed"
            )
        if str(row.get("device_id")) != self._device_id:
            raise DeliveryLedgerError(
                "this ledger is bound to a different device than the row it was given"
            )

        # Validated before the idempotency lookup, not after. A row that does
        # not verify must never reach the ledger at all, and a lookup that
        # short-circuits on identity alone would let an unverified row past
        # whenever its identity happened to match one already sealed.
        self._verify_chain_row(row)
        carried = {name: row[name] for name in CARRIED_CHAIN_COLUMNS}

        existing = self.find(event_id)
        if existing is not None:
            return self._reconcile_reseal(existing, carried)

        with self._store.transaction(
            on_begin_failure=lambda: DeliveryLedgerError("could not begin a seal")
        ):
            # Re-checked inside the transaction: another writer may have sealed
            # this event between the lookup above and the lock.
            raced = self.find(event_id)
            if raced is None:
                local_seq = self._next_local_seq()
                envelope = self._build_envelope(row, local_seq, sealed_at_ms)
                wire = canonical_json(envelope)
                self._connection.execute(
                    """
                    INSERT INTO evidence_delivery_ledger (
                        local_seq, event_id, chain_seq, device_id, anchor_epoch_id,
                        key_id, envelope_json, envelope_digest, chain_row_digest,
                        sealed_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        local_seq,
                        event_id,
                        int(row["seq"]),
                        self._device_id,
                        self._anchor_epoch_id,
                        self._key_id,
                        wire.decode("utf-8"),
                        "sha256:" + hashlib.sha256(wire).hexdigest(),
                        envelope["chain_row_digest"],
                        int(sealed_at_ms),
                    ),
                )
        if raced is not None:
            return self._reconcile_reseal(raced, carried)
        sealed = self.find(event_id)
        if sealed is None:  # pragma: no cover - the insert committed
            raise DeliveryLedgerError("the sealed envelope could not be read back")
        return sealed

    def _verify_chain_row(self, row: dict[str, Any]) -> None:
        """Prove the row is this device's, well-formed, and self-consistent.

        The envelope binds delivery framing to evidence, so a row that does not
        verify is not evidence and must not be wrapped as though it were. Every
        check here is one a receiver performs, and failing them locally is
        cheaper than discovering it after the bytes have left.
        """
        missing = [name for name in CARRIED_CHAIN_COLUMNS if name not in row]
        if missing:
            raise DeliveryLedgerError(f"the chain row is missing columns {missing}")

        signed = str(row["canonical_json"]).encode("utf-8")
        try:
            envelope = json.loads(signed)
        except ValueError as exc:
            raise DeliveryLedgerError(
                "the chain row's signed bytes are not JSON"
            ) from exc
        if not isinstance(envelope, dict) or set(envelope) != set(ENVELOPE_FIELDS):
            raise DeliveryLedgerError(
                "the chain row's signed envelope does not carry exactly the "
                "fields evidence/v3 defines"
            )
        if envelope.get("schema_version") != SCHEMA_VERSION:
            raise DeliveryLedgerError(
                f"the chain row declares {envelope.get('schema_version')!r}, "
                f"not {SCHEMA_VERSION}"
            )
        # Parsing proves the bytes are JSON. It does not prove they are *the*
        # canonical form, and the contract is about exact bytes: an indented or
        # unsorted encoding of the same object signs and verifies perfectly
        # while being a different artifact from the one a receiver reproduces.
        # Re-canonicalising and comparing is also what rejects duplicate keys
        # and out-of-zone numbers, since the canonicaliser refuses both.
        try:
            recanonicalised = canonical_json(envelope)
        except Exception as exc:
            raise DeliveryLedgerError(
                "the chain row's signed bytes are not canonicalisable"
            ) from exc
        if recanonicalised != signed:
            raise DeliveryLedgerError(
                "the chain row's signed bytes are not in canonical form; the "
                "same object encoded differently is a different artifact"
            )

        # The outer columns are what a reader queries; the envelope is what was
        # signed. A row whose columns describe a different event than its bytes
        # is what the chain contract's row-consistency rules exist to catch.
        for field, column in (
            ("sequence_num", "seq"),
            ("prev_event_hash", "prev_event_hash"),
            ("event_id", "event_id"),
            ("event_type", "event_type"),
            ("device_id", "device_id"),
            ("emitted_at_ms", "emitted_at_ms"),
        ):
            if envelope.get(field) != row[column]:
                raise DeliveryLedgerError(
                    f"the chain row's {column} disagrees with its signed envelope"
                )
        try:
            stored_payload = json.loads(str(row["payload_json"]))
        except ValueError as exc:
            raise DeliveryLedgerError(
                "the chain row's payload_json is not JSON"
            ) from exc
        if stored_payload != envelope.get("payload"):
            raise DeliveryLedgerError(
                "the chain row's payload_json disagrees with its signed envelope"
            )
        if hashlib.sha256(signed).hexdigest() != str(row["event_hash"]):
            raise DeliveryLedgerError(
                "the chain row's event_hash disagrees with its bytes"
            )

        signature = _decode_wire_signature(str(row["signature"]))
        try:
            self._key.verify(signature, signed)
        except Exception as exc:
            raise DeliveryLedgerError(
                "the chain row's signature does not verify under this device's key"
            ) from exc

    @staticmethod
    def _reconcile_reseal(
        existing: sqlite3.Row, carried: dict[str, Any]
    ) -> sqlite3.Row:
        """Return the sealed envelope only when the request means the same row.

        Idempotency is "same identity and same content". Returning the stored
        envelope for a different row would tell the caller its evidence is
        queued for delivery when something else is — the same defect the chain
        producer had, one layer up. The digest covers the signed bytes, so it
        is the whole of what "the same row" means.
        """
        stored = json.loads(str(existing["envelope_json"]))["chain_row"]
        differing = sorted(
            name for name in CARRIED_CHAIN_COLUMNS if stored.get(name) != carried[name]
        )
        if not differing:
            return existing
        raise DeliveryLedgerError(
            f"event_id {existing['event_id']} is already sealed over a different "
            f"chain row ({', '.join(differing)}); the same identity must mean "
            "the same evidence"
        )

    def _next_local_seq(self) -> int:
        """Gapless by construction: the successor of the highest ever allocated.

        Read inside the sealing transaction. AUTOINCREMENT would also be
        monotonic, but reading it explicitly is what lets the envelope carry
        the number it is signed with.
        """
        row = self._connection.execute(
            "SELECT COALESCE(MAX(local_seq), 0) AS head FROM evidence_delivery_ledger"
        ).fetchone()
        return int(row["head"]) + 1

    def _build_envelope(
        self, row: dict[str, Any], local_seq: int, sealed_at_ms: int
    ) -> dict[str, Any]:
        canonical = str(row["canonical_json"])
        # Only the chain row's immutable columns travel. Export bookkeeping is
        # local and says nothing a receiver should act on.
        chain_row = {
            "canonical_json": canonical,
            "created_at_ms": int(row["created_at_ms"]),
            "device_id": str(row["device_id"]),
            "emitted_at_ms": int(row["emitted_at_ms"]),
            "event_hash": str(row["event_hash"]),
            "event_id": str(row["event_id"]),
            "event_type": str(row["event_type"]),
            "payload_json": str(row["payload_json"]),
            "prev_event_hash": str(row["prev_event_hash"]),
            "seq": int(row["seq"]),
            "signature": str(row["signature"]),
        }
        envelope: dict[str, Any] = {
            "v": ENVELOPE_VERSION,
            "device_id": self._device_id,
            "anchor_epoch_id": self._anchor_epoch_id,
            "key_id": self._key_id,
            "local_seq": local_seq,
            "chain_row": chain_row,
            "chain_row_digest": "sha256:"
            + hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            "sealed_at_ms": int(sealed_at_ms),
        }
        signature = self._key.sign(ENVELOPE_DOMAIN + canonical_json(envelope))
        import base64

        envelope["signature"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
        return envelope

    # -- delivery state --------------------------------------------------

    def _apply_verified_epoch(
        self,
        device_id: str,
        *,
        anchor_epoch_id: str,
        pubkey_hex: str,
        actor: str,
        confirmed_at_ms: int,
        key_id: str,
    ) -> None:
        """Persist an epoch confirmation whose signature and bindings are proven.

        Not a public boundary, for the same reason the delivery transitions are
        not: this method cannot check what it is told. A caller able to assert
        an active epoch without an authority signature could make firmware
        authority effective on its own say-so, which is the decision the epoch
        confirmation exists to take out of the device's hands.

        Written by the first confirmation of the epoch this ledger seals under,
        and from that epoch's held record when the ledger starts sealing under
        it; a restatement never moves it.
        """
        self._connection.execute(
            """
            INSERT INTO evidence_device_epochs (
                device_id, anchor_epoch_id, pubkey_hex, actor, confirmed_at_ms, key_id
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                anchor_epoch_id = excluded.anchor_epoch_id,
                pubkey_hex      = excluded.pubkey_hex,
                actor           = excluded.actor,
                confirmed_at_ms = excluded.confirmed_at_ms,
                key_id          = excluded.key_id
            """,
            (
                str(device_id),
                str(anchor_epoch_id),
                str(pubkey_hex),
                str(actor),
                int(confirmed_at_ms),
                str(key_id),
            ),
        )

    def _apply_verified_epoch_confirmation(
        self,
        device_id: str,
        *,
        anchor_epoch_id: str,
        pubkey_hex: str,
        actor: str,
        confirmed_at_ms: int,
        key_id: str,
        closed_at_ms: int,
    ) -> int:
        """Persist a verified confirmation and close the obligation it answers.

        Bound to a registration this device sealed for that epoch and key, and
        refused otherwise: a confirmation is an answer, and one naming nothing
        this device asked for answers nothing. The active epoch moves only
        when the confirmed epoch is the one this ledger seals under, so a late
        confirmation for an earlier epoch never rolls it back.

        One transaction: a confirmation recorded without closing its
        obligation would leave the device re-offering an applied registration,
        and an obligation closed without the confirmation would report
        `confirmed` with nothing held.

        A confirmation of an epoch already confirmed restates that record:
        when its `confirmed_at_ms`, `actor` and `key_id` agree it changes
        nothing, and otherwise it raises `RestatementConflictError` and changes
        nothing. Returns the obligations closed.
        """
        pubkey = str(pubkey_hex).lower()
        with self._application():
            self._require_intact_obligations()
            if str(device_id) != self._device_id or not self.registration_sealed(
                anchor_epoch_id, pubkey
            ):
                raise UnsealedRegistrationError(
                    "the confirmation names no registration this device sealed"
                )
            held = self._connection.execute(
                """
                SELECT device_id, pubkey_hex, actor, confirmed_at_ms, key_id,
                       applied_at_ms
                  FROM evidence_registration_confirmation
                 WHERE anchor_epoch_id = ?
                """,
                (str(anchor_epoch_id),),
            ).fetchone()
            if held is not None:
                # The record is of this device's registration for this epoch,
                # whose key the incoming confirmation was just bound to; any
                # other binding is damage, never a disagreement.
                if (
                    _stored_text(held["device_id"], "confirmation device")
                    != self._device_id
                    or _stored_text(held["pubkey_hex"], "confirmation key") != pubkey
                ):
                    raise EvidenceStoreFaultError(
                        "a recorded confirmation names another device or key"
                    )
                _stored_time(held["applied_at_ms"], "confirmation applied time")
                if (
                    _stored_time(held["confirmed_at_ms"], "confirmation time"),
                    _stored_text(held["actor"], "confirmation actor"),
                    _stored_authority_key(held["key_id"], "confirmation key"),
                ) != (int(confirmed_at_ms), str(actor), str(key_id)):
                    raise RestatementConflictError(
                        "the confirmation disagrees with the one recorded for its epoch"
                    )
                return 0
            # No record of a confirmation, yet the obligation it closes reads
            # confirmed: only the record's own insert confirms an obligation,
            # so the record was damaged and a fresh one would overwrite it.
            # The projection is not consulted: releases before the obligation
            # wrote it with no record, and that state is legitimate.
            confirmed = self._connection.execute(
                """
                SELECT 1 FROM evidence_registration_obligation
                 WHERE anchor_epoch_id = ? AND pubkey_hex = ? AND state = ?
                """,
                (str(anchor_epoch_id), pubkey, OBLIGATION_CONFIRMED),
            ).fetchone()
            if confirmed is not None:
                raise EvidenceStoreFaultError(
                    "an epoch is confirmed with no confirmation record"
                )
            self._connection.execute(
                """
                INSERT INTO evidence_registration_confirmation (
                    anchor_epoch_id, device_id, pubkey_hex, actor,
                    confirmed_at_ms, key_id, applied_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(anchor_epoch_id),
                    self._device_id,
                    pubkey,
                    str(actor),
                    int(confirmed_at_ms),
                    str(key_id),
                    int(closed_at_ms),
                ),
            )
            if str(anchor_epoch_id) == self._anchor_epoch_id:
                self._apply_verified_epoch(
                    device_id,
                    anchor_epoch_id=anchor_epoch_id,
                    pubkey_hex=pubkey,
                    actor=actor,
                    confirmed_at_ms=confirmed_at_ms,
                    key_id=key_id,
                )
            cursor = self._connection.execute(
                """
                UPDATE evidence_registration_obligation
                   SET state = ?, closed_at_ms = ?
                 WHERE anchor_epoch_id = ? AND pubkey_hex = ? AND state = ?
                """,
                (
                    OBLIGATION_CONFIRMED,
                    int(closed_at_ms),
                    str(anchor_epoch_id),
                    pubkey,
                    OBLIGATION_OPEN,
                ),
            )
            return int(cursor.rowcount)

    def active_anchor_epoch_id(self, device_id: str) -> str | None:
        """The epoch the authority last confirmed for this device, if any.

        The read the confirmation coordinator performs. `None` means no
        confirmation has been proven — which keeps the obligation pending
        rather than granting authority by default.
        """
        row = self._connection.execute(
            "SELECT anchor_epoch_id FROM evidence_device_epochs WHERE device_id = ?",
            (str(device_id),),
        ).fetchone()
        return str(row["anchor_epoch_id"]) if row is not None else None

    def confirmed_epoch(self, device_id: str) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_device_epochs WHERE device_id = ?",
            (str(device_id),),
        ).fetchone()
        return row

    def chain_row_digests(self, from_seq: int, to_seq: int) -> dict[int, str]:
        """Each sealed envelope's `chain_row_digest`, as written at seal, for a range.

        What a receipt's range digest is taken over. The column is immutable
        once sealed, so this is the value the authority verified.
        """
        rows = self._connection.execute(
            "SELECT local_seq, device_id, anchor_epoch_id, envelope_json,"
            " envelope_digest, chain_row_digest"
            " FROM evidence_delivery_ledger WHERE local_seq BETWEEN ? AND ?",
            (int(from_seq), int(to_seq)),
        )
        self._require_gapless()
        digests: dict[int, str] = {}
        for r in rows:
            chain_row_digest = r["chain_row_digest"]
            if isinstance(chain_row_digest, str) and _SHA256_RE.fullmatch(
                chain_row_digest
            ):
                _sealed_digests(r)
            # An unreadable digest is passed on as read; the receipt verifier
            # reports it as unreadable, never as a mismatch.
            digests[int(r["local_seq"])] = str(chain_row_digest)
        return digests

    def _require_gapless(self) -> None:
        """`local_seq` runs 1..n with no gap, by construction; anything else is
        a damaged sequence, never a sequence this device did not seal."""
        row = self._connection.execute(
            "SELECT COUNT(*) AS n, MIN(local_seq) AS lo, MAX(local_seq) AS hi"
            " FROM evidence_delivery_ledger"
        ).fetchone()
        count = int(row["n"])
        if count and (row["lo"] != 1 or row["hi"] != count):
            raise EvidenceStoreFaultError("the sealed sequence has a gap")

    def _require_sealed(self, local_seq: int) -> sqlite3.Row:
        """Refuse to act on a sequence this ledger never allocated.

        A silent zero-row update is the worst outcome: the caller believes it
        recorded delivery state and nothing did.
        """
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_delivery_ledger WHERE local_seq = ?",
            (int(local_seq),),
        ).fetchone()
        if row is None:
            raise DeliveryLedgerError(
                f"local_seq {local_seq} has no sealed envelope in this ledger"
            )
        return row

    def sealed_envelope_digest(self, local_seq: int) -> str | None:
        """The digest of the envelope sealed at *local_seq*, or None when none was.

        A digest the store cannot give back intact is a store fault: matching
        an acknowledgement against it would refuse a valid one.
        """
        row = self._connection.execute(
            "SELECT local_seq, device_id, anchor_epoch_id, envelope_json,"
            " envelope_digest, chain_row_digest"
            " FROM evidence_delivery_ledger WHERE local_seq = ?",
            (int(local_seq),),
        ).fetchone()
        if row is None:
            # "Never sealed" retires nothing, but holds the artifact until an
            # operator acts; a gap in a gapless sequence is damage instead.
            self._require_gapless()
            return None
        return _sealed_digests(row)[0]

    def _apply_verified_custody(
        self, local_seq: int, *, custody_at_ms: int, key_id: str, recorded_at_ms: int
    ) -> None:
        """Record custody that has already been authenticated.

        Deliberately not a public boundary. Marking a row as held is a claim
        about what a gateway did, and this method cannot check that — it takes
        whatever it is given. The MAC verification that makes the claim
        meaningful belongs to ingest, and a public unverified route into the
        same state would make that verification optional in practice.

        Custody already held is restated, never rewritten. The same
        `custody_at_ms`, under either generation, agrees: it keeps the first
        key and supplies only a missing record time. Another time raises
        `RestatementConflictError` and writes nothing. First custody of an
        envelope with no recorded handoff raises `NeverHandedOffError` and
        writes nothing: a handoff is recorded only where no stop covers the
        envelope (`record_attempt`), so custody then answers one begun before
        any stop.
        """
        if not key_id:
            raise DeliveryLedgerError(
                "a custody acknowledgement must name its key generation"
            )
        with self._application():
            held = self._require_sealed(local_seq)
            state, _ = _held_delivery(held)
            if state == CUSTODY_HELD:
                held_at = int(held["custody_at_ms"])
                if held_at != int(custody_at_ms):
                    raise RestatementConflictError(
                        "the acknowledgement names another custody time than the one held"
                    )
                if held["custody_recorded_at_ms"] is None:
                    self._connection.execute(
                        """
                        UPDATE evidence_delivery_ledger
                           SET custody_recorded_at_ms = ?
                         WHERE local_seq = ? AND custody_recorded_at_ms IS NULL
                        """,
                        (int(recorded_at_ms), int(local_seq)),
                    )
                return
            if int(held["attempts"]) == 0:
                raise NeverHandedOffError(
                    "custody names an envelope this runtime never handed off"
                )
            self._connection.execute(
                """
                UPDATE evidence_delivery_ledger
                   SET custody_state = ?, custody_at_ms = ?, custody_key_id = ?,
                       custody_recorded_at_ms = ?
                 WHERE local_seq = ?
                """,
                (
                    CUSTODY_HELD,
                    int(custody_at_ms),
                    str(key_id),
                    int(recorded_at_ms),
                    int(local_seq),
                ),
            )

    def _apply_verified_receipt(
        self, local_seq: int, *, receipt_at_ms: int, key_id: str
    ) -> bool:
        """Record one receipted sequence; see `_apply_verified_receipts`."""
        return bool(
            self._apply_verified_receipts(
                (local_seq,), receipt_at_ms=receipt_at_ms, key_id=key_id
            )
        )

    def _apply_verified_receipts(
        self, sequences: tuple[int, ...], *, receipt_at_ms: int, key_id: str
    ) -> tuple[int, ...]:
        """Record a receipt whose signature, purpose and range are already checked.

        Same reasoning as custody, and it matters more here: this is the state
        that means "delivered". A public method flipping it on any non-empty
        string would let a caller assert a delivery no authority ever issued,
        and the trigger guarding it proves only that a string exists — not that
        it names a key which signed anything. Ingest is the sole route in.

        A receipt agrees on coverage: a sequence already receipted keeps its
        first time and key, and only the others are written, all in one
        transaction. Returns the sequences written, ascending.
        """
        if not key_id:
            raise DeliveryLedgerError(
                "a receipt must name the authority key that issued it"
            )
        applied: list[int] = []
        with self._application():
            for local_seq in sorted(set(int(seq) for seq in sequences)):
                held = self._require_sealed(local_seq)
                _, state = _held_delivery(held)
                if state == RECEIPT_ACCEPTED:
                    continue
                self._connection.execute(
                    """
                    UPDATE evidence_delivery_ledger
                       SET receipt_state = ?, receipt_at_ms = ?, receipt_key_id = ?
                     WHERE local_seq = ?
                    """,
                    (RECEIPT_ACCEPTED, int(receipt_at_ms), str(key_id), local_seq),
                )
                applied.append(local_seq)
        return tuple(applied)

    def record_attempt(
        self, local_seq: int, *, at_ms: int, failure: str | None
    ) -> bool:
        """Note a delivery attempt; False when the envelope is no longer carriable.

        The reason, if any, is from the closed set. Carriable as
        `awaiting_custody` lists it, checked in the same statement.
        """
        self._require_sealed(local_seq)
        if failure is not None and failure not in FAILURE_REASONS:
            raise DeliveryLedgerError(
                f"{failure!r} is not a recognised failure reason; reasons are a "
                "closed set so transport detail cannot reach this database"
            )
        if failure in COURIER_ANSWERS:
            raise DeliveryLedgerError(
                f"{failure!r} is the courier's answer, recorded by "
                "apply_courier_answer; last_failure is the transport outcome"
            )
        cursor = self._connection.execute(
            f"""
            UPDATE evidence_delivery_ledger AS l
               SET attempts = attempts + 1, last_attempt_ms = :at,
                   last_failure = :failure
             WHERE l.local_seq = :seq AND {_ENVELOPE_CARRIABLE}
            """,
            {
                "at": int(at_ms),
                "failure": failure,
                "seq": int(local_seq),
                "unheld": CUSTODY_NONE,
            },
        )
        return cursor.rowcount > 0

    def record_transport_failure(self, local_seq: int, *, failure: str) -> None:
        """Note that the attempt `record_attempt` counted did not leave.

        The attempt is counted before the bytes go, so an answer that overtakes
        the publish still finds the envelope handed off; this records only the
        transport outcome, without counting the attempt again.
        """
        self._require_sealed(local_seq)
        if failure not in FAILURE_REASONS or failure in COURIER_ANSWERS:
            raise DeliveryLedgerError(f"{failure!r} is not a transport failure reason")
        self._connection.execute(
            "UPDATE evidence_delivery_ledger SET last_failure = ? WHERE local_seq = ?",
            (failure, int(local_seq)),
        )

    def apply_courier_answer(
        self, local_seq: int, *, answer: str, at_ms: int, answered_at_ms: int
    ) -> bool:
        """Record the courier's answer on an envelope; True when it opens a refusal.

        One transaction, so concurrent answers cannot both see no refusal and
        both record one. The answer has its own column: the transport outcome
        of a publish, written by the publisher, can neither erase it nor end a
        refusal episode. An episode ends only when the courier answers
        otherwise.
        """
        if answer not in COURIER_ANSWERS:
            raise DeliveryLedgerError(f"{answer!r} is not a courier answer")
        with self._store.transaction():
            self._require_sealed(local_seq)
            row = self._connection.execute(
                "SELECT courier_answer, courier_answer_at_ms"
                " FROM evidence_delivery_ledger WHERE local_seq = ?",
                (int(local_seq),),
            ).fetchone()
            stored = row["courier_answer"]
            if stored is not None and stored not in COURIER_ANSWERS:
                raise DeliveryLedgerError(
                    f"local_seq {local_seq} holds courier answer {stored!r}, which "
                    "this release does not recognise; refused rather than read as "
                    "no answer"
                )
            stored_at = row["courier_answer_at_ms"]
            if stored_at is not None and int(answered_at_ms) <= int(stored_at):
                # Older than, or the same as, the answer already standing: a
                # delayed acknowledgement does not move the answer back.
                return False
            opens = answer == "refused" and stored != "refused"
            if opens:
                self._connection.execute(
                    """
                    INSERT INTO evidence_delivery_gaps
                        (kind, local_seq, reason, observed_at_ms)
                    VALUES (?, ?, 'refused', ?)
                    """,
                    (FAILURE_SEND, int(local_seq), int(at_ms)),
                )
            if answer == "queued":
                self._connection.execute(
                    "UPDATE evidence_delivery_ledger SET courier_answer = ?,"
                    " courier_answer_at_ms = ? WHERE local_seq = ?",
                    (answer, int(answered_at_ms), int(local_seq)),
                )
            else:
                # A deferral or a refusal counts as an attempt, as it always has.
                self._connection.execute(
                    """
                    UPDATE evidence_delivery_ledger
                       SET courier_answer = ?, courier_answer_at_ms = ?,
                           attempts = attempts + 1, last_attempt_ms = ?
                     WHERE local_seq = ?
                    """,
                    (answer, int(answered_at_ms), int(at_ms), int(local_seq)),
                )
        return opens

    def record_delivery_failure(
        self,
        local_seq: int,
        *,
        reason: str,
        observed_at_ms: int,
    ) -> None:
        """Record a failure to deliver an envelope this device sealed.

        Three constraints, each closing a different way of writing something
        untrue into the record.

        It must name a sealed envelope. A delivery failure without one has no
        referent — failing before sealing allocates nothing and is an
        evidence/v3 attestation gap against the action row, not a hole in a
        delivery sequence that never had a member.

        It cannot describe anything but sending. A runtime cannot witness a
        truncation performed elsewhere, and a row implying it could would
        fabricate evidence of tampering, which is worse than recording nothing
        when the record is the thing being trusted.

        The reason comes from a closed set. Arbitrary exception text would put
        transport detail — a hostname, an endpoint, a private identity — into a
        database an operator can read, which is the disclosure boundary the
        evidence path exists behind.
        """
        self._require_sealed(local_seq)
        if reason not in FAILURE_REASONS:
            raise DeliveryLedgerError(
                f"{reason!r} is not a recognised failure reason; reasons are a "
                "closed set so transport detail cannot reach this database"
            )
        self._connection.execute(
            """
            INSERT INTO evidence_delivery_gaps (kind, local_seq, reason, observed_at_ms)
            VALUES (?, ?, ?, ?)
            """,
            (FAILURE_SEND, int(local_seq), reason, int(observed_at_ms)),
        )

    # -- reading ---------------------------------------------------------

    def find(self, event_id: str) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_delivery_ledger WHERE event_id = ?", (event_id,)
        ).fetchone()
        return row

    def find_by_envelope_digest(self, envelope_digest: str) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_delivery_ledger WHERE envelope_digest = ?",
            (str(envelope_digest),),
        ).fetchone()
        return row

    def awaiting_custody(
        self, limit: int = 100, *, after_seq: int = 0, only_seq: int | None = None
    ) -> list[dict[str, Any]]:
        """Sealed envelopes no courier has acknowledged holding, oldest first.

        What the publisher carries. Retained until a verified custody
        acknowledgement arrives through ingest: a `queued` transport
        acknowledgement does not release an envelope, per gateway-api/v1.
        `after_seq` pages through them; `only_seq` asks whether one envelope
        is still carriable, under the same conditions.

        An envelope whose epoch or identity an evidence disposition stopped
        is not handed off: it stays sealed and durable here, its delivery
        state `stopped`, which is derived from the stop record rather than
        written onto the envelope, so nothing sealed is rewritten. Nor is one
        with a recorded fault. The envelope is read as bytes (`_copy`), so a
        damaged row cannot make this query fail.
        """
        rows = self._connection.execute(
            f"""
                SELECT l.local_seq, l.chain_seq, l.sealed_at_ms, l.attempts,
                       l.last_attempt_ms,
                       CAST(l.envelope_json AS BLOB) AS envelope_bytes,
                       CAST(l.envelope_digest AS BLOB) AS digest_bytes
                  FROM evidence_delivery_ledger AS l
                 WHERE {_ENVELOPE_CARRIABLE}
                   AND l.local_seq > :after
                   AND (:only IS NULL OR l.local_seq = :only)
                 ORDER BY l.local_seq
                 LIMIT :limit
                """,
            {
                "unheld": CUSTODY_NONE,
                "after": int(after_seq),
                "only": only_seq,
                "limit": int(limit),
            },
        )
        return [_copy(row, "envelope") for row in rows]

    def find_by_local_seq(self, local_seq: int) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._connection.execute(
            "SELECT * FROM evidence_delivery_ledger WHERE local_seq = ?",
            (int(local_seq),),
        ).fetchone()
        return row

    def high_water_seq(self) -> int:
        """The highest `local_seq` sealed. What a checkpoint asserts."""
        row = self._connection.execute(
            "SELECT COALESCE(MAX(local_seq), 0) AS head FROM evidence_delivery_ledger"
        ).fetchone()
        return int(row["head"])

    def awaiting_custody_count(self) -> int:
        """Sealed envelopes the courier has not acknowledged holding.

        This counts the delivery ledger, not the chain. A chain row exists the
        moment an action is signed; an envelope exists only once sealing
        completes, and counting chain rows would report evidence as awaiting a
        courier before there was anything for a courier to take.

        Custody is deliberately the measure rather than receipt. Custody says a
        courier holds the bytes; a receipt says the authority accepted them, and
        those degrade for different reasons. A rising custody count means
        delivery has stalled at the first hop, which is the failure this metric
        exists to make visible.

        An envelope under a stop is still counted: it is sealed and no courier
        holds it, which is what the field means; `stopped_local` says how many
        of them a stop keeps here.
        """
        row = self._connection.execute(
            """
            SELECT COUNT(*) AS pending FROM evidence_delivery_ledger AS l
             WHERE l.custody_state = 'none'
            """
        ).fetchone()
        return int(row["pending"])

    def stopped_local(self) -> tuple[int, int, int | None]:
        """Count, bytes and earliest entry into stopped custody, for this identity.

        Retained artifacts this identity sealed, under any of its epochs, that
        a durable stop covers: envelopes no courier holds, and outbox copies
        the courier has not queued. A withdrawn or refused copy still counts,
        since its bytes are kept; a queued one left only through a handoff
        recorded before the stop (`note_artifact_attempt`). A retired
        identity's artifacts never count, nor does a copy naming no text
        device id. An artifact entered stopped
        custody when the first stop covering it was recorded, or when it was
        sealed if that was later. Diagnostics only.
        """
        row = self._connection.execute(
            """
            WITH stopped (size, since) AS (
                SELECT length(CAST(l.envelope_json AS BLOB)),
                       MAX(l.sealed_at_ms, (
                           SELECT MIN(s.stopped_at_ms) FROM evidence_offer_stop AS s
                            WHERE s.device_id = l.device_id
                              AND (s.scope = 'identity'
                                   OR s.anchor_epoch_id = l.anchor_epoch_id)))
                  FROM evidence_delivery_ledger AS l
                 WHERE l.custody_state = 'none'
                   AND l.device_id = :device
                   AND EXISTS (
                       SELECT 1 FROM evidence_offer_stop AS s
                        WHERE s.device_id = l.device_id
                          AND (s.scope = 'identity'
                               OR s.anchor_epoch_id = l.anchor_epoch_id)
                   )
                UNION ALL
                SELECT length(CAST(b.artifact_json AS BLOB)),
                       MAX(b.created_at_ms, (
                           SELECT MIN(s.stopped_at_ms) FROM evidence_offer_stop AS s
                            WHERE s.device_id = CASE WHEN json_valid(b.artifact_json)
                                  THEN json_extract(b.artifact_json, '$.device_id') END
                              AND (s.scope = 'identity'
                                   OR s.anchor_epoch_id = CASE
                                      WHEN json_valid(b.artifact_json)
                                      THEN json_extract(b.artifact_json, '$.anchor_epoch_id')
                                      END)))
                  FROM evidence_outbox AS b
                 WHERE (b.retired_at_ms IS NULL OR b.retire_outcome IS NOT 'queued')
                   AND CASE WHEN json_valid(b.artifact_json)
                            THEN json_extract(b.artifact_json, '$.device_id') END
                       = :device
                   AND EXISTS (
                       SELECT 1 FROM evidence_offer_stop AS s
                        WHERE s.device_id = CASE WHEN json_valid(b.artifact_json)
                              THEN json_extract(b.artifact_json, '$.device_id') END
                          AND (s.scope = 'identity'
                               OR s.anchor_epoch_id = CASE
                                  WHEN json_valid(b.artifact_json)
                                  THEN json_extract(b.artifact_json, '$.anchor_epoch_id')
                                  END)
                   )
            )
            SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS size, MIN(since) AS since
              FROM stopped
            """,
            {"device": self._device_id},
        ).fetchone()
        count = int(row["n"])
        return count, int(row["size"]), (None if count == 0 else int(row["since"]))

    def awaiting_receipt_count(self) -> int:
        """Envelopes held by a courier but not yet receipted by the authority.

        Separate from the custody count on purpose: conflating them would hide
        which hop is failing, and the two have different remedies.
        """
        row = self._connection.execute(
            "SELECT COUNT(*) AS pending FROM evidence_delivery_ledger "
            "WHERE custody_state = 'held' AND receipt_state = 'none'"
        ).fetchone()
        return int(row["pending"])

    def awaiting_receipt(self, now_ms: int) -> tuple[int, int | None]:
        """How many envelopes await a receipt, and the oldest one's age.

        The age is the greater of the time since the courier says it took
        custody and the time since this runtime recorded it, so a courier's
        clock running ahead cannot make an envelope look fresher than its
        arrival. None when nothing awaits.
        """
        row = self._connection.execute(
            "SELECT COUNT(*) AS n, MIN(custody_at_ms) AS courier,"
            " MIN(custody_recorded_at_ms) AS recorded"
            " FROM evidence_delivery_ledger"
            " WHERE custody_state = 'held' AND receipt_state = 'none'"
        ).fetchone()
        count = int(row["n"])
        if count == 0:
            return 0, None
        since = [int(at) for at in (row["courier"], row["recorded"]) if at is not None]
        return count, min(_MAX_AGE_MS, max(0, int(now_ms) - min(since)))

    def undelivered(self, limit: int = 100) -> list[sqlite3.Row]:
        """Sealed but unreceipted, oldest first. Custody does not count."""
        return list(
            self._connection.execute(
                """
                SELECT * FROM evidence_delivery_ledger
                 WHERE receipt_state = ?
                 ORDER BY local_seq
                 LIMIT ?
                """,
                (RECEIPT_NONE, int(limit)),
            )
        )

    def local_failures(self) -> list[sqlite3.Row]:
        return list(
            self._connection.execute("SELECT * FROM evidence_delivery_gaps ORDER BY id")
        )

    def verify_sequence(self) -> list[str]:
        """Report any hole in the local sequence.

        Gapless is a construction property, so a hole means the database was
        edited rather than that delivery failed. Reported rather than raised,
        for the same reason the chain reports: one bad row must not hide the
        rest.
        """
        problems: list[str] = []
        expected = 1
        for row in self._connection.execute(
            "SELECT local_seq, envelope_json, envelope_digest FROM evidence_delivery_ledger"
            " ORDER BY local_seq"
        ):
            actual = int(row["local_seq"])
            if actual != expected:
                problems.append(
                    f"local_seq {actual}: expected {expected}; the sequence has a hole"
                )
            wire = str(row["envelope_json"]).encode("utf-8")
            digest = "sha256:" + hashlib.sha256(wire).hexdigest()
            if digest != str(row["envelope_digest"]):
                problems.append(
                    f"local_seq {actual}: envelope_digest disagrees with the stored bytes"
                )
            try:
                envelope = json.loads(wire)
            except ValueError:
                problems.append(
                    f"local_seq {actual}: envelope_json is not parseable JSON"
                )
                expected = actual + 1
                continue
            if envelope.get("local_seq") != actual:
                problems.append(
                    f"local_seq {actual}: the signed envelope numbers itself differently"
                )
            expected = actual + 1
        return problems
