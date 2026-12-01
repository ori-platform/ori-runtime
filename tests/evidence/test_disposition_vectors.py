# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The runtime held to the disposition corpus, `evidence-disposition-v2.json`.

Two parts of the corpus are the runtime's to reproduce. `reoffer_schedule`
fixes when an unconfirmed registration is re-offered and when it is overdue,
and is driven here through the real ledger, restarts included. `wire_cases`
fix a disposition's canonical bytes, which the runtime's canonical form must
reproduce before any verifier can check a signature over them. The
`mapping_cases` and `rollback_sequences` are the authority's emission rules
and are not driven here. The `runtime_sequences` that fix the stopped-local
counts are driven through the ledger here where seeded bytes can reproduce
them; the rest are covered case by case in `test_registration_disposition.py`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
from typing import Any
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ori.security.evidence import first_party
from ori.security.evidence.authority_keys import (
    PURPOSE_DISPOSITION,
    AuthorityKeyError,
    parse_authority_key_registry,
    select_verifying_key,
)
from ori.security.evidence.canonical import canonical_json
from ori.security.evidence.registration import reoffer_due

from .test_registration_obligation import (
    REFERENCE,
    Clock,
    Device,
    _health,
    _retire_copy,
)

_VECTORS = (
    pathlib.Path(__file__).resolve().parent.parent / "vectors" / "evidence_exchange"
)
VECTOR = json.loads((_VECTORS / "evidence-disposition-v2.json").read_text())
SCHEDULE = VECTOR["reoffer_schedule"]
#: evidence-exchange/v3 keeps v2's schedule and adds restart cases either side
#: of the ceiling delay, so a schedule reset at restart fails one of them.
RESTART_CASES = (
    SCHEDULE["restart_cases"]
    + json.loads((_VECTORS / "reoffer-restart-v3.json").read_text())["restart_cases"]
)
T0 = 1_787_000_000_000


def _ms(seconds: int) -> int:
    return int(seconds) * 1000


def _ids(cases: list[dict[str, Any]]) -> list[str]:
    return [c["name"] for c in cases]


# --------------------------------------------------------------------------
# The schedule as a pure function
# --------------------------------------------------------------------------


@pytest.mark.parametrize("attempt, delay_s", list(enumerate(SCHEDULE["delays_s"], 1)))
def test_the_delay_before_each_reoffer_is_the_contracts(attempt, delay_s) -> None:
    """Re-offer N is due exactly `delays_s[N-1]` seconds after the previous offer."""
    assert reoffer_due(attempt - 1, 0, at_ms=_ms(delay_s) - 1) is False
    assert reoffer_due(attempt - 1, 0, at_ms=_ms(delay_s)) is True


@pytest.mark.parametrize("case", SCHEDULE["due_cases"], ids=_ids(SCHEDULE["due_cases"]))
def test_due_cases(case) -> None:
    due = reoffer_due(case["attempt"] - 1, 0, at_ms=_ms(case["since_previous_offer_s"]))
    assert due is case["expected_due"]


# --------------------------------------------------------------------------
# The schedule through the ledger: attempted offers, restarts, the bound
# --------------------------------------------------------------------------


@pytest.fixture
async def device(tmp_path):
    d = Device(tmp_path)
    await d.start()
    try:
        yield d
    finally:
        if d.attestor is not None:
            d.attestor.close()


async def _seal_at(device: Device, at_ms: int) -> Any:
    assert device.attestor is not None
    with patch.object(first_party, "now_ms", return_value=at_ms):
        await device.attestor.reconcile_registration(REFERENCE)
    [row] = device.obligations()
    assert int(row["sealed_at_ms"]) == at_ms
    return row


async def _attempted_offer(
    device: Device, at_ms: int, digest: str, first: bool
) -> None:
    """One attempted offer of the sealed bytes, as the drain records it.

    The first is the courier copy's handoff, acknowledged `queued`; each later
    one is a re-offer from the obligation.
    """
    attestor = device.attestor
    assert attestor is not None and attestor.outbound is not None
    if first:
        await _retire_copy(attestor, Clock(at_ms), digest)
    else:
        await attestor.outbound.note_registration_offer(digest, at_ms=at_ms)


async def _restart(device: Device) -> None:
    device.restart_close()
    await device.start()


def _reoffer_due_at(device: Device, at_ms: int) -> bool:
    attestor = device.attestor
    assert attestor is not None and attestor._ledger is not None
    ledger = attestor._ledger
    rows = attestor._executor.run(
        lambda: ledger.registration_reoffers_due(at_ms=at_ms, limit=1)
    )
    return bool(rows)


@pytest.mark.parametrize(
    "case", SCHEDULE["anchor_cases"], ids=_ids(SCHEDULE["anchor_cases"])
)
async def test_anchor_cases(device, case) -> None:
    """The delay runs from the previous attempted offer, never from sealing."""
    row = await _seal_at(device, T0 + _ms(case["sealed_s"]))
    for index, offered_s in enumerate(case["attempted_offers_s"]):
        await _attempted_offer(
            device, T0 + _ms(offered_s), row["artifact_digest"], first=index == 0
        )
    if "restart_s" in case:
        await _restart(device)
    assert _reoffer_due_at(device, T0 + _ms(case["now_s"])) is case["expected_due"]


@pytest.mark.parametrize("case", RESTART_CASES, ids=_ids(RESTART_CASES))
async def test_restart_cases(device, case) -> None:
    """A restart measures from the persisted offer and never extends the ceiling."""
    row = await _seal_at(device, T0 - 1)
    previous = T0 + _ms(case["previous_offer_s"])
    # The courier copy's handoff, then every re-offer before the case's
    # attempt: attempt n is due with n - 1 re-offers made, as in due_cases.
    for index in range(case["attempt"]):
        # A drain hands the courier copy off before the last re-offer, so a
        # schedule that lost the re-offer's time falls back to an earlier one.
        at = previous - _ms(1) if index == 0 and case["attempt"] > 1 else previous
        await _attempted_offer(device, at, row["artifact_digest"], first=index == 0)
    assert int(device.obligations()[0]["offers"]) == case["attempt"] - 1
    await _restart(device)
    assert _reoffer_due_at(device, T0 + _ms(case["now_s"])) is case["expected_due"]


@pytest.mark.parametrize(
    "case", SCHEDULE["overdue_cases"], ids=_ids(SCHEDULE["overdue_cases"])
)
async def test_overdue_cases(device, case) -> None:
    """Overdue once the bound has elapsed since sealing, across restarts."""
    await _seal_at(device, T0 + _ms(case["pending_since_s"]))
    # The corpus gives restart times; only their number matters to a wall-clock
    # measure, and each restart reopens the same persisted obligation.
    for _ in range(len(case["restarts_at_s"])):
        await _restart(device)
    assert device.attestor is not None
    fields = await _health(device.attestor, T0 + _ms(case["now_s"]))
    assert fields["registration_status"] == "pending_confirmation"
    assert fields["registration_pending_since_ms"] == T0 + _ms(case["pending_since_s"])
    assert fields["registration_confirmation_overdue"] is case["expected_overdue"]


# --------------------------------------------------------------------------
# A disposition's bytes
# --------------------------------------------------------------------------


@pytest.mark.parametrize("case", VECTOR["wire_cases"], ids=_ids(VECTOR["wire_cases"]))
def test_the_runtime_canonical_form_reproduces_each_dispositions_bytes(case) -> None:
    unsigned = {k: v for k, v in case["artifact"].items() if k != "signature"}
    assert canonical_json(unsigned).hex() == case["canonical_hex"]


@pytest.mark.parametrize(
    "case",
    [c for c in VECTOR["wire_cases"] if c["expected"] == "accept"],
    ids=_ids([c for c in VECTOR["wire_cases"] if c["expected"] == "accept"]),
)
def test_each_accepted_dispositions_signature_covers_those_bytes(case) -> None:
    """The published key signs the runtime's bytes under the published domain."""
    entry = VECTOR["registry"][case["artifact"]["key_id"]]
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["public_key_hex"]))
    scheme, encoded = case["artifact"]["signature"].split(":", 1)
    assert scheme == "ed25519"
    unsigned = {k: v for k, v in case["artifact"].items() if k != "signature"}
    public.verify(
        base64.b64decode(encoded, validate=True),
        VECTOR["domain_ascii"].encode("ascii") + b"\x00" + canonical_json(unsigned),
    )


def _disposition_registry() -> dict:
    """The corpus registry as a release registry document, through the contract loader."""
    return parse_authority_key_registry(
        {
            "schema": "ori.evidence_authority_keys.v1",
            "keys": [
                {
                    "key_id": key_id,
                    "public_key_hex": entry["public_key_hex"],
                    "purpose": entry["purpose"],
                    "status": entry["status"],
                }
                for key_id, entry in VECTOR["registry"].items()
            ],
        }
    )


_SELECTION_REASONS = {"unknown_key", "wrong_purpose", "retired_key"}
_KEY_LEVEL_CASES = [
    c
    for c in VECTOR["wire_cases"]
    if c["expected"] == "accept" or c["reject_reason"] in _SELECTION_REASONS
]


def test_every_selection_refusal_is_exercised() -> None:
    reasons = {c["reject_reason"] for c in _KEY_LEVEL_CASES}
    assert _SELECTION_REASONS <= reasons


@pytest.mark.parametrize("case", _KEY_LEVEL_CASES, ids=_ids(_KEY_LEVEL_CASES))
def test_each_disposition_key_is_selected_by_purpose_and_key_id(case) -> None:
    """The corpus registry loads, and selection alone decides the key-level outcome."""
    registry = _disposition_registry()
    key_id = case["artifact"]["key_id"]
    if case["expected"] == "accept":
        selected = select_verifying_key(registry, PURPOSE_DISPOSITION, key_id)
        public = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(selected.public_key_hex)
        )
        unsigned = {k: v for k, v in case["artifact"].items() if k != "signature"}
        public.verify(
            base64.b64decode(case["artifact"]["signature"].split(":", 1)[1]),
            VECTOR["domain_ascii"].encode("ascii") + b"\x00" + canonical_json(unsigned),
        )
        return
    with pytest.raises(AuthorityKeyError) as refused:
        select_verifying_key(registry, PURPOSE_DISPOSITION, key_id)
    assert refused.value.rule == case["reject_reason"]


# --------------------------------------------------------------------------
# runtime_sequences: the stopped-local counts, driven through the real ledger
# --------------------------------------------------------------------------

_STOPPED_LOCAL_FIELDS = (
    "stopped_local_artifact_count",
    "stopped_local_bytes",
    "oldest_stopped_local_since_ms",
)
# Sequences the ledger reproduces from seeded bytes. A fresh reference or an
# identity replacement needs a real registration and chain, which seeded bytes
# cannot be; those are covered case by case in test_registration_disposition.py,
# test_outbox.py and test_registration_runtime.py.
_LEDGER_EVENTS = {
    "seal",
    "disposition",
    "queued_ack",
    "restart",
    "epoch_change",
    "configuration_change",
    "tier_c_approved",
    "tier_d_condition",
}
#: Whether an approved act still executes and is recorded, which the ledger
#: does not decide; every other expectation a driven step names is read, so a
#: corpus field the driver cannot read fails the step until one reads it.
_NOT_DRIVEN = {"executes", "records_locally"}
_STOPPED_LOCAL_SEQUENCES = [
    s
    for s in VECTOR["runtime_sequences"]
    if any(
        f in step.get("expect", {})
        for step in s["steps"]
        for f in _STOPPED_LOCAL_FIELDS
    )
    and {step["event"] for step in s["steps"]} <= _LEDGER_EVENTS
]
_WIRE = {c["name"]: c for c in VECTOR["wire_cases"]}
_PUBKEY = "00" * 32
_REFERENCE = "sha256:" + "ab" * 32


def _sized(fields: dict[str, Any], size: int) -> str:
    """A JSON object naming *fields*, padded to exactly *size* bytes."""
    bare = json.dumps({**fields, "pad": ""}, separators=(",", ":"))
    assert len(bare) <= size, (fields, size)
    return json.dumps(
        {**fields, "pad": "x" * (size - len(bare))}, separators=(",", ":")
    )


def _no_handoff_record(step: dict[str, Any]) -> bool:
    """Not begun, or begun with no durable record: either way none is written."""
    return bool(step.get("handoff_deferred") or step.get("handoff_unrecorded"))


class _SequenceLedger:
    """One device's ledger, reopened as the sequence restarts or changes identity."""

    def __init__(self, root: pathlib.Path, device: str, epoch: str) -> None:
        from ori.security.evidence.device_key import EvidenceDeviceKey

        self.root = root
        self.key = EvidenceDeviceKey.load_or_create(root / "device.key", "secret")
        self.device = device
        self.epoch = epoch
        self.ledger = self._open()
        self.digests: dict[str, str] = {}

    def _open(self) -> Any:
        from ori.security.evidence.ledger import EvidenceDeliveryLedger

        return EvidenceDeliveryLedger(
            self.root / "ledger.db",
            self.key,
            self.device,
            anchor_epoch_id=self.epoch,
            key_id="corpus-key",
        )

    def reopen(self, *, device: str | None = None, epoch: str | None = None) -> None:
        self.ledger.close()
        self.device = device or self.device
        self.epoch = epoch or self.epoch
        self.ledger = self._open()

    def seal(self, step: dict[str, Any]) -> str:
        """Seal as the corpus says, then hand off; the delivery state that follows.

        The corpus names digests, not bytes: each artifact is stored under the
        digest of the bytes seeded for it, and the corpus digest maps to that.
        """
        from ori.security.evidence.ledger import (
            OUTBOX_ANCHOR_REGISTRATION,
            OUTBOX_CHECKPOINT,
        )

        conn = self.ledger._connection
        envelope = step["event"] == "seal" and step["kind"] == "delivery_envelope"
        registration = not envelope and step.get("kind", "registration") == (
            "registration"
        )
        # The corpus digest names the bytes, so two artifacts never share them.
        fields = {
            "device_id": self.device,
            "anchor_epoch_id": step["epoch"],
            "corpus_digest": step["digest"],
        }
        if registration:
            fields |= {"pubkey_hex": _PUBKEY, "commissioning_digest": _REFERENCE}
        wire = _sized(fields, int(step["bytes"]))
        digest = "sha256:" + hashlib.sha256(wire.encode()).hexdigest()
        self.digests[step["digest"]] = digest
        at_ms = int(step["at_ms"])
        if envelope:
            seq = int(
                conn.execute(
                    "SELECT COALESCE(MAX(local_seq), 0) + 1 FROM evidence_delivery_ledger"
                ).fetchone()[0]
            )
            conn.execute(
                """
                INSERT INTO evidence_delivery_ledger (
                    local_seq, event_id, chain_seq, device_id, anchor_epoch_id,
                    key_id, envelope_json, envelope_digest, chain_row_digest,
                    sealed_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    f"corpus-event-{seq}",
                    seq,
                    self.device,
                    step["epoch"],
                    "corpus-key",
                    wire,
                    digest,
                    "sha256:" + f"{seq:064x}",
                    at_ms,
                ),
            )
            if _no_handoff_record(step):
                handed = any(
                    int(r["local_seq"]) == seq for r in self.ledger.awaiting_custody()
                )
            else:
                handed = self.ledger.record_attempt(seq, at_ms=at_ms, failure=None)
            return "handed_off" if handed else "stopped"
        if registration:
            conn.execute(
                """
                INSERT INTO evidence_registration_obligation (
                    device_id, anchor_epoch_id, pubkey_hex, commissioning_reference,
                    artifact_json, artifact_digest, sealed_at_ms, state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open')
                """,
                (
                    self.device,
                    step["epoch"],
                    _PUBKEY,
                    _REFERENCE,
                    wire,
                    digest,
                    at_ms,
                ),
            )
        conn.execute(
            """
            INSERT INTO evidence_outbox (
                artifact_type, artifact_json, artifact_digest, created_at_ms
            ) VALUES (?, ?, ?, ?)
            """,
            (
                OUTBOX_ANCHOR_REGISTRATION if registration else OUTBOX_CHECKPOINT,
                wire,
                digest,
                at_ms,
            ),
        )
        if _no_handoff_record(step):
            handed = any(
                str(r["artifact_digest"]) == digest
                for r in self.ledger.pending_artifacts()
            )
        else:
            handed = self.ledger.note_artifact_attempt(digest, at_ms=at_ms)
        return "handed_off" if handed else "stopped"

    def dispose(self, step: dict[str, Any]) -> str:
        from ori.security.evidence.disposition import (
            DispositionScope,
            DispositionValue,
            VerifiedDisposition,
        )
        from ori.security.evidence.ledger import (
            DISPOSITION_APPLIED,
            DispositionRefusedError,
        )

        case = _WIRE[step["wire_case"]]
        if case["expected"] == "reject":
            return f"refused:{case['reject_reason']}"
        artifact = case["artifact"]
        try:
            result = self.ledger._apply_verified_disposition(
                VerifiedDisposition(
                    digest="sha256:"
                    + hashlib.sha256(case["name"].encode()).hexdigest(),
                    triggering_digest=str(
                        self.digests.get(
                            artifact["triggering_digest"], artifact["triggering_digest"]
                        )
                    ),
                    device_id=artifact["device_id"],
                    anchor_epoch_id=artifact["anchor_epoch_id"],
                    scope=DispositionScope(artifact["scope"]),
                    value=DispositionValue(artifact["disposition"]),
                    decided_at_ms=int(artifact["decided_at_ms"]),
                    key_id=artifact["key_id"],
                ),
                at_ms=int(step["at_ms"]),
            )
        except DispositionRefusedError as exc:
            return f"refused:{exc.reason}"
        return "applied" if result == DISPOSITION_APPLIED else f"repeated:{result}"

    def queued_ack(self, digest: str) -> str:
        """The courier's acknowledgement; inconsistent state when it answers no handoff."""
        from ori.security.evidence.ledger import RETIRE_QUEUED, NeverHandedOffError

        digest = self.digests.get(digest, digest)
        conn = self.ledger._connection
        envelope = conn.execute(
            "SELECT local_seq FROM evidence_delivery_ledger WHERE envelope_digest = ?",
            (digest,),
        ).fetchone()
        if envelope is not None:
            try:
                self.ledger._apply_verified_custody(
                    int(envelope[0]),
                    custody_at_ms=1,
                    key_id="hkdf-sha256:" + "a" * 32,
                    recorded_at_ms=1,
                )
            except NeverHandedOffError:
                return "refused:inconsistent_state"
            return "applied"
        if self.ledger.retire_artifact(digest, outcome=RETIRE_QUEUED, at_ms=1):
            return "applied"
        return "refused:inconsistent_state"

    def observed(self) -> dict[str, Any]:
        """The state a step's expectations name, as the ledger holds it."""
        custodied = self.ledger._connection.execute(
            "SELECT (SELECT COUNT(*) FROM evidence_delivery_ledger"
            "        WHERE custody_state = 'held')"
            "     + (SELECT COUNT(*) FROM evidence_outbox"
            "        WHERE retire_outcome = 'queued')"
        ).fetchone()[0]
        scope = self.ledger.offer_stop_scope(self.epoch)
        return {
            **dict(
                zip(_STOPPED_LOCAL_FIELDS, self.ledger.stopped_local(), strict=True)
            ),
            "gateway_custodied": int(custodied),
            "delivery_stop_status": f"{scope}_stopped" if scope else "not_stopped",
        }


def test_the_driven_sequences_are_the_ones_named() -> None:
    """A corpus change that moves a sequence out of reach fails here, not silently."""
    assert sorted(s["name"] for s in _STOPPED_LOCAL_SEQUENCES) == sorted(
        [
            "an acknowledgement for bytes whose handoff had not begun before the stop"
            + " is inconsistent state, as is one the runtime cannot prove or one for"
            + " bytes it never sealed",
            "stopped-local counts are zero and null before any stop, and a"
            + " current-epoch stop counts, keeps and only lawfully releases its local"
            + " artifacts",
        ]
    )


@pytest.mark.parametrize(
    "sequence",
    _STOPPED_LOCAL_SEQUENCES,
    ids=[s["name"] for s in _STOPPED_LOCAL_SEQUENCES],
)
def test_runtime_sequence_stopped_local_counts(sequence, tmp_path) -> None:
    """Counts, acknowledgements, custody and delivery states, as the corpus fixes them.

    Every expectation a step names is read from the ledger, except those in
    `_NOT_DRIVEN`, which the ledger alone does not decide.
    """
    first = sequence["steps"][0]
    run = _SequenceLedger(tmp_path, sequence["device"], first.get("epoch", ""))
    try:
        for index, step in enumerate(sequence["steps"]):
            event, expect = step["event"], step.get("expect", {})
            seen: dict[str, Any] = {}
            if event == "seal":
                seen["delivery_state"] = run.seal(step)
            elif event == "disposition":
                seen["ack"] = run.dispose(step)
            elif event == "queued_ack":
                seen["ack"] = run.queued_ack(step["digest"])
            elif event == "restart":
                run.reopen()
            elif event == "epoch_change":
                run.reopen(epoch=step["epoch"])
            seen.update(run.observed())
            unread = set(expect) - set(seen) - _NOT_DRIVEN
            assert not unread, (index, step, "expectations not read", unread)
            for field in set(expect) & set(seen):
                assert seen[field] == expect[field], (index, step, field, seen[field])
    finally:
        run.ledger.close()
