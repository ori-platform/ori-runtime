# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""alert-delivery's records: their members, canonical bytes and signature.

The runtime signs one record for each observation of a provider submission and
one snapshot of each withholding tally. This module builds a record and refuses
any member outside its version's forms (v1, or v3 with the `app` channel), and any pair of members its relation rules
refuse, so the runtime never signs a record a receiver would refuse for its
members. It reads no state and grants nothing: callers supply the members and
the signer.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from ori.security.posture import key_identity

SIGNING_DOMAIN = b"ori.alert_delivery.v1\x00"
ENROLMENT_DOMAIN = b"ori.report_key_enrolment.v1\x00"
ENROLMENT_PURPOSE = "alert_delivery_report"
KIND_SUBMISSION = "submission"
KIND_TALLY = "withheld_tally"
NOTICES = frozenset({"optional", "tier_d", "protection_degraded"})
MANDATORY_NOTICES = frozenset({"tier_d", "protection_degraded"})
#: The record versions the runtime signs, each with its channels.
V1 = 1
V3 = 3
CHANNELS = {
    V1: frozenset({"sms", "whatsapp"}),
    V3: frozenset({"sms", "whatsapp", "app"}),
}
#: The channels a monthly cap names; `capped` applies to no other.
CAPPED_CHANNELS = CHANNELS[V1]
OUTCOMES = frozenset({"accepted", "failed", "unconfirmed"})
REASONS = frozenset({"disabled", "capped"})
MAX_INTEGER = 2**53 - 1

_DETAILS: dict[str, frozenset[str | None]] = {
    "accepted": frozenset({None}),
    "failed": frozenset(
        {"provider_refused", "provider_reported_failure", "not_submitted", None}
    ),
    "unconfirmed": frozenset({"timeout_after_submit", "response_unreadable", None}),
}
ALL_DETAILS = frozenset(code for codes in _DETAILS.values() for code in codes)
#: (observation_seq, prior_outcome) -> the outcomes that step permits.
TRANSITIONS: dict[tuple[int, str | None], frozenset[str]] = {
    (1, None): OUTCOMES,
    (2, "unconfirmed"): frozenset({"accepted", "failed"}),
    (2, "accepted"): frozenset({"failed"}),
    (3, "accepted"): frozenset({"failed"}),
}

#: The members a caller supplies for each kind; the builder adds `v`,
#: `key_identity` and `signature`.
CALLER_MEMBERS = {
    KIND_SUBMISSION: frozenset(
        {
            "kind",
            "device_id",
            "alert_id",
            "notice",
            "class",
            "channel",
            "delivery_attempt_id",
            "attempt_seq",
            "attempted_at_ms",
            "observation_seq",
            "prior_outcome",
            "outcome",
            "detail",
            "issued_at_ms",
        }
    ),
    KIND_TALLY: frozenset(
        {
            "kind",
            "device_id",
            "channel",
            "class",
            "reason",
            "month",
            "count",
            "issued_at_ms",
        }
    ),
}

_DEVICE_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_-]{16,64}")
_CLASS = re.compile(r"[a-z][a-z0-9_]{0,31}")
_MONTH = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])")
_KEY_IDENTITY = re.compile(r"sha256:[0-9a-f]{64}")
NONCE = re.compile(r"(?:[0-9a-f]{2}){16,32}")


def report_month(at_ms: int) -> str:
    """The UTC calendar month of a signing-clock value, `YYYY-MM`."""
    return datetime.fromtimestamp(at_ms / 1000, tz=UTC).strftime("%Y-%m")


def previous_month(month: str) -> str:
    """The calendar month before *month*, `YYYY-MM`."""
    year, number = (int(part) for part in month.split("-"))
    return f"{year - 1}-12" if number == 1 else f"{year}-{number - 1:02d}"


class AlertDeliveryRecordError(ValueError):
    """A member, or a relation of members, v1 refuses; no record is signed."""


def _text(name: str, value: object, pattern: re.Pattern[str]) -> str:
    if not (isinstance(value, str) and value.isascii() and pattern.fullmatch(value)):
        raise AlertDeliveryRecordError(f"{name} is outside v1's form")
    return value


def _integer(name: str, value: object, upper: int = MAX_INTEGER) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AlertDeliveryRecordError(f"{name} is not an integer")
    if not 1 <= value <= upper:
        raise AlertDeliveryRecordError(f"{name} is outside its bounds")
    return value


def _one_of(name: str, value: object, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise AlertDeliveryRecordError(f"{name} is outside v1's vocabulary")
    return value


def _alert_class(value: object) -> str | None:
    return None if value is None else _text("class", value, _CLASS)


def checked_submission(
    members: Mapping[str, object], version: int = V1
) -> dict[str, object]:
    """The submission's members, every form and relation rule held, or raise."""
    outcome = _one_of("outcome", members.get("outcome"), OUTCOMES)
    prior = members.get("prior_outcome")
    if prior is not None:
        prior = _one_of("prior_outcome", prior, OUTCOMES)
    detail = members.get("detail")
    if detail is not None and (
        not isinstance(detail, str) or detail not in ALL_DETAILS
    ):
        raise AlertDeliveryRecordError("detail is outside v1's vocabulary")
    notice = _one_of("notice", members.get("notice"), NOTICES)
    alert_class = _alert_class(members.get("class"))
    observation_seq = _integer("observation_seq", members.get("observation_seq"), 3)
    record: dict[str, object] = {
        "v": version,
        "kind": KIND_SUBMISSION,
        "device_id": _text("device_id", members.get("device_id"), _DEVICE_ID),
        "alert_id": _text("alert_id", members.get("alert_id"), _OPAQUE_ID),
        "notice": notice,
        "class": alert_class,
        "channel": _one_of("channel", members.get("channel"), CHANNELS[version]),
        "delivery_attempt_id": _text(
            "delivery_attempt_id", members.get("delivery_attempt_id"), _OPAQUE_ID
        ),
        "attempt_seq": _integer("attempt_seq", members.get("attempt_seq")),
        "attempted_at_ms": _integer("attempted_at_ms", members.get("attempted_at_ms")),
        "observation_seq": observation_seq,
        "prior_outcome": prior,
        "outcome": outcome,
        "detail": detail,
        "issued_at_ms": _integer("issued_at_ms", members.get("issued_at_ms")),
    }
    if outcome not in TRANSITIONS.get((observation_seq, prior), frozenset()):
        raise AlertDeliveryRecordError("transition_refused")
    if notice in MANDATORY_NOTICES and alert_class is not None:
        raise AlertDeliveryRecordError("class_refused")
    if not detail_permitted(prior, outcome, detail):
        raise AlertDeliveryRecordError("detail_refused")
    return record


def detail_permitted(prior: str | None, outcome: str, detail: object) -> bool:
    """Whether *detail* is one v1 permits for *outcome* after *prior*."""
    if detail is not None and not isinstance(detail, str):
        return False
    if outcome not in _DETAILS or detail not in _DETAILS[outcome]:
        return False
    if prior == "accepted":
        return detail in (None, "provider_reported_failure")
    return detail != "provider_reported_failure"


def checked_tally(
    members: Mapping[str, object], version: int = V1
) -> dict[str, object]:
    """The tally's members, every form and relation rule held, or raise."""
    reason = _one_of("reason", members.get("reason"), REASONS)
    if reason == "capped" and members.get("channel") not in CAPPED_CHANNELS:
        raise AlertDeliveryRecordError("no cap names the channel")
    alert_class = _alert_class(members.get("class"))
    record: dict[str, object] = {
        "v": version,
        "kind": KIND_TALLY,
        "device_id": _text("device_id", members.get("device_id"), _DEVICE_ID),
        "channel": _one_of("channel", members.get("channel"), CHANNELS[version]),
        "class": alert_class,
        "reason": reason,
        "month": _text("month", members.get("month"), _MONTH),
        "count": _integer("count", members.get("count")),
        "issued_at_ms": _integer("issued_at_ms", members.get("issued_at_ms")),
    }
    if reason == "disabled" and alert_class is None:
        raise AlertDeliveryRecordError("class_refused")
    return record


def canonical(record: Mapping[str, object]) -> bytes:
    """Sorted compact JSON; every value is ASCII needing no escape."""
    return json.dumps(
        dict(record), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def build_record(
    members: Mapping[str, object],
    *,
    public_key: bytes,
    sign: Callable[[bytes], bytes],
    version: int = V1,
) -> bytes:
    """The signed record's canonical bytes at *version*, exactly as published.

    *members* carry `kind` and every member but `v`, `key_identity` and
    `signature`; *sign* is the report key's Ed25519 signer and *public_key* its
    raw 32 bytes. Raises :class:`AlertDeliveryRecordError` for anything v1
    refuses. Every input the key signs here carries the `ori.alert_delivery.v1`
    prefix.
    """
    kind = members.get("kind")
    if not isinstance(kind, str) or kind not in CALLER_MEMBERS:
        raise AlertDeliveryRecordError("kind is outside v1's vocabulary")
    if set(members) != CALLER_MEMBERS[kind]:
        raise AlertDeliveryRecordError("the members are not exactly the kind's")
    if kind == KIND_SUBMISSION:
        record = checked_submission(members, version)
    elif kind == KIND_TALLY:
        record = checked_tally(members, version)
    else:
        raise AlertDeliveryRecordError("kind is outside v1's vocabulary")
    identity = key_identity(public_key)
    if not _KEY_IDENTITY.fullmatch(identity):
        raise AlertDeliveryRecordError("key_identity is outside v1's form")
    record["key_identity"] = identity
    signature = sign(SIGNING_DOMAIN + canonical(record))
    if len(signature) != 64:
        raise AlertDeliveryRecordError("an Ed25519 signature is 64 bytes")
    record["signature"] = base64.b64encode(signature).decode("ascii")
    return canonical(record)


def build_enrolment_proof(
    *,
    device_id: str,
    nonce: str,
    public_key: bytes,
    sign: Callable[[bytes], bytes],
) -> tuple[bytes, bytes]:
    """The enrolment challenge's canonical bytes and their signature.

    alert-delivery/v1 *The enrolment proof*: the caller supplies only *nonce*,
    refused outside its form before anything is signed; the device, the key's
    identity and the purpose are the runtime's own. Every input the key signs
    here carries the `ori.report_key_enrolment.v1` prefix.
    """
    if not (isinstance(nonce, str) and nonce.isascii() and NONCE.fullmatch(nonce)):
        raise AlertDeliveryRecordError("nonce is outside v1's form")
    identity = key_identity(public_key)
    challenge = canonical(
        {
            "device_id": _text("device_id", device_id, _DEVICE_ID),
            "key_identity": _text("key_identity", identity, _KEY_IDENTITY),
            "nonce": nonce,
            "purpose": ENROLMENT_PURPOSE,
            "v": 1,
        }
    )
    signature = sign(ENROLMENT_DOMAIN + challenge)
    if len(signature) != 64:
        raise AlertDeliveryRecordError("an Ed25519 signature is 64 bytes")
    return challenge, signature
