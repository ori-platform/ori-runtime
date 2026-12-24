# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""alert-delivery's records corpora, v1's and v3's, driven through the runtime's producer.

Every record a receiver stores is rebuilt from its members by the runtime's
builder under the corpus's test key, byte for byte. Every record refused for
its members alone is one the builder refuses to sign.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.security.alert_delivery_record import (
    AlertDeliveryRecordError,
    build_record,
)
from ori.security.posture import key_identity

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "alert_delivery" / "alert-delivery-v1.json"
    ).read_text()
)
#: Receiver verdicts decided by a record's members and their relations alone.
MEMBER_REFUSALS = frozenset(
    {
        "malformed",
        "transition_refused",
        "class_refused",
        "detail_refused",
        "unsupported_version",
    }
)


def _keys() -> dict[str, Ed25519PrivateKey]:
    keys = {}
    for name, entry in CORPUS["test_keys"].items():
        label = entry.get("seed_label")
        if label is None:
            continue
        seed = hashlib.sha256(label.encode("ascii")).digest()
        key = Ed25519PrivateKey.from_private_bytes(seed)
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert key_identity(raw) == entry["key_identity"], name
        keys[entry["key_identity"]] = key
    return keys


KEYS = _keys()


def _members(record: dict[str, Any]) -> dict[str, Any]:
    return {
        name: value
        for name, value in record.items()
        if name not in {"v", "key_identity", "signature"}
    }


def _build(record: dict[str, Any], key: Ed25519PrivateKey) -> bytes:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return build_record(_members(record), public_key=raw, sign=key.sign)


def _stored_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in CORPUS["records"]
        if case["expected_receiver"] == "pass"
        and json.loads(case["record"]).get("key_identity") in KEYS
    ]


@pytest.mark.parametrize("case", _stored_cases(), ids=lambda c: c["name"])
def test_the_producer_rebuilds_every_stored_record_byte_for_byte(case) -> None:
    record = json.loads(case["record"])
    built = _build(record, KEYS[record["key_identity"]])
    assert built == case["record"].encode("ascii")


def test_the_stored_cases_cover_both_kinds_and_every_outcome() -> None:
    records = [json.loads(case["record"]) for case in _stored_cases()]
    assert {r["kind"] for r in records} == {"submission", "withheld_tally"}
    outcomes = {r["outcome"] for r in records if r["kind"] == "submission"}
    assert outcomes == {"accepted", "failed", "unconfirmed"}


def _member_refusals() -> list[dict[str, Any]]:
    cases = []
    for case in CORPUS["records"]:
        if case["expected_receiver"] not in MEMBER_REFUSALS:
            continue
        try:
            parsed = json.loads(case["record"])
        except ValueError:
            continue
        if isinstance(parsed, dict):
            cases.append(case)
    return cases


@pytest.mark.parametrize("case", _member_refusals(), ids=lambda c: c["name"])
def test_the_producer_refuses_to_sign_every_record_refused_for_its_members(
    case,
) -> None:
    """Refused, unless the defect lies only in a member the builder writes
    itself (`v`, `key_identity`, `signature`), which it then writes correctly."""
    record = json.loads(case["record"])
    built = _try_build(record, next(iter(KEYS.values())))
    if built is None:
        return
    assert built != case["record"].encode("ascii")
    assert _members(json.loads(built)) == _members(record)
    assert set(json.loads(built)) == set(record) | _BUILDER_MEMBERS


def test_the_member_refusals_cover_every_relation_rule() -> None:
    verdicts = {case["expected_receiver"] for case in _member_refusals()}
    assert {"transition_refused", "class_refused", "detail_refused"} <= verdicts


def _try_build(record: dict[str, Any], key: Ed25519PrivateKey) -> bytes | None:
    try:
        return _build(record, key)
    except AlertDeliveryRecordError:
        return None


_BUILDER_MEMBERS = {"v", "key_identity", "signature"}


@pytest.mark.parametrize(
    "case",
    [c for c in CORPUS["records"] if c["expected_receiver"] == "not_canonical"],
    ids=lambda c: c["name"],
)
def test_the_producer_never_emits_a_non_canonical_record(case) -> None:
    try:
        record = json.loads(case["record"])
    except ValueError:
        return
    built = _try_build(record, next(iter(KEYS.values())))
    assert built != case["record"].encode()


# ─── alert-delivery/v3 ───────────────────────────────────────────────────────

APP_CHANNEL = json.loads(
    (
        Path(__file__).parent / "vectors" / "alert_delivery" / "app-channel-v3.json"
    ).read_text()
)
#: The gateway's and a receiver's judgements of bytes the runtime never writes.
V3_READERS_ONLY = frozenset(
    {
        "not_canonical",
        "signature_invalid",
        "key_not_enrolled",
        "device_mismatch",
        "unsupported_version",
    }
)


def _v3_keys() -> dict[str, Ed25519PrivateKey]:
    keys = {}
    for entry in APP_CHANNEL["test_keys"].values():
        if entry.get("seed_label") is None:
            continue
        seed = hashlib.sha256(entry["seed_label"].encode("ascii")).digest()
        keys[entry["key_identity"]] = Ed25519PrivateKey.from_private_bytes(seed)
    return keys


V3_KEYS = _v3_keys()


@pytest.mark.parametrize("case", APP_CHANNEL["records"], ids=lambda c: c["name"])
def test_the_producer_signs_v3_records_as_the_corpus_judges_them(case) -> None:
    """A stored record is rebuilt byte for byte at its own `v`; one refused for
    its members is one the builder refuses at that `v`."""
    verdict = case["expected_receiver"]
    if verdict in V3_READERS_ONLY:
        return
    record = json.loads(case["record"])
    version = record["v"]
    if version not in (1, 3):
        assert verdict == "malformed", "`v` is the builder's own"
        return
    key = V3_KEYS.get(record["key_identity"], next(iter(V3_KEYS.values())))
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def build() -> bytes:
        return build_record(
            _members(record), public_key=raw, sign=key.sign, version=version
        )

    if verdict == "pass":
        assert build() == case["record"].encode("ascii")
        return
    with pytest.raises(AlertDeliveryRecordError):
        build()


def test_the_v3_corpus_reaches_app_on_both_kinds() -> None:
    stored = [
        json.loads(c["record"])
        for c in APP_CHANNEL["records"]
        if c["expected_receiver"] == "pass"
    ]
    assert {r["kind"] for r in stored if r["channel"] == "app"} == {
        "submission",
        "withheld_tally",
    }
    # How a receiver orders and reads the records it holds is its own.
    assert APP_CHANNEL["receiver_sequences"]
