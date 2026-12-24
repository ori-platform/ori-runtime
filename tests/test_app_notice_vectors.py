# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""app-notice/v1's corpus, driven through the runtime's builder, store and publisher.

`store_sequences` are the gateway's store and `cursor_cases` an application's
read of it: no runtime code decides either, and each is named so here. A notice
case refused for its payload alone is one the runtime never writes, and its
publisher is held to that; the gateway judges it.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.gateway.app_notice_publisher import (
    ACK_WAIT_S,
    HANDOVER_BOUND_MS,
    AppNoticePublisher,
)
from ori.gateway.payload_bounds import APP_NOTICE, APP_NOTICE_ACK, fits
from ori.security.app_notice_record import (
    CALLER_MEMBERS,
    TEXT_MAX_BYTES,
    AppNoticeRecordError,
    build_app_notice_record,
)
from ori.security.gateway_messages import canonical_gateway_json
from ori.security.payload_members import APP_NOTICE_ACK_MEMBERS
from tests.test_app_notices import DEVICE, Rig, open_rig, outcomes

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "app_notice" / "app-notice-v1.json"
    ).read_text()
)
KEY = Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"ori.app_notice.vectors.v1\x00report key").digest()
)
RAW = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
NOTICES = {case["name"]: case for case in CORPUS["notice_cases"]}

#: Passed by the gateway, and not a record the runtime's builder writes: one
#: carries a signature the gateway does not judge.
NOT_THE_BUILDERS = {"signature_not_judged"}
#: Refused by a member the caller supplies, so the builder must refuse it.
BUILDER_REFUSES = {
    name
    for name in NOTICES
    if name.startswith(("text_", "created_at_", "class_", "notice_"))
    and NOTICES[name]["answer"] == "malformed"
} | {"record_store_epoch_bad_form", "record_id_zero", "record_id_over_top"}
#: Refused in what the runtime writes itself, never takes from a caller: the
#: payload's members, the record's `v`, `kind`, `key_identity` and shape. The
#: gateway judges these; the builder and publisher are shown to write them right.
GATEWAY_ONLY = {
    name
    for name, case in NOTICES.items()
    if case["answer"] != "passes" and name not in BUILDER_REFUSES
}


def _record(case: dict[str, Any]) -> dict[str, Any]:
    return json.loads(case["record"])


def _members(record: dict[str, Any]) -> dict[str, Any]:
    flat = {**record, **record["body"]}
    return {name: flat.get(name) for name in CALLER_MEMBERS}


def _build(members: dict[str, Any]) -> bytes:
    return build_app_notice_record(members, public_key=RAW, sign=KEY.sign)


def _passing() -> list[str]:
    return [
        name
        for name, case in NOTICES.items()
        if case["answer"] == "passes" and name not in NOT_THE_BUILDERS
    ]


@pytest.mark.parametrize("name", _passing())
def test_the_builder_rebuilds_every_passing_record_byte_for_byte(name: str) -> None:
    record = NOTICES[name]["record"]
    assert _build(_members(json.loads(record))) == record.encode("utf-8")


@pytest.mark.parametrize("name", sorted(BUILDER_REFUSES - {"class_missing"}))
def test_the_builder_refuses_every_member_the_gateway_would(name: str) -> None:
    signed: list[bytes] = []

    def sign(message: bytes) -> bytes:
        signed.append(message)
        return KEY.sign(message)

    with pytest.raises(AppNoticeRecordError):
        build_app_notice_record(
            _members(_record(NOTICES[name])), public_key=RAW, sign=sign
        )
    assert signed == []


def test_a_record_missing_a_member_is_never_built() -> None:
    assert "class" not in _record(NOTICES["class_missing"])["body"]
    members = _members(_record(NOTICES["example"]))
    for name in CALLER_MEMBERS:
        with pytest.raises(AppNoticeRecordError):
            _build({k: v for k, v in members.items() if k != name})
    with pytest.raises(AppNoticeRecordError):
        _build({**members, "seq": 1})


def test_every_notice_case_is_accounted_for() -> None:
    assert {
        "signatures_not_array",
        "v_two",
        "v_zero",
        "v_string",
        "v_float",
        "v_true",
        "v_missing",
        "message_type_other",
        "alert_id_short",
        "alert_id_long",
        "alert_id_bad_char",
        "alert_id_missing",
        "alert_id_not_string",
        "alert_id_before_version",
        "device_id_not_string",
        "record_missing",
        "record_not_string",
        "record_b64_unpadded",
        "record_b64_url_alphabet",
        "record_b64_padding_bits",
        "record_not_json",
        "record_not_object",
        "record_not_canonical",
        "record_other_kind",
        "record_other_device",
        "record_other_alert_id",
        "record_member_missing",
        "record_member_extra",
        "record_v_two",
        "record_key_identity_bad_form",
        "record_kind_not_string",
        "record_body_not_object",
        "body_seq",
        "body_received_at",
    } == GATEWAY_ONLY
    accounted = set(_passing()) | NOT_THE_BUILDERS | BUILDER_REFUSES | GATEWAY_ONLY
    assert accounted == set(NOTICES)


async def test_the_publisher_writes_the_example_notice_around_its_record(
    tmp_path: Path,
) -> None:
    """The payload a gateway-only case breaks is written in the example's form."""
    example = NOTICES["example"]["notice"]
    async with open_rig(tmp_path) as rig:
        await rig.raise_notice()
        await rig.publish()
        (payload,) = rig.payloads()
    assert set(payload) == set(example) | {"auth"}
    record = base64.b64decode(payload["record_b64"], validate=True)
    assert base64.b64encode(record).decode() == payload["record_b64"]
    decoded = json.loads(record)
    assert canonical_gateway_json(decoded).encode() == record
    assert set(decoded) == set(_record(NOTICES["example"]))
    assert set(decoded["body"]) == set(_record(NOTICES["example"])["body"])
    assert (payload["v"], payload["message_type"]) == (1, "app_notice")
    assert payload["device_id"] == decoded["device_id"] == DEVICE
    assert payload["alert_id"] == decoded["body"]["alert_id"]
    assert (decoded["v"], decoded["kind"]) == (1, "app_notice")


async def _observe(rig: Rig, publisher: AppNoticePublisher, token: str) -> None:
    """One `observed` token, as the runtime meets it."""
    if token in ("no_acknowledgement", "past_24_hours"):
        past = token == "past_24_hours"
        rig.time.advance(HANDOVER_BOUND_MS / 1000 if past else ACK_WAIT_S)
        await publisher.record_silence()
        if publisher.connected:
            await publisher.publish_due(rig.client)
    elif token in ("switch_off", "switch_on"):
        rig.switch = token == "switch_on"
    elif token == "publication_left":
        rig.connect()
        assert await rig.publish() == 1
    else:
        await publisher.handle_ack(rig.ack(token))


@pytest.mark.parametrize("case", CORPUS["outcome_cases"], ids=lambda c: c["name"])
async def test_every_outcome_case_records_what_the_contract_records(
    case: dict[str, Any], tmp_path: Path
) -> None:
    assert set(case["observed"]) <= {
        "accepted",
        "refused",
        "no_acknowledgement",
        "past_24_hours",
        "switch_off",
        "switch_on",
        "publication_did_not_leave",
        "publication_left",
    }
    observed = list(case["observed"])
    leaves = observed[:1] != ["publication_did_not_leave"]
    if not leaves:
        observed = observed[1:]
    async with open_rig(tmp_path) as rig:
        rig.switch = case["switch"] == "on"
        await rig.raise_notice()
        if leaves:
            await rig.publish()
        else:  # the broker is unreachable
            rig.publisher._session = None
            await rig.publisher.record_silence()  # the service's first pass
        for token in observed:
            await _observe(rig, rig.publisher, token)
        assert await outcomes(rig.store) == case["recorded"]


def test_the_defined_members_are_the_runtimes() -> None:
    defined = CORPUS["defined_members"]
    assert sorted(APP_NOTICE_ACK_MEMBERS) == defined[APP_NOTICE_ACK]
    assert {"alert_id", "auth", "device_id", "message_type", "record_b64", "v"} <= set(
        defined[APP_NOTICE]
    )


async def test_the_largest_notice_is_the_corpuss_and_fits(tmp_path: Path) -> None:
    assert CORPUS["bounds"]["text_bytes"] == TEXT_MAX_BYTES
    async with open_rig(tmp_path, device_id="d" * 128) as rig:
        largest = _build(
            {
                "device_id": "d" * 128,
                "store_epoch": "f" * 32,
                "record_id": 2**53 - 1,
                "alert_id": "a" * 64,
                "notice": "optional",
                "class": "c" * 32,
                "text": "\x01" * TEXT_MAX_BYTES,
                "created_at_ms": 2**53 - 1,
            }
        )
        # What the builder can write longest, in the publisher's own envelope.
        rig.auth_signs_at(2**53 - 1)
        await rig.raise_notice(alert_id="a" * 64)
        row = (await rig.store.open_app_notices())[0]
        await rig.replace_record(row["record_id"], largest)
        payload = await rig.publisher._payload(row)
    assert payload is not None and fits(APP_NOTICE, payload)
    assert len(payload) == CORPUS["largest_bytes"]["notice"]
    assert CORPUS["largest_bytes"]["acknowledgement"] <= 4096


def test_the_gateway_and_application_cases_are_named_not_run() -> None:
    assert [case["name"] for case in CORPUS["store_sequences"]], "the gateway's store"
    assert [case["name"] for case in CORPUS["cursor_cases"]], "an application's cursor"
    assert set(CORPUS) == {
        "contract",
        "note",
        "bounds",
        "largest_bytes",
        "defined_members",
        "notice_cases",
        "outcome_cases",
        "store_sequences",
        "cursor_cases",
    }
