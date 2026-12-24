# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""app-notice/v1's record: one notice, sealed and signed once.

The record is gateway-cloud-hop/v2's, of kind `app_notice`. This module refuses
any member outside its form, so the runtime never signs a record the gateway
or the cloud service would refuse for its members.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable, Mapping

from ori.security.alert_delivery_record import (
    MANDATORY_NOTICES,
    MAX_INTEGER,
    NOTICES,
)
from ori.security.gateway_messages import canonical_gateway_json
from ori.security.posture import key_identity
from ori.security.signature_suite import signing_input

KIND = "app_notice"
SIGNING_DOMAIN = b"ori.record_relay.app_notice.v1\x00"
TEXT_MAX_BYTES = 512
#: What a caller supplies; the builder adds `v`, `kind`, `key_identity` and
#: `signatures`.
CALLER_MEMBERS = frozenset(
    {
        "device_id",
        "store_epoch",
        "record_id",
        "alert_id",
        "notice",
        "class",
        "text",
        "created_at_ms",
    }
)
ALERT_ID = re.compile(r"[A-Za-z0-9_-]{16,64}")
_DEVICE_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_STORE_EPOCH = re.compile(r"[0-9a-f]{32}")
_CLASS = re.compile(r"[a-z][a-z0-9_]{0,31}")


class AppNoticeRecordError(ValueError):
    """A member v1 refuses; no record is signed."""


def _matched(name: str, value: object, pattern: re.Pattern[str]) -> str:
    if not (isinstance(value, str) and pattern.fullmatch(value)):
        raise AppNoticeRecordError(f"{name} is outside v1's form")
    return value


def _integer(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AppNoticeRecordError(f"{name} is not an integer")
    if not 1 <= value <= MAX_INTEGER:
        raise AppNoticeRecordError(f"{name} is outside its bounds")
    return value


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise AppNoticeRecordError("text is not a string")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise AppNoticeRecordError("text is not UTF-8") from exc
    if not 1 <= size <= TEXT_MAX_BYTES:
        raise AppNoticeRecordError("text is outside its bounds")
    return value


def _notice_and_class(notice: object, alert_class: object) -> tuple[str, str | None]:
    if not isinstance(notice, str) or notice not in NOTICES:
        raise AppNoticeRecordError("notice is outside v1's vocabulary")
    if alert_class is None:
        return notice, None
    if notice in MANDATORY_NOTICES:
        raise AppNoticeRecordError("a mandatory notice has no class")
    return notice, _matched("class", alert_class, _CLASS)


def build_app_notice_record(
    members: Mapping[str, object],
    *,
    public_key: bytes,
    sign: Callable[[bytes], bytes],
) -> bytes:
    """The signed record's canonical bytes, exactly as carried.

    Raises :class:`AppNoticeRecordError` for anything v1 refuses. *sign* is the
    report key's Ed25519 signer and *public_key* its raw 32 bytes.
    """
    if set(members) != CALLER_MEMBERS:
        raise AppNoticeRecordError("the members are not exactly the record's")
    notice, alert_class = _notice_and_class(members["notice"], members["class"])
    record: dict[str, object] = {
        "v": 1,
        "kind": KIND,
        "device_id": _matched("device_id", members["device_id"], _DEVICE_ID),
        "store_epoch": _matched("store_epoch", members["store_epoch"], _STORE_EPOCH),
        "record_id": _integer("record_id", members["record_id"]),
        "key_identity": key_identity(public_key),
        "body": {
            "alert_id": _matched("alert_id", members["alert_id"], ALERT_ID),
            "notice": notice,
            "class": alert_class,
            "text": _text(members["text"]),
            "created_at_ms": _integer("created_at_ms", members["created_at_ms"]),
        },
    }
    message = SIGNING_DOMAIN + canonical_gateway_json(record).encode("utf-8")
    signature = sign(signing_input((("ed25519", b""),), message))
    if len(signature) != 64:
        raise AppNoticeRecordError("an Ed25519 signature is 64 bytes")
    record["signatures"] = ["ed25519:" + base64.b64encode(signature).decode("ascii")]
    return canonical_gateway_json(record).encode("utf-8")
