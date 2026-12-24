# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Decide a DevicePolicy payload under device-policy/v4.

Every path a payload reaches the runtime by (the direct fetch, APPLY_POLICY by
reference, the stored policy at load) is decided here, in the contract's order:
form, signature set, signature, recipient, then skew and version. The first
refusal is raised as `PolicyRefusedError` with the contract's reason; nothing of
the payload is used before every step passes.
"""

from __future__ import annotations

import enum
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from ori.policy.device_policy import DevicePolicy
from ori.security.signature_suite import (
    Policy,
    SignatureSetRefusedError,
    check_policy,
    component_verifies,
    parse_signature_set,
    signing_input,
)
from ori.utils.strict_json import unique_members

DOMAIN: Final = b"ori.device_policy.v4"
#: The signature-suite purpose a device policy is signed under.
PURPOSE: Final = "device_policy"
#: The kept policy this release operates under for the purpose: step S1.
DEVICE_POLICY_POLICY: Final = Policy(
    generation=1,
    accepted=frozenset({"ed25519", "ml-dsa-65"}),
    required=frozenset({"ed25519"}),
)

_STRINGS: Final = ("tier", "site_id", "device_id")
_BOOLEANS: Final = ("relay_b_enabled", "relay_c_enabled", "cloud_llm_enabled")
_INTEGERS: Final = ("valid_until", "policy_version", "issued_at", "timestamp")


class PolicyRefusedError(Exception):
    """A payload refused at *stage* for *code*; the policy in force stays."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        stage: str = "fetch",
        policy_version: int | None = None,
        payload_timestamp: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.policy_version = policy_version
        self.payload_timestamp = payload_timestamp


class FloorUnavailable(enum.Enum):
    """The version floor for the recipient cannot be read, or is corrupt."""

    UNAVAILABLE = "unavailable"


#: The floor for the configured recipient: its version, None when no policy
#: has been applied for it under v4, or unavailable.
VersionFloor = int | None | FloorUnavailable


@dataclass(frozen=True)
class Recipient:
    """The runtime's own configured `device.site_id` and `device.id`."""

    site_id: str
    device_id: str


@dataclass(frozen=True)
class Freshness:
    """Step 5's skew window. A stored policy is decided with none."""

    now_s: int
    max_clock_skew_s: int


def decode_payload(raw: bytes | str) -> object:
    """The JSON value of a carried payload; anything unparseable is `malformed`."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        return json.loads(text, object_pairs_hook=unique_members())
    except (ValueError, RecursionError) as exc:
        raise _refuse("form", "malformed", f"payload is not JSON: {exc}") from None


def decide_device_policy(
    payload: object,
    *,
    anchor: Mapping[str, bytes],
    policy: Policy,
    recipient: Recipient,
    floor: VersionFloor,
    freshness: Freshness | None,
) -> DevicePolicy:
    """Steps 1 to 5 of device-policy/v4's Verification, then v3's cap rule.

    *anchor* is the commercial key set by identifier; *freshness* None decides
    a stored policy, whose skew is not checked.
    """
    body, message = _check_form(payload)
    components = _check_signature_set(body["signatures"], policy)
    data = signing_input(components, message)
    if not all(
        (key := anchor.get(name)) is not None
        and component_verifies(name, key, signature, data)
        for name, signature in components
    ):
        raise _refuse("signature", "bad_signature", "a component does not verify")
    if (
        not recipient.site_id
        or body["site_id"] != recipient.site_id
        or body["device_id"] != recipient.device_id
    ):
        raise _refuse(
            "recipient", "wrong_recipient", "the payload names another site or device"
        )
    version = body["policy_version"]
    timestamp = body["timestamp"]
    if (
        freshness is not None
        and abs(freshness.now_s - timestamp) > freshness.max_clock_skew_s
    ):
        raise _refuse(
            "skew",
            "stale_timestamp",
            "policy payload timestamp is outside allowed skew window",
            version,
            timestamp,
        )
    if isinstance(floor, FloorUnavailable):
        raise _refuse(
            "version",
            "floor_unavailable",
            "the version floor cannot be read",
            version,
            timestamp,
        )
    if floor is not None and version < floor:
        raise _refuse(
            "version",
            "below_floor",
            f"policy_version {version} is below the floor {floor}",
            version,
            timestamp,
        )
    return _policy_from(body, version, timestamp)


def _check_form(payload: object) -> tuple[dict[str, Any], bytes]:
    """Step 1: the payload and its message, or `malformed`."""
    if not isinstance(payload, dict):
        raise _refuse("form", "malformed", "payload is not a JSON object")
    if "signature" in payload:
        raise _refuse("form", "malformed", "payload carries v3's signature member")
    typed = (
        ("signatures", list),
        *((name, str) for name in _STRINGS),
        *((name, bool) for name in _BOOLEANS),
    )
    for name, kind in typed:
        if not isinstance(payload.get(name), kind):
            raise _refuse(
                "form", "malformed", f"{name} is absent or not {kind.__name__}"
            )
    for name in _INTEGERS:
        value = payload.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise _refuse("form", "malformed", f"{name} is absent or not an integer")
    unsigned = {k: v for k, v in payload.items() if k != "signatures"}
    try:
        _require_serializable(payload)
        canonical = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except (RecursionError, ValueError, UnicodeEncodeError) as exc:
        raise _refuse(
            "form", "malformed", f"payload has no signed bytes: {exc}"
        ) from None
    return payload, DOMAIN + b"\0" + canonical


def _require_serializable(value: object) -> None:
    """Every number an integer, and every string UTF-8, `signatures` included.

    Member names and the signed members' strings are also held to UTF-8 when
    the canonical bytes are encoded.
    """
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, list):
        for item in value:
            _require_serializable(item)
    elif isinstance(value, dict):
        for item in value.values():
            _require_serializable(item)
    elif value is not None and not isinstance(value, int):
        raise ValueError(f"{type(value).__name__} is not an integer, string or null")


def _check_signature_set(
    value: object, policy: Policy
) -> tuple[tuple[str, bytes], ...]:
    """Step 2: the suite's set checks under the kept policy."""
    try:
        components = parse_signature_set(value)
        check_policy(components, policy)
    except SignatureSetRefusedError as exc:
        raise _refuse("signature_set", exc.reason, exc.reason) from None
    return components


def _policy_from(body: dict[str, Any], version: int, timestamp: int) -> DevicePolicy:
    """v3's fields, after step 5; an alert cap below -1 is refused here."""
    caps: dict[str, int | None] = {}
    for name in ("alert_sms_monthly_cap", "alert_whatsapp_monthly_cap"):
        cap = body.get(name)
        if cap is not None and (
            not isinstance(cap, int) or isinstance(cap, bool) or cap < -1
        ):
            raise _refuse(
                "payload",
                "invalid_payload",
                f"{name} must be null, -1, or non-negative",
                version,
                timestamp,
            )
        caps[name] = cap
    alerts = body.get("alerts")
    return DevicePolicy(
        tier=body["tier"],
        relay_b_enabled=body["relay_b_enabled"],
        relay_c_enabled=body["relay_c_enabled"],
        cloud_llm_enabled=body["cloud_llm_enabled"],
        valid_until=body["valid_until"],
        policy_version=version,
        issued_at=body["issued_at"],
        signature=",".join(body["signatures"]),
        alert_sms_monthly_cap=caps["alert_sms_monthly_cap"],
        alert_whatsapp_monthly_cap=caps["alert_whatsapp_monthly_cap"],
        alerts=dict(alerts) if isinstance(alerts, dict) else {},
        app_notices=body.get("app_notices") is True,
    )


def _refuse(
    stage: str,
    code: str,
    detail: str,
    policy_version: int | None = None,
    payload_timestamp: int | None = None,
) -> PolicyRefusedError:
    return PolicyRefusedError(
        code,
        detail,
        stage=stage,
        policy_version=policy_version,
        payload_timestamp=payload_timestamp,
    )
