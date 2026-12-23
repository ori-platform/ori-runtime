# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The `tier_c_declined` payload of evidence/v3, *Declined Tier C proposals*.

Built from the proposal row and its settled safe-default intent as the store
recorded them, never from present state. A row that cannot yield a payload the
contract admits is refused here, so the producer never signs one a verifier
rejects under rules 20 to 24.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from typing import Final

from ori.utils.strict_json import unique_members

DECLINED_EVENT_TYPE: Final = "TIER_C_DECLINED"

_REGISTRY: Final = "registry_credential"
_TOKEN: Final = "offline_token"

#: Per decision, the replied_by kinds it admits; empty where it is forbidden.
DECLINED_DECISIONS: Final[Mapping[str, frozenset[str]]] = {
    "rejected": frozenset({_REGISTRY}),
    "proposal_expired": frozenset(),
    "proposal_aborted_restart": frozenset(),
    "approval_binding_changed": frozenset({_REGISTRY, _TOKEN}),
    "proposal_blocked_uncertain_outcome": frozenset({_REGISTRY, _TOKEN}),
}

#: The outcomes a safe-default intent settles in, and what each attests.
SETTLED_OUTCOMES: Final[Mapping[str, bool]] = {"executed": True, "failed": False}

_PROPOSAL_ID = re.compile(r"[A-Z0-9]{8}")
_CREDENTIAL_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_IDENTITY_EPOCH = re.compile(r"[A-Za-z0-9+/]{21}[AQgw]==")
_CHANNELS: Final = frozenset({"sms", "whatsapp", "lan_ed25519"})
_FORBIDDEN_CATEGORIES: Final = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
_INTEGER_MAX: Final = 9007199254740991

JsonValue = str | int | bool | dict[str, "JsonValue"]


class DeclinedUnavailableError(Exception):
    """The proposal's record cannot yield a conforming `tier_c_declined` payload."""


def _name(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or any(
            unicodedata.category(ch) in _FORBIDDEN_CATEGORIES or ch == "\x7f"
            for ch in value
        )
    ):
        raise DeclinedUnavailableError(f"{field} is not a conforming name")
    return value


def _proposed(raw: object) -> dict[str, JsonValue]:
    """The authority snapshot's action, outcome and zone, as the proposal holds it."""
    try:
        snapshot = json.loads(str(raw or ""), object_pairs_hook=unique_members())
    except json.JSONDecodeError as exc:
        raise DeclinedUnavailableError(
            "the proposal's authority snapshot is not readable"
        ) from exc
    if not isinstance(snapshot, dict):
        raise DeclinedUnavailableError(
            "the proposal's authority snapshot is not an object"
        )
    zone_id = snapshot.get("zone_id")
    if not isinstance(zone_id, str) or not zone_id.strip():
        raise DeclinedUnavailableError("proposed.zone_id is empty")
    return {
        "action": _name(snapshot.get("action"), "proposed.action"),
        "outcome": _name(snapshot.get("outcome"), "proposed.outcome"),
        "zone_id": zone_id,
    }


def _replied_by(
    proposal: Mapping[str, object], admits: frozenset[str]
) -> dict[str, JsonValue]:
    """The reply of record the proposal's decision holds."""
    if str(proposal.get("offline_token_id") or ""):
        if _TOKEN not in admits:
            raise DeclinedUnavailableError(
                "an offline token cannot carry this decision"
            )
        return {"kind": _TOKEN}
    credential_id = proposal.get("admitted_credential_id")
    epoch = proposal.get("admitted_identity_epoch")
    revision = proposal.get("admitted_registry_revision")
    channel = proposal.get("ingress_channel")
    if (
        not isinstance(credential_id, str)
        or _CREDENTIAL_ID.fullmatch(credential_id) is None
        or not isinstance(epoch, str)
        or _IDENTITY_EPOCH.fullmatch(epoch) is None
        or not isinstance(revision, int)
        or isinstance(revision, bool)
        or not 1 <= revision <= _INTEGER_MAX
        or channel not in _CHANNELS
    ):
        raise DeclinedUnavailableError(
            "the decision records no conforming reply of record"
        )
    return {
        "kind": _REGISTRY,
        "credential_id": credential_id,
        "identity_epoch": epoch,
        "registry_revision": revision,
        "channel": str(channel),
    }


def declined_payload(
    proposal: Mapping[str, object], *, late: bool
) -> dict[str, JsonValue]:
    """The signed payload for one declined proposal whose safe default settled.

    *proposal* is the store's declined-proposal row: the proposal's columns, the
    intent's ``safe_default_intent_action`` and ``safe_default_outcome``. With
    *late*, a process other than the one that committed the decision writes it.

    Raises:
        DeclinedUnavailableError: when the row cannot yield a conforming payload.
    """
    decision = str(proposal.get("decision_state") or "")
    admits = DECLINED_DECISIONS.get(decision)
    if admits is None:
        raise DeclinedUnavailableError(f"{decision!r} is not a declined decision")
    proposal_id = str(proposal.get("proposal_id") or "")
    if _PROPOSAL_ID.fullmatch(proposal_id) is None:
        raise DeclinedUnavailableError("proposal_id is not a conforming identifier")
    executed = SETTLED_OUTCOMES.get(str(proposal.get("safe_default_outcome") or ""))
    if executed is None:
        raise DeclinedUnavailableError("the safe-default intent has not settled")
    payload: dict[str, JsonValue] = {
        "kind": "tier_c_declined",
        "attestation": "reconciled_late" if late else "at_emission",
        "proposal_id": proposal_id,
        "decision": decision,
        "proposed": _proposed(proposal.get("authority_json")),
        "safe_default": {
            "action": _name(
                proposal.get("safe_default_intent_action"), "safe_default.action"
            ),
            "executed": executed,
        },
    }
    if admits:
        payload["replied_by"] = _replied_by(proposal, admits)
    return payload
