# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The set's transitions under runtime-config-orchestration/v1, with no I/O.

Each function takes the record's state and an artifact that already passed
its own contract's stages (selection, signature, authority, content), and
returns the verdict and the state after it. Freshness, the latch, the
withdrawal at the crossing, pending bindings and the inventory invariant are
decided here and nowhere else, so the runtime's start and the installer's
pre-check reach the same verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from ori.config_set.record import (
    AcceptedProvisioning,
    BindingPosition,
    Latched,
    Record,
    Unlatched,
)


@dataclass(frozen=True)
class Fresh:
    """No record on a genuinely empty installation: unlatched, holding nothing."""


SetState = Fresh | Unlatched | Latched

StartOutcome = Literal["start", "start_degraded", "refuse"]


class RecordBoundError(Exception):
    """The record belongs to another device; re-identity goes through an empty root."""


@dataclass(frozen=True)
class ProvisioningArrival:
    """A provisioning document that passed its own stages."""

    device_id: str
    legacy: bool
    generation: int
    config_sha256: str


@dataclass(frozen=True)
class BindingArrival:
    """A binding that passed its own stages before freshness."""

    device_id: str
    position: BindingPosition


@dataclass(frozen=True)
class Decision:
    verdict: str
    state: SetState


def _bound(state: SetState, device_id: str) -> None:
    if not isinstance(state, Fresh) and state.device_id != device_id:
        raise RecordBoundError(
            f"the configuration record is bound to device {state.device_id!r}, "
            f"and the artifact names {device_id!r}"
        )


def _held(state: SetState) -> Unlatched | Latched | None:
    return None if isinstance(state, Fresh) else state


def _cross(
    state: Unlatched | None, device_id: str, accepted: AcceptedProvisioning
) -> Latched:
    """The first v2 document: latch, withdraw the binding held, apply a pending one at its generation."""
    held = state.accepted if state else None
    pending = state.pending if state else None
    applies = (
        pending is not None and pending.inventory_generation == accepted.generation
    )
    return Latched(
        device_id=device_id,
        provisioning=accepted,
        accepted=pending if applies else None,
        pending=None if applies else pending,
        withdrawn=held,
    )


def decide_provisioning(state: SetState, arrival: ProvisioningArrival) -> Decision:
    """Freshness by inventory generation, and the latch."""
    _bound(state, arrival.device_id)
    held = _held(state)
    if arrival.legacy:
        if isinstance(held, Latched):
            return Decision("legacy_refused", state)
        base = held or Unlatched(arrival.device_id)
        return Decision("legacy_accepted", replace(base, legacy_document=True))
    accepted = AcceptedProvisioning(arrival.generation, arrival.config_sha256)
    if not isinstance(held, Latched):
        return Decision("accepted", _cross(held, arrival.device_id, accepted))
    return _decide_latched(state, held, accepted)


def _decide_latched(
    state: SetState, held: Latched, accepted: AcceptedProvisioning
) -> Decision:
    current = held.provisioning
    if accepted.generation < current.generation:
        return Decision("stale", state)
    if accepted.generation == current.generation:
        if accepted.config_sha256 != current.config_sha256:
            return Decision("generation_reused", state)
        return Decision("accepted", state)
    pending = held.pending
    if pending is not None and pending.inventory_generation == accepted.generation:
        return Decision(
            "accepted",
            replace(held, provisioning=accepted, accepted=pending, pending=None),
        )
    return Decision("accepted", replace(held, provisioning=accepted))


def binding_predecessor(state: SetState) -> BindingPosition | None:
    """The binding a new one's `supersedes` and revision rules read."""
    held = _held(state)
    if held is None:
        return None
    if held.accepted is not None:
        return held.accepted
    return held.withdrawn if isinstance(held, Latched) else None


def _newest_seq(held: Unlatched | Latched | None) -> int | None:
    if held is None:
        return None
    slots = [held.accepted, held.pending]
    if isinstance(held, Latched):
        slots.append(held.withdrawn)
    seqs = [slot.binding_seq for slot in slots if slot is not None]
    return max(seqs) if seqs else None


def retained_binding(state: SetState, arrival: BindingArrival) -> str | None:
    """`accepted` or `inventory_ahead` for the set's own accepted or pending
    binding presented again, which changes nothing; None for any other."""
    held = _held(state)
    if held is not None and held.accepted == arrival.position:
        return "accepted"
    if held is not None and held.pending == arrival.position:
        return "inventory_ahead"
    return None


def binding_freshness(state: SetState, arrival: BindingArrival) -> str | None:
    """`stale`, or None: fresher than every retained binding, naming the predecessor."""
    _bound(state, arrival.device_id)
    newest = _newest_seq(_held(state))
    if newest is not None and arrival.position.binding_seq <= newest:
        return "stale"
    predecessor = binding_predecessor(state)
    expected = predecessor.canonical_hash if predecessor else None
    if arrival.position.supersedes != expected:
        return "stale"
    return None


def compose_binding(state: SetState, arrival: BindingArrival) -> Decision:
    """The inventory invariant, for a binding that passed freshness."""
    _bound(state, arrival.device_id)
    held = _held(state)
    binding = arrival.position
    if isinstance(held, Latched):
        current = held.provisioning.generation
        if binding.inventory_generation == current:
            return Decision("accepted", replace(held, accepted=binding, pending=None))
        if binding.inventory_generation > current:
            return Decision("inventory_ahead", replace(held, pending=binding))
        return Decision("inventory_behind", state)
    base = held or Unlatched(arrival.device_id)
    if base.legacy_document:
        # Before the latch no generation was allocated, so none is compared.
        return Decision("accepted", replace(base, accepted=binding, pending=None))
    return Decision("inventory_ahead", replace(base, pending=binding))


def actuation_licensed(state: SetState) -> bool:
    """A binding is accepted beside an accepted document and, once latched, at
    the accepted generation."""
    held = _held(state)
    if held is None or held.accepted is None:
        return False
    if isinstance(held, Latched):
        return held.accepted.inventory_generation == held.provisioning.generation
    # An unlatched record holds an accepted binding only beside a legacy document.
    return True


def inventory_mismatch(state: SetState) -> bool:
    """A latched set whose accepted binding names another generation."""
    held = _held(state)
    return (
        isinstance(held, Latched)
        and held.accepted is not None
        and held.accepted.inventory_generation != held.provisioning.generation
    )


def start_outcome(
    state: SetState, *, document_accepted: bool, hardware: bool, hardened: bool
) -> StartOutcome:
    """The startup table, after the anchor set and the presented document."""
    if not document_accepted:
        return "refuse"
    if hardware and not actuation_licensed(state):
        return "refuse" if hardened else "start_degraded"
    return "start"


def as_record(state: SetState, device_id: str) -> Record:
    """The record a state persists as; a fresh state persists unlatched."""
    held = _held(state)
    return held if held is not None else Unlatched(device_id)
