# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The consumer's arrival boundary: decide the presented artifacts over the record.

Under the acceptance lock: the record is read (a corrupt one, or a missing one
on an occupied installation, refuses), the presented provisioning document is
decided as retained when its `config` member is the accepted one's and as an
arrival otherwise, and a changed set is committed once. A refused presented
document stops the start in every posture; the previous accepted document does
not stay in force (runtime-config-orchestration/v1, *Application And Partial
Failure*). This module is the record's only writer.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from ori.config._fields import ConfigValidationError
from ori.config._provisioning import ProvisioningDocument, decide_provisioning_document
from ori.config_set._commit import commit_record
from ori.config_set.lock import DEFAULT_WAIT_S, AcceptanceLock, acquire
from ori.config_set.record import BindingPosition, Corrupt, Latched, Missing, occupied
from ori.config_set.transitions import (
    BindingArrival,
    Decision,
    Fresh,
    ProvisioningArrival,
    RecordBoundError,
    SetState,
    actuation_licensed,
    as_record,
    binding_freshness,
    binding_predecessor,
    compose_binding,
    decide_provisioning,
    inventory_mismatch,
    start_outcome,
)
from ori.security.commissioning.anchors import AnchorError
from ori.security.config_anchors_v2 import load_config_anchors

Outcome = Literal["start", "start_degraded", "refuse", "anchor_collision", "shared_key"]

_PROVISIONING_ACCEPTED = frozenset({"accepted", "legacy_accepted"})


@dataclass(frozen=True)
class SetView:
    """What the set reports after a start or an arrival."""

    provisioning_generation: int | None
    binding_generation: int | None
    pending_binding_generation: int | None
    binding_seq: int | None
    binding_supersedes: str | None
    latched: bool
    actuation: bool
    inventory_mismatch: bool


@dataclass(frozen=True)
class StartReport:
    """The start's outcome, the presented document's verdict, and the set after."""

    outcome: Outcome
    verdict: str | None
    reason: str
    state: SetState | None
    view: SetView | None
    document: ProvisioningDocument | None = None


def view_of(state: SetState) -> SetView:
    """The set view a consumer reports; the derived legacy document is generation 1."""
    accepted = pending = None
    generation: int | None = None
    if not isinstance(state, Fresh):
        accepted, pending = state.accepted, state.pending
        if isinstance(state, Latched):
            generation = state.provisioning.generation
        elif state.legacy_document:
            generation = 1
    return SetView(
        provisioning_generation=generation,
        binding_generation=accepted.inventory_generation if accepted else None,
        pending_binding_generation=pending.inventory_generation if pending else None,
        binding_seq=accepted.binding_seq if accepted else None,
        binding_supersedes=accepted.supersedes if accepted else None,
        latched=isinstance(state, Latched),
        actuation=actuation_licensed(state),
        inventory_mismatch=inventory_mismatch(state),
    )


def declares_actuating_hardware(data: dict[str, Any]) -> bool:
    """`actions.relay.gpio_pin` is present: the inventory the binding must cover."""
    actions = data.get("actions")
    relay = actions.get("relay") if isinstance(actions, dict) else None
    return isinstance(relay, dict) and relay.get("gpio_pin") is not None


def _anchor_refusal() -> tuple[Outcome, str] | None:
    try:
        load_config_anchors()
    except AnchorError as exc:
        reason = str(exc).split(":", 1)[0]
        if reason in ("anchor_collision", "shared_key"):
            return reason, str(exc)  # type: ignore[return-value]
        return "refuse", str(exc)
    return None


def _state_under(
    lock: AcceptanceLock, runtime_state: tuple[Path, ...]
) -> SetState | str:
    """The record's state, or why the start refuses."""
    read = lock.read()
    if isinstance(read, Corrupt):
        return f"the configuration record is refused: {read.reason}"
    if isinstance(read, Missing):
        if occupied(lock.directory, runtime_state):
            return (
                "the configuration record is missing on an occupied installation; "
                "it is never read as unlatched"
            )
        return Fresh()
    return read


def _arrival(document: ProvisioningDocument) -> ProvisioningArrival:
    device = document.as_signed.get("device", {}) if document.as_signed else {}
    return ProvisioningArrival(
        device_id=str(document.data.get("device", {}).get("id", "")),
        legacy=document.legacy,
        generation=int(device.get("inventory_generation", 1))
        if not document.legacy
        else 1,
        config_sha256=document.config_sha256,
    )


def _decide_document(
    state: SetState, config_path: str
) -> tuple[Decision | None, ProvisioningDocument | None, str]:
    retained = state.provisioning.config_sha256 if isinstance(state, Latched) else ""
    try:
        document = decide_provisioning_document(
            config_path, retained_config_sha256=retained
        )
    except ConfigValidationError as exc:
        return Decision(getattr(exc, "verdict", "malformed"), state), None, str(exc)
    return decide_provisioning(state, _arrival(document)), document, ""


def _refused(reason: str, verdict: str | None = None) -> StartReport:
    return StartReport("refuse", verdict, reason, None, None)


async def accept_presented(
    *,
    directory: Path,
    config_path: str,
    runtime_state: tuple[Path, ...],
    hardened: bool,
    wait_s: float = DEFAULT_WAIT_S,
) -> StartReport:
    """Decide the presented provisioning document at start and commit the set."""
    collided = await asyncio.to_thread(_anchor_refusal)
    if collided is not None:
        return StartReport(collided[0], None, collided[1], None, None)
    async with acquire(directory, wait_s=wait_s) as lock:
        state = await asyncio.to_thread(_state_under, lock, runtime_state)
        if isinstance(state, str):
            return _refused(state)
        if not os.path.lexists(config_path):
            return StartReport(
                "refuse",
                None,
                "no provisioning document is presented",
                state,
                view_of(state),
            )
        try:
            decision, document, reason = await asyncio.to_thread(
                _decide_document, state, config_path
            )
        except RecordBoundError as exc:
            return _refused(str(exc))
        assert decision is not None
        if decision.verdict not in _PROVISIONING_ACCEPTED or document is None:
            return StartReport(
                "refuse",
                decision.verdict,
                reason or f"the presented document is refused: {decision.verdict}",
                state,
                view_of(state),
            )
        after = decision.state
        if after != state or isinstance(state, Fresh):
            record = as_record(after, _arrival(document).device_id)
            await asyncio.to_thread(commit_record, lock, record)
    outcome = start_outcome(
        after,
        document_accepted=True,
        hardware=declares_actuating_hardware(document.data),
        hardened=hardened,
    )
    return StartReport(
        outcome,
        decision.verdict,
        "",
        after,
        view_of(after),
        document,
    )


async def load_set(
    *, directory: Path, runtime_state: tuple[Path, ...], wait_s: float = DEFAULT_WAIT_S
) -> SetState | str:
    """The accepted set as durable state holds it, or why a start would refuse.

    Read-only: it decides no presented artifact and writes nothing.
    """
    async with acquire(directory, wait_s=wait_s) as lock:
        return await asyncio.to_thread(_state_under, lock, runtime_state)


async def accept_binding(
    *,
    directory: Path,
    arrival: BindingArrival,
    revision: Callable[[BindingPosition | None], str | None],
    wait_s: float = DEFAULT_WAIT_S,
) -> Decision:
    """Decide a binding that passed its own stages before freshness, and commit it.

    *revision* is the binding contract's retained-zone revision check, given the
    predecessor the set names; it returns that contract's verdict or None.
    Raises `RecordBoundError` for another device's record and `ValueError` for a
    record the start would refuse.
    """
    async with acquire(directory, wait_s=wait_s) as lock:
        state = await asyncio.to_thread(_state_under, lock, ())
        if isinstance(state, str):
            raise ValueError(state)
        stale = binding_freshness(state, arrival)
        if stale is not None:
            return Decision(stale, state)
        refused = revision(binding_predecessor(state))
        if refused is not None:
            return Decision(refused, state)
        decision = compose_binding(state, arrival)
        if decision.state != state:
            record = as_record(decision.state, arrival.device_id)
            await asyncio.to_thread(commit_record, lock, record)
        return decision
