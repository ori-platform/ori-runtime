# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The consumer's arrival boundary: decide the presented artifacts over the record.

Under the acceptance lock: the record is read (a corrupt one, or a missing one
on an occupied installation, refuses), the presented provisioning document is
decided as retained when its `config` member is the accepted one's and as an
arrival otherwise, and a changed set is committed once. A refused presented
document stops the start in every posture; the previous accepted document does
not stay in force (runtime-config-orchestration/v1, *Application And Partial
Failure*). The record is committed only for a document accepted whole: its
own stages, freshness and the latch, and every rule `Config.load` applies to
it, production posture's verified signature included. This module is the record's only
writer.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from ori.config._config import Config
from ori.config._fields import ConfigValidationError
from ori.config._posture import requires_production_posture
from ori.config._provisioning import ProvisioningDocument, decide_provisioning_document
from ori.config_set._commit import commit_record
from ori.config_set.lock import DEFAULT_WAIT_S, AcceptanceLock, RecordLockError, acquire
from ori.config_set.record import (
    RETIRED,
    TEMPORARY,
    AcceptedProvisioning,
    BindingPosition,
    Corrupt,
    Latched,
    Missing,
    occupants,
    read_retired,
    require_device_id,
)
from ori.config_set.transitions import (
    BindingArrival,
    Decision,
    Fresh,
    ProvisioningArrival,
    RecordBoundError,
    SetState,
    actuation_licensed,
    as_record,
    decide_binding,
    decide_provisioning,
    inventory_mismatch,
    start_outcome,
)
from ori.security.commissioning.anchors import AnchorError
from ori.security.config_anchors_v2 import load_config_anchors
from ori.utils.path_utils import shown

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
    # The configuration the start runs on: the one decided here, never reloaded.
    config: Config | None = None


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
        message = f"the anchor set is refused: {exc}"
        if reason in ("anchor_collision", "shared_key"):
            return reason, message  # type: ignore[return-value]
        return "refuse", message
    return None


def _state_under(
    lock: AcceptanceLock, runtime_state: tuple[Path, ...]
) -> SetState | str:
    """The record's state, or why the start refuses."""
    read = lock.read()
    if isinstance(read, Corrupt):
        return f"the configuration record is refused: {read.reason}"
    if isinstance(read, Missing):
        retired = _retired_only(lock)
        if isinstance(retired, str):
            return retired
        if retired:
            return Fresh(retired)
        held = occupants(lock.directory, runtime_state)
        if held:
            return (
                "the configuration record is missing on an occupied installation "
                f"({', '.join(shown(path) for path in held)}); it is never read "
                "as unlatched"
            )
        return Fresh()
    return read


def _retired_only(lock: AcceptanceLock) -> frozenset[str] | str:
    """The retired device_ids when the record directory holds retired records
    and nothing else but the writer's temporaries; empty otherwise, or why a
    retired record is refused. The store and evidence key a retired identity
    left stay, so they do not occupy the installation then."""
    names = [n for n in os.listdir(lock.directory_fd) if not TEMPORARY.match(n)]
    if not names or not all(RETIRED.match(name) for name in names):
        return frozenset()
    retired: set[str] = set()
    for name in names:
        record = read_retired(lock.directory_fd, name)
        if isinstance(record, Corrupt):
            return f"the configuration record is refused: {record.reason}"
        retired.add(record.device_id)
    return frozenset(retired)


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


def _unholdable(arrival: ProvisioningArrival) -> str | None:
    """Why the record could not hold *arrival*, checked before any transition."""
    try:
        require_device_id(arrival.device_id)
        if not arrival.legacy:
            AcceptedProvisioning(arrival.generation, arrival.config_sha256)
    except ValueError as exc:
        return f"the presented document is refused: malformed: {exc}"
    return None


@dataclass(frozen=True)
class _Decided:
    verdict: str | None
    state: SetState
    reason: str = ""
    document: ProvisioningDocument | None = None
    config: Config | None = None


def _decide_document(state: SetState, config_path: str) -> _Decided:
    """The presented document's verdict, accepted only when accepted whole."""
    retained = state.provisioning.config_sha256 if isinstance(state, Latched) else ""
    try:
        document = decide_provisioning_document(
            config_path, retained_config_sha256=retained
        )
    except ConfigValidationError as exc:
        return _Decided(getattr(exc, "verdict", "malformed"), state, str(exc))
    arrival = _arrival(document)
    unholdable = _unholdable(arrival)
    if unholdable is not None:
        return _Decided("malformed", state, unholdable)
    decision = decide_provisioning(state, arrival)
    if decision.verdict not in _PROVISIONING_ACCEPTED:
        return _Decided(decision.verdict, state)
    try:
        config = Config.load(config_path, provisioning=document)
    except ConfigValidationError as exc:
        # A refusal after the document's own stages names no contract verdict.
        return _Decided(None, state, str(exc))
    return _Decided(decision.verdict, decision.state, "", document, config)


def presented_state(state: SetState, config_path: str) -> SetState | str:
    """The set after the start decides *config_path* over *state*, or why it refuses.

    Read-only, for the installer's and delivery's pre-checks under the lock.
    The start's anchor-set and host checks are not run here.
    """
    try:
        decided = _decide_document(state, config_path)
    except RecordBoundError as exc:
        return str(exc)
    if decided.config is None:
        return decided.reason or f"the presented document is refused: {decided.verdict}"
    return decided.state


def candidate_refusal(state: SetState, config_path: str) -> str | None:
    """Why the start would refuse *config_path* presented over *state*, or None."""
    after = presented_state(state, config_path)
    return after if isinstance(after, str) else None


def _refused(reason: str, verdict: str | None = None) -> StartReport:
    return StartReport("refuse", verdict, reason, None, None)


async def accept_presented(
    *,
    directory: Path,
    config_path: str,
    runtime_state: tuple[Path, ...],
    hardened: bool | None = None,
    admit: Callable[[Config], None] | None = None,
    replacing: Callable[[Config], Awaitable[None]] | None = None,
    wait_s: float = DEFAULT_WAIT_S,
) -> StartReport:
    """Decide the presented provisioning document at start and commit the set.

    *admit* runs on the decided Config before the commit, under the lock; a
    `ConfigValidationError` it raises refuses the document. *replacing* runs
    last before the commit when the record directory holds only retired
    records, so it has completed before a new identity is ever recorded, and
    runs again at the next start if this one stops first. *hardened*
    defaults to the decided Config's posture. Every refusal is a `refuse`
    report, the record directory's and the commit's included; nothing is
    committed for a refused document.
    """
    collided = await asyncio.to_thread(_anchor_refusal)
    if collided is not None:
        return StartReport(collided[0], None, collided[1], None, None)
    try:
        return await _accept_under_lock(
            directory, config_path, runtime_state, hardened, admit, replacing, wait_s
        )
    except (RecordLockError, OSError) as exc:
        return _refused(f"the configuration record cannot be held: {exc}")


async def _accept_under_lock(
    directory: Path,
    config_path: str,
    runtime_state: tuple[Path, ...],
    hardened: bool | None,
    admit: Callable[[Config], None] | None,
    replacing: Callable[[Config], Awaitable[None]] | None,
    wait_s: float,
) -> StartReport:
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
            decided = await asyncio.to_thread(_decide_document, state, config_path)
        except RecordBoundError as exc:
            return _refused(str(exc))
        document = decided.document
        if decided.config is None or document is None:
            return StartReport(
                "refuse",
                decided.verdict,
                decided.reason
                or f"the presented document is refused: {decided.verdict}",
                state,
                view_of(state),
            )
        try:
            if admit is not None:
                admit(decided.config)
            if replacing is not None and isinstance(state, Fresh) and state.retired:
                await replacing(decided.config)
        except ConfigValidationError as exc:
            return StartReport(
                "refuse", None, str(exc), state, view_of(state), document
            )
        after = decided.state
        if after != state or isinstance(state, Fresh):
            record = as_record(after, _arrival(document).device_id)
            await asyncio.to_thread(commit_record, lock, record)
    outcome = start_outcome(
        after,
        document_accepted=True,
        hardware=declares_actuating_hardware(document.data),
        hardened=hardened
        if hardened is not None
        else requires_production_posture(
            device=decided.config.device, security=decided.config.security
        ),
    )
    return StartReport(
        outcome,
        decided.verdict,
        "",
        after,
        view_of(after),
        document,
        decided.config,
    )


@contextlib.asynccontextmanager
async def holding_set(
    *,
    directory: Path,
    runtime_state: tuple[Path, ...],
    service_uid: int | None = None,
    wait_s: float = DEFAULT_WAIT_S,
) -> AsyncGenerator[SetState | str, None]:
    """The accepted set, or why a start would refuse, with the lock held throughout.

    For the installer's and delivery's pre-checks: they decide over the set and
    replace a presented artifact under the lock, and never write the record.
    """
    async with acquire(directory, wait_s=wait_s, service_uid=service_uid) as lock:
        yield await asyncio.to_thread(_state_under, lock, runtime_state)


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
    retain: Callable[[], Awaitable[None]] | None = None,
    store_in_force: bool = False,
    wait_s: float = DEFAULT_WAIT_S,
) -> Decision:
    """Decide a binding that passed its own stages before freshness, and commit it.

    The decision is `decide_binding`'s; *revision* is the binding contract's
    retained-zone revision check, given the predecessor the set names, and
    *store_in_force* marks the store's binding in force presented again.
    *retain* writes an `accepted` binding's body to the state store under the
    lock, before its position is committed. Raises `RecordBoundError` for
    another device's record, and `ValueError` for a record the start would
    refuse or a record directory that cannot be locked, read or written.
    """
    try:
        return await _bind_under_lock(
            directory, arrival, revision, retain, store_in_force, wait_s
        )
    except (RecordLockError, OSError) as exc:
        raise ValueError(f"the configuration record cannot be held: {exc}") from None


async def _bind_under_lock(
    directory: Path,
    arrival: BindingArrival,
    revision: Callable[[BindingPosition | None], str | None],
    retain: Callable[[], Awaitable[None]] | None,
    store_in_force: bool,
    wait_s: float,
) -> Decision:
    async with acquire(directory, wait_s=wait_s) as lock:
        state = await asyncio.to_thread(_state_under, lock, ())
        if isinstance(state, str):
            raise ValueError(state)
        decision = decide_binding(
            state, arrival, revision, store_in_force=store_in_force
        )
        if decision.verdict == "accepted" and retain is not None:
            await retain()
        if decision.state != state:
            record = as_record(decision.state, arrival.device_id)
            await asyncio.to_thread(commit_record, lock, record)
        return decision
