# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Start's configuration set: the presented document and binding decided against the record.

The configuration stage runs first, so the record's first commit lands before
the state store or the evidence key exists. Every refusal, the record's
location, lock and commit included, is a `ConfigValidationError` that stops the
start in every posture. The commissioning stage decides a presented binding
against the record too (`binding_commit`), and the binding in force licenses
actuation only while the record accepts that same binding (`withhold_unlicensed`).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path

from ori.config import Config, ConfigValidationError
from ori.config_set.location import RecordLocationError, record_location
from ori.config_set.occupancy import installation_state
from ori.config_set.record import BindingPosition, Latched
from ori.config_set.start import accept_binding, accept_presented, load_set
from ori.config_set.transitions import (
    BindingArrival,
    Fresh,
    RecordBoundError,
    SetState,
    actuation_licensed,
)
from ori.security.commissioning.binding import AcceptedBinding
from ori.security.commissioning.loader import (
    BindingCommit,
    CommissioningState,
    Verdict,
)
from ori.utils.time_utils import now_ms

_DIGEST_PREFIX = "sha256:"


async def accept_configuration(
    config_path: str, *, admit: Callable[[Config], None]
) -> Config:
    """The configuration this start runs on, once the record has accepted it.

    *admit* holds the start's host checks; they run on the decided Config
    before the record is committed, so a host refusal commits nothing.
    """
    try:
        location = record_location()
    except RecordLocationError as exc:
        raise ConfigValidationError(f"the configuration record: {exc}") from None
    runtime_state = await asyncio.to_thread(installation_state, location, config_path)
    # The record holds no binding positions until the binding loader commits
    # them, so report.outcome's actuation gate is not read here: the binding in
    # force gates actuation at the commissioning stage.
    report = await accept_presented(
        directory=location.directory,
        config_path=config_path,
        runtime_state=runtime_state,
        admit=admit,
    )
    if report.config is None:
        raise ConfigValidationError(
            report.reason or f"the presented document is refused: {report.verdict}"
        )
    return report.config


def _hex(digest: str) -> str:
    """A binding digest (`sha256:<hex>`) as the record holds it."""
    return digest.removeprefix(_DIGEST_PREFIX)


def binding_position(binding: AcceptedBinding) -> BindingPosition:
    return BindingPosition(
        binding_seq=binding.binding_seq,
        canonical_hash=_hex(binding.canonical_hash),
        inventory_generation=binding.inventory_generation,
        supersedes=_hex(binding.supersedes) if binding.supersedes else None,
    )


def _record_directory() -> Path:
    try:
        return record_location().directory
    except RecordLocationError as exc:
        raise ConfigValidationError(f"the configuration record: {exc}") from None


def binding_commit() -> BindingCommit:
    """Decide a verified binding against the record, under its lock."""
    directory = _record_directory()

    async def _commit(
        binding: AcceptedBinding, retain: Callable[[], Awaitable[None]]
    ) -> str:
        try:
            decision = await accept_binding(
                directory=directory,
                arrival=BindingArrival(binding.device_id, binding_position(binding)),
                # The binding's own verifier has already applied its revision
                # rules over the store's newest retained binding, the body of
                # the predecessor the record names whenever the two agree; when
                # they do not, the record's own freshness refuses.
                revision=lambda _predecessor: None,
                retain=retain,
            )
        except (RecordBoundError, ValueError) as exc:
            raise ConfigValidationError(f"the configuration record: {exc}") from None
        return decision.verdict

    return _commit


async def held_set() -> SetState:
    """The configuration set as the record holds it, after this start's commits."""
    state = await load_set(directory=_record_directory(), runtime_state=())
    if isinstance(state, str):
        raise ConfigValidationError(state)
    return state


def withhold_unlicensed(commissioning: CommissioningState, held: SetState) -> None:
    """Drop the binding in force unless the record licenses that same binding.

    The cause is reported as the last verdict, at stage `composition`.
    """
    binding = commissioning.in_force
    if binding is None:
        return
    digest = _hex(binding.canonical_hash)
    accepted = None if isinstance(held, Fresh) else held.accepted
    recorded = accepted is not None and accepted.canonical_hash == digest
    if recorded and actuation_licensed(held):
        return
    if recorded:
        reason = "inventory_mismatch"
    elif (
        isinstance(held, Latched)
        and held.withdrawn is not None
        and held.withdrawn.canonical_hash == digest
    ):
        reason = "withdrawn"
    else:
        reason = "not_accepted"
    commissioning.last_verdict = Verdict(
        "composition", reason, binding.binding_seq, now_ms()
    )
    commissioning.in_force = None
