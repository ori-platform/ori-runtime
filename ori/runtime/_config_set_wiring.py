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
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path

from ori.config import Config, ConfigValidationError
from ori.config_set.location import RecordLocationError, record_location
from ori.config_set.lock import RecordLockError
from ori.config_set.occupancy import installation_state
from ori.config_set.start import accept_binding, accept_presented, load_set
from ori.config_set.transitions import (
    BindingArrival,
    BindingVerdict,
    RecordBoundError,
    SetState,
    binding_position,
    binding_verdict,
    withheld,
)
from ori.security.commissioning.binding import AcceptedBinding
from ori.security.commissioning.loader import (
    BindingCommit,
    CommissioningState,
    Verdict,
)
from ori.state.store import StateStore
from ori.utils.sqlite_utils import database_present
from ori.utils.time_utils import now_ms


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
    # report.outcome's actuation gate is not read here: the record licenses the
    # binding in force at the commissioning stage (withhold_unlicensed).
    report = await accept_presented(
        directory=location.directory,
        config_path=config_path,
        runtime_state=runtime_state,
        admit=admit,
        replacing=_drop_retired_identity_reports,
    )
    if report.config is None:
        raise ConfigValidationError(
            report.reason or f"the presented document is refused: {report.verdict}"
        )
    return report.config


async def _drop_retired_identity_reports(config: Config) -> None:
    """Drop the alert reports and open app notices a retired identity left in
    the store this start is about to run on, before the new one is recorded.

    An absent store is left absent, for the store stage's reset check.
    """
    path = str(config.database_path)
    if not await asyncio.to_thread(database_present, path):
        return
    # Opened as the store stage opens it a moment later.
    store = StateStore(db_path=path, allow_history_rebuild=True, create=False)
    try:
        try:
            await store.open()
            await store.drop_retired_identity_reports()
        finally:
            await store.close()
    except (sqlite3.Error, OSError, RuntimeError) as exc:
        raise ConfigValidationError(
            "the retired identity's alert reports could not be dropped, so the "
            f"new identity is not recorded: {exc}; start again to retry"
        ) from exc


def _record_directory() -> Path:
    try:
        return record_location().directory
    except RecordLocationError as exc:
        raise ConfigValidationError(f"the configuration record: {exc}") from None


def binding_commit() -> BindingCommit:
    """Decide a verified binding against the record, under its lock."""
    directory = _record_directory()

    async def _commit(
        binding: AcceptedBinding,
        retain: Callable[[], Awaitable[None]],
        *,
        store_in_force: bool = False,
    ) -> BindingVerdict:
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
                store_in_force=store_in_force,
            )
            return binding_verdict(decision.verdict)
        except (RecordBoundError, ValueError) as exc:
            raise ConfigValidationError(f"the configuration record: {exc}") from None

    return _commit


async def held_set() -> SetState:
    """The configuration set as the record holds it, after this start's commits."""
    try:
        state = await load_set(directory=_record_directory(), runtime_state=())
    except (RecordLockError, OSError) as exc:
        raise ConfigValidationError(
            f"the configuration record cannot be held: {exc}"
        ) from None
    if isinstance(state, str):
        raise ConfigValidationError(state)
    return state


def withhold_unlicensed(commissioning: CommissioningState, held: SetState) -> None:
    """Drop the binding in force unless the record licenses that same binding.

    The cause is the last verdict, at stage `composition`, replacing any
    earlier one, whether or not a document was presented at this start.
    """
    binding = commissioning.in_force
    if binding is None:
        return
    reason = withheld(held, binding_position(binding).canonical_hash)
    if reason is None:
        return
    commissioning.last_verdict = Verdict(
        "composition", reason, binding.binding_seq, now_ms()
    )
    commissioning.in_force = None
