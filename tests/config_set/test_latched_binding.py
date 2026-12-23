# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Under the latch, store presence alone never establishes an accepted position.

The binding loader with the runtime's own commit against the record, then the
start's licence check, over a real state store and record.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from ori.config import ConfigValidationError
from ori.config_set import start as start_module
from ori.config_set.location import record_directory
from ori.config_set.lock import AcceptanceLock
from ori.config_set.record import (
    RECORD_NAME,
    AcceptedProvisioning,
    BindingPosition,
    Latched,
    Record,
    Unlatched,
    encode,
    read_record,
)
from ori.runtime._config_set_wiring import binding_commit, held_set, withhold_unlicensed
from ori.security.commissioning.binding import canonical_hash
from ori.security.commissioning.loader import CommissioningState
from ori.state.store import StateStore
from tests.commissioning.signing import EPHEMERAL_SEED, restated_in_v3
from tests.commissioning.test_loader import (
    ACCEPT,
    ACCEPT_HASH,
    CTX,
    _envelope,
    _load,
    _write,
)

DEVICE = CTX["device_id"]
Y = BindingPosition(1, ACCEPT_HASH.removeprefix("sha256:"), 7, None)
LATCHED = Latched(DEVICE, AcceptedProvisioning(7, "d" * 64))


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


def _hold(record: Record) -> bytes:
    directory = record_directory()
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    (directory / RECORD_NAME).write_bytes(encode(record))
    return (directory / RECORD_NAME).read_bytes()


def _held_bytes() -> bytes:
    return (record_directory() / RECORD_NAME).read_bytes()


async def _rows(store: StateStore) -> tuple[Any, ...]:
    return (
        await store.get_commissioned_binding_in_force(),
        await store.commissioned_binding_history(),
        await store.get_provisional_binding(),
    )


async def _start(tmp_path: Path, store: StateStore) -> CommissioningState:
    """The commissioning stage as the runtime runs it: decide, then license."""
    state = await _load(tmp_path, store, commit=binding_commit())
    withhold_unlicensed(state, await held_set())
    return state


async def _store_holds_y(tmp_path: Path, store: StateStore) -> None:
    """Y retained in force by the store alone, as before the record existed."""
    _write(tmp_path, _envelope())
    assert (await _load(tmp_path, store)).in_force is not None


async def test_a_store_only_binding_over_a_latched_record_is_not_licensed(
    tmp_path: Path, store: StateStore
) -> None:
    """(a) Y retained before the latch, beside a latched record naming no binding."""
    await _store_holds_y(tmp_path, store)
    before = _hold(LATCHED)
    rows = await _rows(store)

    state = await _start(tmp_path, store)

    assert state.in_force is None and not state.actuation_licensed
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "composition",
        "not_accepted",
    )
    assert _held_bytes() == before
    assert await _rows(store) == rows


async def test_a_crash_after_the_first_binding_after_the_latch_stays_unlicensed(
    tmp_path: Path, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(b) The store write lands and the record commit is lost: the next start
    cannot tell this from (a), and refuses it the same way."""
    before = _hold(LATCHED)
    real_commit = start_module.commit_record
    cut = {"armed": True}

    def _commit(lock: AcceptanceLock, record: Record) -> None:
        if cut["armed"]:
            cut["armed"] = False
            raise OSError("simulated power cut at the record commit")
        real_commit(lock, record)

    monkeypatch.setattr(start_module, "commit_record", _commit)
    _write(tmp_path, _envelope())
    with pytest.raises(ConfigValidationError, match="simulated power cut"):
        await _start(tmp_path, store)
    assert _held_bytes() == before
    in_force = await store.get_commissioned_binding_in_force()
    assert in_force is not None and in_force["canonical_hash"] == ACCEPT_HASH
    rows = await _rows(store)

    state = await _start(tmp_path, store)

    assert state.in_force is None and not state.actuation_licensed
    assert _held_bytes() == before
    assert await _rows(store) == rows


async def test_an_unlatched_record_still_records_the_store_only_binding(
    tmp_path: Path, store: StateStore
) -> None:
    """(c) Ruling B's repair, before the latch."""
    await _store_holds_y(tmp_path, store)
    _hold(Unlatched(DEVICE, legacy_document=True))

    state = await _start(tmp_path, store)

    assert state.in_force is not None and state.actuation_licensed
    assert read_record(record_directory()) == Unlatched(
        DEVICE, legacy_document=True, accepted=Y
    )


async def test_a_latched_record_naming_the_binding_keeps_it_in_force(
    tmp_path: Path, store: StateStore
) -> None:
    """(d) Record-named idempotence under the latch: nothing is committed."""
    await _store_holds_y(tmp_path, store)
    before = _hold(Latched(DEVICE, AcceptedProvisioning(7, "d" * 64), accepted=Y))
    rows = await _rows(store)

    state = await _start(tmp_path, store)

    assert state.in_force is not None and state.actuation_licensed
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "accepted",
        "accepted",
    )
    assert _held_bytes() == before
    assert await _rows(store) == rows


async def test_a_fresh_arrival_after_the_latch_is_accepted_and_licensed(
    tmp_path: Path, store: StateStore
) -> None:
    """(e) An empty store and a latched record: Y arrives and passes both checks."""
    _hold(LATCHED)
    _write(tmp_path, _envelope())

    state = await _start(tmp_path, store)

    assert state.in_force is not None and state.actuation_licensed
    stored = read_record(record_directory())
    assert isinstance(stored, Latched) and stored.accepted == Y
    in_force = await store.get_commissioned_binding_in_force()
    assert in_force is not None and in_force["canonical_hash"] == ACCEPT_HASH


def _revision_of_y() -> dict[str, Any]:
    """Binding 2, superseding Y with both legs taken after it."""
    binding = copy.deepcopy(ACCEPT["binding"])
    binding["binding_seq"], binding["supersedes"] = 2, ACCEPT_HASH
    for zone in binding["zones"]:
        zone["proof"]["performed_at_ms"] += 3_600_000
        zone["proof"]["control_path"]["performed_at_ms"] += 3_600_000
    return restated_in_v3(binding, EPHEMERAL_SEED)


async def test_a_crash_while_a_revision_is_accepted_under_the_latch_stays_unlicensed(
    tmp_path: Path, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(b') The same window for a later revision: Z supersedes the accepted Y,
    the store write lands, the record commit is lost."""
    _hold(LATCHED)
    _write(tmp_path, _envelope())
    assert (await _start(tmp_path, store)).actuation_licensed
    before = _held_bytes()
    revision = _revision_of_y()
    real_commit = start_module.commit_record
    cut = {"armed": True}

    def _commit(lock: AcceptanceLock, record: Record) -> None:
        if cut["armed"]:
            cut["armed"] = False
            raise OSError("simulated power cut at the record commit")
        real_commit(lock, record)

    monkeypatch.setattr(start_module, "commit_record", _commit)
    _write(tmp_path, revision)
    with pytest.raises(ConfigValidationError, match="simulated power cut"):
        await _start(tmp_path, store)
    in_force = await store.get_commissioned_binding_in_force()
    assert in_force is not None
    assert in_force["canonical_hash"] == canonical_hash(revision["binding"])
    rows = await _rows(store)

    state = await _start(tmp_path, store)

    assert state.in_force is None and not state.actuation_licensed
    assert _held_bytes() == before
    assert await _rows(store) == rows
