# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The record's format, reader, occupancy, lock and writer, attacked directly."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from ori.config_set import _commit, lock, record
from ori.config_set.record import (
    AcceptedProvisioning,
    BindingPosition,
    Corrupt,
    Latched,
    Missing,
    Unlatched,
    decode,
    encode,
    occupied,
    read_record,
)

H1, H2, H3 = ("1" * 64), ("2" * 64), ("3" * 64)


def _latched() -> Latched:
    return Latched(
        device_id="edge-1",
        provisioning=AcceptedProvisioning(7, "a" * 64),
        accepted=BindingPosition(4, H2, 7, H1),
        pending=BindingPosition(5, H3, 8, H2),
        withdrawn=BindingPosition(3, H1, 1, None),
    )


def _write(directory: Path, data: bytes) -> None:
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / "record.json").write_bytes(data)


def _resigned(members: dict[str, object]) -> bytes:
    """Members with a digest that matches them, so only the rule under test fails."""
    import hashlib

    body = {k: v for k, v in members.items() if k != "digest"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return json.dumps(
        {**body, "digest": hashlib.sha256(canonical.encode()).hexdigest()}
    ).encode()


@pytest.mark.parametrize(
    "state",
    [
        _latched(),
        Unlatched("edge-1"),
        Unlatched("edge-1", True, BindingPosition(3, H1, 1, None)),
    ],
)
def test_a_record_reads_back_as_written(state: record.Record, tmp_path: Path) -> None:
    _write(tmp_path / "set", encode(state))
    assert read_record(tmp_path / "set") == state


def test_a_flipped_digit_is_corrupt_not_a_valid_older_generation(
    tmp_path: Path,
) -> None:
    data = encode(_latched()).replace(b'"generation":7', b'"generation":6')
    _write(tmp_path / "set", data)
    assert isinstance(read_record(tmp_path / "set"), Corrupt)


@pytest.mark.parametrize(
    "edit",
    [
        lambda m: m.update(extra=1),
        lambda m: m.update(latched="yes"),
        lambda m: m.update(schema="ori.config-set-record.v2"),
        lambda m: m.update(device_id=""),
        lambda m: m["provisioning"].update(generation=True),
        lambda m: m["provisioning"].update(config_sha256="A" * 64),
        lambda m: m["bindings"].pop("pending"),
        lambda m: m["bindings"]["accepted"].update(binding_seq=0),
        # The accepted binding is no fresher than the withdrawn one.
        lambda m: m["bindings"]["accepted"].update(binding_seq=3),
        # Unlatched, yet holding an accepted v2 document or a withdrawn binding.
        lambda m: m.update(latched=False),
        lambda m: m.update(latched=False, provisioning=None),
        # Latched, yet holding the legacy document as accepted.
        lambda m: m.update(provisioning={"generation": 1, "legacy_derived": True}),
    ],
)
def test_every_defect_is_corrupt(edit: object, tmp_path: Path) -> None:
    members = json.loads(encode(_latched()))
    edit(members)  # type: ignore[operator]
    _write(tmp_path / "set", _resigned(members))
    assert isinstance(read_record(tmp_path / "set"), Corrupt)


@pytest.mark.parametrize(
    "legacy",
    [
        {"generation": 1, "legacy_derived": 1},
        {"generation": 1, "legacy_derived": 1.0},
        {"generation": 1.0, "legacy_derived": True},
        {"generation": True, "legacy_derived": True},
    ],
)
def test_the_legacy_derived_member_is_exactly_1_and_true(
    legacy: dict[str, object], tmp_path: Path
) -> None:
    members = json.loads(encode(Unlatched("edge-1", True)))
    members["provisioning"] = legacy
    _write(tmp_path / "set", _resigned(members))
    assert isinstance(read_record(tmp_path / "set"), Corrupt)


def test_a_repeated_member_is_corrupt_even_when_the_digest_matches(
    tmp_path: Path,
) -> None:
    """The digest covers the de-duplicated members, so only the repetition refuses."""
    data = encode(_latched())
    assert data.startswith(b"{")
    repeated = b'{"latched":true,' + data[1:]
    assert json.loads(repeated) == json.loads(data)
    _write(tmp_path / "set", repeated)
    assert isinstance(read_record(tmp_path / "set"), Corrupt)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff\xfe",
        b'{"schema": 1, "schema": 2}',
        b'{"generation": NaN}',
        b"[" * 100_000,
        b" " * (record.MAX_RECORD_BYTES + 1),
    ],
)
def test_unreadable_bytes_are_corrupt(data: bytes, tmp_path: Path) -> None:
    _write(tmp_path / "set", data)
    assert isinstance(read_record(tmp_path / "set"), Corrupt)


def test_a_symlinked_record_or_directory_is_corrupt(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    _write(elsewhere, encode(_latched()))
    linked_file = tmp_path / "set"
    linked_file.mkdir(mode=0o700)
    (linked_file / "record.json").symlink_to(elsewhere / "record.json")
    assert isinstance(read_record(linked_file), Corrupt)
    linked_dir = tmp_path / "linked"
    linked_dir.symlink_to(elsewhere)
    assert isinstance(read_record(linked_dir), Corrupt)


def test_a_record_that_is_not_a_regular_file_is_corrupt(tmp_path: Path) -> None:
    (tmp_path / "set" / "record.json").mkdir(parents=True)
    assert isinstance(read_record(tmp_path / "set"), Corrupt)


def test_occupancy(tmp_path: Path) -> None:
    directory, store = tmp_path / "set", tmp_path / "ori_state.db"
    assert read_record(directory) == Missing()
    assert not occupied(directory, (store,))
    directory.mkdir()
    assert not occupied(directory, (store,)), "an empty directory records nothing"
    (directory / ".record.json.1.tmp").write_bytes(b"")
    assert occupied(directory, (store,)), "a leftover temporary file is runtime state"
    (directory / ".record.json.1.tmp").unlink()
    writers = directory / ".record.json.0123456789abcdef.tmp"
    writers.write_bytes(b"")
    assert not occupied(directory, (store,)), "the writer's own temporary is no state"
    writers.unlink()
    store.write_bytes(b"")
    assert occupied(directory, (store,))


def test_the_next_commit_removes_a_temporary_a_crash_left(tmp_path: Path) -> None:
    directory = tmp_path / "set"
    directory.mkdir(mode=0o700)
    (directory / ".record.json.0123456789abcdef.tmp").write_bytes(b"{")
    (directory / ".record.json.1.tmp").write_bytes(b"{")
    _commit_under_lock(directory, Unlatched("edge-1"))
    assert sorted(os.listdir(directory)) == [".record.json.1.tmp", "record.json"]


def _commit_under_lock(directory: Path, state: record.Record) -> None:
    async def run() -> None:
        async with lock.acquire(directory, wait_s=0.5) as held:
            _commit.commit_record(held, state)

    asyncio.run(run())


def test_the_writer_replaces_the_record_and_leaves_no_temporary(tmp_path: Path) -> None:
    directory = tmp_path / "set"
    _commit_under_lock(directory, Unlatched("edge-1"))
    _commit_under_lock(directory, _latched())
    assert read_record(directory) == _latched()
    assert os.listdir(directory) == ["record.json"]
    assert (directory.stat().st_mode & 0o777) == 0o700


def test_a_failed_rename_keeps_the_previous_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "set"
    _commit_under_lock(directory, Unlatched("edge-1"))

    def fail(*_: object, **__: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_commit.os, "replace", fail)
    with pytest.raises(OSError):
        _commit_under_lock(directory, _latched())
    assert read_record(directory) == Unlatched("edge-1")
    assert os.listdir(directory) == ["record.json"]


def test_a_held_lock_makes_a_second_acceptance_wait_then_refuse(tmp_path: Path) -> None:
    directory = tmp_path / "set"

    async def run() -> None:
        async with lock.acquire(directory, wait_s=0.5):
            with pytest.raises(lock.RecordLockError, match="stayed locked"):
                async with lock.acquire(directory, wait_s=0.2):
                    pass

    asyncio.run(run())


def test_a_directory_others_may_write_is_refused(tmp_path: Path) -> None:
    directory = tmp_path / "set"
    directory.mkdir()
    directory.chmod(0o770)

    async def run() -> None:
        async with lock.acquire(directory, wait_s=0.2):
            pass

    with pytest.raises(lock.RecordLockError, match="others may write"):
        asyncio.run(run())


@pytest.mark.parametrize(
    ("euid", "service_uid", "admitted"),
    [
        # Root admits the installation's service account, and no other owner.
        (0, "owner", True),
        (0, "another", False),
        (0, None, False),
        # Any other account admits only itself, whatever service account is named.
        ("another", "owner", False),
    ],
)
def test_only_root_admits_a_directory_the_service_account_owns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, euid, service_uid, admitted
) -> None:
    """D1: root, as the installer, may lock the record dir it gave the service account."""
    directory = tmp_path / "set"
    directory.mkdir(mode=0o700)
    owner = os.stat(directory).st_uid
    uids = {"owner": owner, "another": owner + 1, None: None, 0: 0}
    monkeypatch.setattr(lock.os, "geteuid", lambda: uids[euid])

    async def run() -> None:
        async with lock.acquire(directory, wait_s=0.2, service_uid=uids[service_uid]):
            pass

    if admitted:
        asyncio.run(run())
    else:
        with pytest.raises(lock.RecordLockError, match="not owned by this account"):
            asyncio.run(run())


def test_a_symlink_in_place_of_the_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir(mode=0o700)
    (tmp_path / "set").symlink_to(tmp_path / "elsewhere")

    async def run() -> None:
        async with lock.acquire(tmp_path / "set", wait_s=0.2):
            pass

    with pytest.raises(lock.RecordLockError, match="cannot be opened"):
        asyncio.run(run())
    assert os.listdir(tmp_path / "elsewhere") == []


def test_only_acquire_builds_a_lock() -> None:
    with pytest.raises(TypeError):
        lock.AcceptanceLock(object(), Path("/"), 0)


def test_decode_refuses_what_encode_never_writes() -> None:
    with pytest.raises(ValueError):
        decode(encode(Unlatched("edge-1")).replace(b"edge-1", b"edge-2"))


def test_an_unlatched_binding_needs_an_accepted_document() -> None:
    with pytest.raises(ValueError):
        Unlatched("edge-1", False, BindingPosition(3, H1, 1, None))
