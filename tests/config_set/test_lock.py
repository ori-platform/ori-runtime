# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Who may control the record directory the acceptance lock is taken on."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ori.config_set import lock
from ori.config_set.lock import RecordLockError, acquire

ME = os.getuid()


def _as(monkeypatch: pytest.MonkeyPatch, euid: int) -> list[tuple[object, ...]]:
    chowned: list[tuple[object, ...]] = []
    monkeypatch.setattr(lock.os, "geteuid", lambda: euid)
    monkeypatch.setattr(
        lock.os, "chown", lambda *args, **_kw: chowned.append(tuple(args))
    )
    return chowned


async def test_root_creates_the_directory_for_the_service_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "config-set"
    chowned = _as(monkeypatch, 0)
    async with acquire(directory, wait_s=0.1, service_uid=ME):
        pass
    assert chowned == [(directory, ME, -1)]


async def test_root_hands_on_nothing_it_did_not_create(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "config-set"
    directory.mkdir(mode=0o700)
    chowned = _as(monkeypatch, 0)
    async with acquire(directory, wait_s=0.1, service_uid=ME):
        pass
    assert chowned == []


async def test_root_refuses_a_directory_another_account_owns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "config-set"
    directory.mkdir(mode=0o700)
    _as(monkeypatch, 0)
    with pytest.raises(RecordLockError, match="not owned"):
        async with acquire(directory, wait_s=0.1, service_uid=ME + 1):
            pass


async def test_only_root_accepts_the_service_accounts_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "config-set"
    directory.mkdir(mode=0o700)
    chowned = _as(monkeypatch, ME + 1)
    with pytest.raises(RecordLockError, match="not owned"):
        async with acquire(directory, wait_s=0.1, service_uid=ME):
            pass
    assert chowned == []


async def test_an_account_other_than_root_hands_nothing_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chowned = _as(monkeypatch, ME)
    async with acquire(tmp_path / "config-set", wait_s=0.1, service_uid=ME + 1):
        pass
    assert chowned == []
