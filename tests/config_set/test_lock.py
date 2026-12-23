# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Who may control the record directory the acceptance lock is taken on."""

from __future__ import annotations

import os
import stat
import types
from pathlib import Path

import pytest

from ori.config_set import location, lock
from ori.config_set.lock import RecordLockError, acquire
from ori.config_set.start import holding_set
from ori.installer.paths import SERVICE_USER

ME = os.getuid()


def _as(monkeypatch: pytest.MonkeyPatch, euid: int) -> list[tuple[int, int, int]]:
    chowned: list[tuple[int, int, int]] = []
    monkeypatch.setattr(lock.os, "geteuid", lambda: euid)
    monkeypatch.setattr(
        lock.os, "fchown", lambda fd, uid, gid: chowned.append((fd, uid, gid))
    )
    return chowned


def _created_as_root(
    monkeypatch: pytest.MonkeyPatch, *, mode: int = 0o700, kind: int = stat.S_IFDIR
) -> None:
    """fstat reports what root's mkdir would leave: a directory root owns."""
    real = os.fstat

    def _fstat(fd: int) -> os.stat_result:
        info = list(real(fd))
        if info[4] == ME:
            info[0], info[4] = kind | mode, 0
        return os.stat_result(info)

    monkeypatch.setattr(lock.os, "fstat", _fstat)


async def test_root_creates_the_directory_for_the_service_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "config-set"
    chowned = _as(monkeypatch, 0)
    _created_as_root(monkeypatch)
    async with acquire(directory, wait_s=0.1, service_uid=ME + 1) as held:
        assert chowned == [(held.directory_fd, ME + 1, -1)]


@pytest.mark.parametrize(
    ("owner", "mode", "kind"),
    [
        ("another", 0o700, stat.S_IFDIR),
        ("root", 0o755, stat.S_IFDIR),
        ("root", 0o700, stat.S_IFREG),
    ],
)
async def test_root_hands_on_only_the_directory_it_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner: str, mode: int, kind: int
) -> None:
    """What the descriptor shows is not root's new 0700 directory: refused, and
    nothing is handed to the service account."""
    chowned = _as(monkeypatch, 0)
    if owner == "root":
        _created_as_root(monkeypatch, mode=mode, kind=kind)
    with pytest.raises(RecordLockError, match="changed while it was being created"):
        async with acquire(tmp_path / "config-set", wait_s=0.1, service_uid=ME + 1):
            pass
    assert chowned == []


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


def _system_location(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, unit_user: str | None
) -> location.RecordLocation:
    """A system installation whose unit file names *unit_user* (None: no unit)."""
    release = tmp_path / "opt" / "releases" / "1.0.0"
    module = release / "ori" / "config_set" / "location.py"
    module.parent.mkdir(parents=True)
    module.touch()
    identity = types.SimpleNamespace(
        scope="system",
        active_release=release,
        data_path=tmp_path / "opt" / "data",
        service_user=unit_user,
    )
    monkeypatch.setattr(location, "resolve_install_layout", lambda root: identity)
    return location.record_location(module)


@pytest.mark.parametrize("unit_user", [None, "someone-else"])
def test_a_system_installation_names_the_fixed_service_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unit_user: str | None
) -> None:
    """Not the unit file's `User=`: a missing unit names the same account."""
    found = _system_location(monkeypatch, tmp_path, unit_user)
    assert found.service_user == SERVICE_USER


async def test_root_refuses_a_system_installation_whose_account_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = _system_location(monkeypatch, tmp_path, None)

    def _absent(name: str) -> object:
        raise KeyError(name)

    monkeypatch.setattr(location.pwd, "getpwnam", _absent)
    monkeypatch.setattr(location.os, "geteuid", lambda: 0)
    with pytest.raises(RecordLockError, match="does not exist"):
        async with holding_set(
            directory=found.directory,
            runtime_state=(),
            service_uid=location.service_uid(found),
        ):
            pass
    assert not found.directory.exists()
    # Any other account locks only its own directory, so it needs no service uid.
    monkeypatch.setattr(location.os, "geteuid", lambda: ME)
    assert location.service_uid(found) is None
