# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The service environment file, as the installer's checks read it.

Parsed with systemd's `EnvironmentFile=` grammar and never by a shell; read on
a system install only when root controls it; layered over a minimal base so
the installer's own shell variables never reach a check.
"""

from __future__ import annotations

import os
import pwd
import shutil
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ori.installer import service_environment as service_env
from ori.installer import trusted_paths
from ori.installer.linux import LinuxInstallError
from ori.installer.service_environment import (
    SERVICE_PATH,
    parse_environment_file,
    service_environment,
)

SECRET = "Fabricated-S3cret-Value"


# --- the grammar ---------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"A=1\nB=two words\n", {"A": "1", "B": "two words"}),
        (b"  A  =  spaced  \t\n", {"A": "spaced"}),
        (b"# comment\n; also\nA=1\n", {"A": "1"}),
        (b";x='a\nB=2'\n", {"B": "2'"}),
        (b"A=x # not a comment\n", {"A": "x # not a comment"}),
        (b"A=1\nA=2\n", {"A": "2"}),
        (b"no equals sign\nA=1\n", {"A": "1"}),
        (b"export A=1\nB=2\n", {"B": "2"}),
        (b"1A=x\nA-B=x\nA B=x\n=x\n", {}),
        (b"A='single $(id) ${HOME} \\n'\n", {"A": "single $(id) ${HOME} \\n"}),
        (b'A="esc \\" \\\\ \\` \\$ \\n"\n', {"A": 'esc " \\ ` $ \\n'}),
        (b'A="line one\nline two"\n', {"A": "line one\nline two"}),
        (b'A="joined \\\nhere"\n', {"A": "joined here"}),
        (b"A=one\\\ntwo\n", {"A": "onetwo"}),
        (b"A=lit\\ eral\\#\n", {"A": "lit eral#"}),
        (b"A=$(touch /tmp/pwned)\n", {"A": "$(touch /tmp/pwned)"}),
        (b"A=${HOME}\n", {"A": "${HOME}"}),
        (b"A=`id`\n", {"A": "`id`"}),
        (b'A="x"y\n', {"A": "xy"}),
        (b'A="a" "b"\n', {"A": "ab"}),
        (b"A=\n", {"A": ""}),
        (b"A=last", {"A": "last"}),
        (b"A='unterminated", {"A": "unterminated"}),
        (b"# comment \\ mid-line\nA=1\n", {"A": "1"}),
        (b"A=1\r\nB=2\r\n", {"A": "1", "B": "2"}),
        (b"A=before\0B=after\n", {"A": "before"}),
    ],
)
def test_parses_like_systemd(content: bytes, expected: dict[str, str]) -> None:
    assert parse_environment_file(content) == expected


def test_invalid_utf8_in_an_assignment_makes_systemd_skip_the_file(
    tmp_path: Path,
) -> None:
    env_file = tmp_path / "runtime.env"
    env_file.write_bytes(b"A=1\nB=\xff\n")
    assert service_environment(env_file, "user") == _user_base()


def test_invalid_utf8_in_a_comment_is_harmless() -> None:
    assert parse_environment_file(b"# \xff\nA=1\n") == {"A": "1"}


@pytest.mark.parametrize(
    "character", ["\ufdd0", "\ufdef", "\ufffe", "\uffff", "\U0001fffe", "\U0010ffff"]
)
@pytest.mark.parametrize("where", ["value", "name", "dropped name"])
def test_a_noncharacter_systemd_refuses_makes_it_skip_the_file(
    tmp_path: Path, character: str, where: str
) -> None:
    line = {
        "value": f"B=x{character}",
        "name": f"B{character}=x",
        "dropped name": f"export B{character}=x",
    }[where]
    env_file = tmp_path / "runtime.env"
    env_file.write_bytes(f"A=1\n{line}\n".encode())
    assert service_environment(env_file, "user") == _user_base()


@pytest.mark.parametrize("character", ["\ufdcf", "\ufdf0", "\ufffd", "\U0001fffd"])
def test_a_character_beside_the_noncharacters_is_kept(character: str) -> None:
    assert parse_environment_file(f"A=x{character}\n".encode()) == {
        "A": f"x{character}"
    }


def test_a_noncharacter_in_a_comment_is_harmless() -> None:
    assert parse_environment_file("# \ufdd0\nA=1\n".encode()) == {"A": "1"}


@pytest.mark.parametrize("newline", [b"\n", b"\r"])
def test_a_comment_ending_in_a_backslash_is_refused(
    tmp_path: Path, newline: bytes
) -> None:
    env_file = tmp_path / "runtime.env"
    env_file.write_bytes(b"# comment \\" + newline + b"A=1\n")
    with pytest.raises(LinuxInstallError, match="comment ending in a backslash"):
        service_environment(env_file, "user")


# --- the base ----------------------------------------------------------------


def _user_base() -> dict[str, str]:
    keys = ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
    return {"PATH": SERVICE_PATH, **{k: os.environ[k] for k in keys if k in os.environ}}


def test_installer_shell_variables_never_reach_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_SMS_TOKEN", SECRET)
    monkeypatch.setenv("PYTHONPATH", "/attacker")
    monkeypatch.setenv("PATH", "/attacker/bin")
    env_file = tmp_path / "runtime.env"
    env_file.write_text("OTHER=1\n", encoding="utf-8")

    environment = service_environment(env_file, "user")

    assert environment == {**_user_base(), "OTHER": "1"}
    assert "ORI_SMS_TOKEN" not in environment
    assert "PYTHONPATH" not in environment
    assert environment["PATH"] == SERVICE_PATH


def test_a_user_install_keeps_the_session_its_manager_has(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    environment = service_environment(tmp_path / "absent.env", "user")
    assert environment["XDG_RUNTIME_DIR"] == "/run/user/1000"
    assert environment["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1000/bus"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_a_user_file_the_user_cannot_read_contributes_nothing(tmp_path: Path) -> None:
    """The user's manager cannot read it either, and `-` makes it optional."""
    env_file = tmp_path / "runtime.env"
    env_file.write_text("A=1\n", encoding="utf-8")
    env_file.chmod(0o000)
    try:
        assert service_environment(env_file, "user") == _user_base()
    finally:
        env_file.chmod(0o600)


def test_a_missing_file_contributes_nothing(tmp_path: Path) -> None:
    assert service_environment(tmp_path / "absent.env", "user") == _user_base()


def test_the_file_overrides_the_base(tmp_path: Path) -> None:
    env_file = tmp_path / "runtime.env"
    env_file.write_text("PATH=/opt/bin\n", encoding="utf-8")
    assert service_environment(env_file, "user")["PATH"] == "/opt/bin"


def test_an_oversized_file_is_refused(tmp_path: Path) -> None:
    env_file = tmp_path / "runtime.env"
    env_file.write_bytes(b"A=" + b"x" * service_env.MAX_ENVIRONMENT_FILE_BYTES)
    with pytest.raises(LinuxInstallError, match="larger than"):
        service_environment(env_file, "user")


def test_a_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    env_file = tmp_path / "runtime.env"
    os.mkfifo(env_file)
    with pytest.raises(LinuxInstallError, match="not a regular file"):
        service_environment(env_file, "user")


# --- a system install trusts only what root controls -------------------------


@pytest.fixture
def as_root_owned(monkeypatch: pytest.MonkeyPatch) -> None:
    """Report this account's files as root's, so the trust rule is what decides.

    Only ownership is rewritten; modes, file types and symlinks are real.
    """
    uid = os.getuid()
    real_lstat, real_fstat = os.lstat, os.fstat

    def owned(result: os.stat_result) -> os.stat_result:
        if result.st_uid != uid:
            return result
        fields = list(result)
        fields[4] = 0
        return os.stat_result(fields)

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        return owned(real_lstat(path, *args, **kwargs))

    def fstat(fd: int) -> os.stat_result:
        return owned(real_fstat(fd))

    monkeypatch.setattr(trusted_paths.os, "lstat", lstat)
    monkeypatch.setattr(service_env.os, "fstat", fstat)


@pytest.fixture
def trusted_tmp() -> Iterator[Path]:
    """A fresh directory beneath this account's home, for the system-scope walk.

    `tmp_path` cannot serve: pytest puts it under `/tmp` on Linux, mode 1777,
    and the walk correctly refuses a world-writable ancestor before reaching
    the file under test. Fails rather than skips when the home directory is
    itself writable by others, since nothing beneath it could then be trusted.
    """
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if home.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        pytest.fail(f"{home} is writable by another account; no trusted parent")
    directory = Path(tempfile.mkdtemp(prefix=".ori-test-", dir=home))
    try:
        directory.chmod(0o755)
        yield directory
    finally:
        shutil.rmtree(directory)


def _private_dir(parent: Path) -> Path:
    directory = parent / "etc-ori"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    return directory


def _env_file(directory: Path, mode: int = 0o600) -> Path:
    env_file = directory / "runtime.env"
    env_file.write_text(f"ORI_SMS_TOKEN={SECRET}\n", encoding="utf-8")
    env_file.chmod(mode)
    return env_file


@pytest.mark.usefixtures("as_root_owned")
def test_system_scope_reads_a_root_controlled_file(trusted_tmp: Path) -> None:
    env_file = _env_file(_private_dir(trusted_tmp))
    assert service_environment(env_file, "system") == {
        "PATH": SERVICE_PATH,
        "ORI_SMS_TOKEN": SECRET,
    }


@pytest.mark.usefixtures("as_root_owned")
def test_system_scope_takes_no_session_variables(
    trusted_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", "/home/operator")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    assert service_environment(trusted_tmp / "absent.env", "system") == {
        "PATH": SERVICE_PATH
    }


@pytest.mark.usefixtures("as_root_owned")
@pytest.mark.parametrize("mode", [0o620, 0o602])
def test_system_scope_refuses_a_file_others_can_write(
    trusted_tmp: Path, mode: int
) -> None:
    env_file = _env_file(_private_dir(trusted_tmp), mode)
    with pytest.raises(LinuxInstallError) as raised:
        service_environment(env_file, "system")
    assert "writable by another account" in raised.value.detail
    assert SECRET not in raised.value.detail


@pytest.mark.usefixtures("as_root_owned")
def test_system_scope_refuses_a_directory_others_can_write(trusted_tmp: Path) -> None:
    directory = _private_dir(trusted_tmp)
    env_file = _env_file(directory)
    directory.chmod(0o775)
    with pytest.raises(LinuxInstallError) as raised:
        service_environment(env_file, "system")
    assert "writable by another account" in raised.value.detail


@pytest.mark.usefixtures("as_root_owned")
def test_system_scope_refuses_a_symlinked_file(trusted_tmp: Path) -> None:
    directory = _private_dir(trusted_tmp)
    target = _env_file(directory)
    link = directory / "linked.env"
    link.symlink_to(target)
    with pytest.raises(LinuxInstallError) as raised:
        service_environment(link, "system")
    assert "is a symlink" in raised.value.detail
    assert SECRET not in raised.value.detail


def test_system_scope_refuses_a_file_root_does_not_own(trusted_tmp: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root owns what it creates")
    env_file = _env_file(_private_dir(trusted_tmp))
    with pytest.raises(LinuxInstallError) as raised:
        service_environment(env_file, "system")
    assert "is not owned by root" in raised.value.detail
    assert SECRET not in raised.value.detail


@pytest.mark.usefixtures("as_root_owned")
def test_system_scope_refuses_a_file_swapped_after_the_walk(
    trusted_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The descriptor is judged too, not only the path the walk saw."""
    env_file = _env_file(_private_dir(trusted_tmp))
    monkeypatch.setattr(service_env, "trust_failure", lambda _path: None)
    env_file.chmod(0o666)
    with pytest.raises(LinuxInstallError, match="not writable by root alone"):
        service_environment(env_file, "system")


@pytest.mark.usefixtures("as_root_owned")
def test_a_value_with_a_newline_or_command_stays_literal(trusted_tmp: Path) -> None:
    directory = _private_dir(trusted_tmp)
    env_file = directory / "runtime.env"
    env_file.write_text('A="first\nsecond"\nB=$(id)\nC="`id`"\n', encoding="utf-8")
    env_file.chmod(0o600)
    environment = service_environment(env_file, "system")
    assert environment["A"] == "first\nsecond"
    assert environment["B"] == "$(id)"
    assert environment["C"] == "`id`"
