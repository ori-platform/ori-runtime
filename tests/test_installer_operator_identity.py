# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A system install records the operator identity it is explicitly given.

The install and uninstall commands run whole, over a root in a temporary
directory. An unprivileged test cannot create root's files, so ownership is a
table the fake `fchown` writes and the runtime's own reader is shown; modes,
content, links and renames are real. `tests/test_installer_system_scope.py`
proves the real ownership, as root.
"""

from __future__ import annotations

import functools
import json
import os
import pwd
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from ori import doctor, operator_socket
from ori.installer import cli, linux, operator_identity
from ori.installer.evidence_secret import SecretOutcome
from ori.installer.linux import InstallLayout, LinuxInstallError
from ori.security.release_bundles import ExtractedReleaseBundle
from ori.security.release_signature import operating_policies
from tests.test_installer_target_change import (
    THIRTEEN,
    _bundle,
    _Health,
    _Manager,
    _Preparer,
)
from tests.test_linux_installer import _service_template

OPERATOR, OTHER, SERVICE = 1001, 1002, 998


class Site:
    """A fake host: its accounts, its file owners, and the installer over it."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.root = tmp_path / "ori"
        self.file = self.root / "operator-uid"
        self.accounts = {OPERATOR: "ada", OTHER: "bayo", SERVICE: "ori-runtime"}
        self.owners: dict[int, int] = {}
        self.untrusted_parent = False
        self.verified = 0
        self.at_restart: list[bytes | None] = []
        self.unhealthy = False

        def getpwuid(uid: int) -> object:
            return SimpleNamespace(pw_name=self.accounts[uid], pw_uid=uid, pw_gid=uid)

        def getpwnam(name: str) -> object:
            for uid, account in self.accounts.items():
                if account == name:
                    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=uid)
            raise KeyError(name)

        real_fstat = os.fstat

        def fstat(descriptor: int) -> os.stat_result:
            info = real_fstat(descriptor)
            owner = self.owners.get(info.st_ino, info.st_uid)
            return os.stat_result((*info[:4], owner, *info[5:]))

        def fchown(descriptor: int, uid: int, _gid: int) -> None:
            self.owners[os.fstat(descriptor).st_ino] = uid

        def verify(**_kwargs: object) -> object:
            self.verified += 1
            return SimpleNamespace()

        monkeypatch.setattr(pwd, "getpwuid", getpwuid)
        monkeypatch.setattr(pwd, "getpwnam", getpwnam)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(os, "fchown", fchown)
        monkeypatch.setattr(os, "fstat", fstat)
        self.view = operator_socket.FilesystemView(self._lstat, self._read)
        monkeypatch.setattr(operator_identity, "REAL_FILESYSTEM", self.view)
        monkeypatch.setattr(
            operator_identity,
            "trust_failure",
            lambda path: f"{path} is open" if self.untrusted_parent else None,
        )
        monkeypatch.setattr(
            cli,
            "_paths",
            lambda _scope, *, root: (
                InstallLayout.resolve(root),
                tmp_path / "unit",
                tmp_path / "runtime.env",
            ),
        )
        monkeypatch.setattr(cli, "service_environment", lambda *_a: {})
        monkeypatch.setattr(cli, "require_trusted_base_interpreter", lambda _p: None)
        monkeypatch.setattr(cli, "detected_release_target", lambda: THIRTEEN)
        monkeypatch.setattr(cli, "pinned_release_keys", dict)
        monkeypatch.setattr(cli, "verify_release_bundle", verify)
        monkeypatch.setattr(cli.prerequisites, "ensure", lambda **_k: [])
        monkeypatch.setattr(
            cli, "ensure_evidence_secret", lambda *_a: SecretOutcome("existing_secret")
        )
        monkeypatch.setattr(
            cli.activation, "install_launcher", lambda *_a: (True, "", lambda: None)
        )
        monkeypatch.setattr(cli.activation, "remove_launcher", lambda *_a: True)
        monkeypatch.setattr(
            cli.activation, "run_installed_doctor", lambda *_a, **_k: []
        )
        for name in ("apply_system_service_permissions", "_assert_release_starts"):
            monkeypatch.setattr(linux, name, lambda *_a, **_k: None)
        monkeypatch.setattr(linux, "provision_runtime_config", self._provision)

    def _provision(self, *, config_path: Path, **_kwargs: object) -> Callable[[], None]:
        if config_path.exists():
            return lambda: None
        config_path.write_text("device: {id: ori-01, name: Office, location: Lagos}\n")
        return config_path.unlink

    def _as_root(self, info: os.stat_result, owner: int, mode: int) -> os.stat_result:
        return os.stat_result((mode, info.st_ino, 1, 1, owner, 0, 0, 0, 0, 0))

    def _lstat(self, path: str) -> os.stat_result:
        info = os.lstat(path)
        # The directories above the root are the test host's, not the site's.
        mode = info.st_mode if Path(path) == self.root else stat.S_IFDIR | 0o755
        return self._as_root(info, 0, mode)

    def _read(self, path: str) -> tuple[os.stat_result, bytes]:
        info, content = operator_socket.REAL_FILESYSTEM.read_nofollow(path)
        owner = self.owners.get(info.st_ino, 0)
        return self._as_root(info, owner, info.st_mode), content

    def run(
        self, *options: str, version: str = "2.6.0", scope: str = "system"
    ) -> int | str | None:
        """`ori-install-linux install`, returning its exit status."""
        source = self.tmp_path / "bundles" / f"{version}-{THIRTEEN}"
        if not source.exists():
            _bundle(self.tmp_path, version, THIRTEEN)
            (source / "systemd").mkdir()
            (source / "systemd" / "ori-runtime.service").write_text(_service_template())
        extracted = ExtractedReleaseBundle(
            source, version, THIRTEEN, "3.13", 0, operating_policies()
        )
        site = self

        class Manager(_Manager):
            def restart(self) -> None:
                site.at_restart.append(
                    site.file.read_bytes() if site.file.exists() else None
                )

        class Health(_Health):
            def verify(self, release: Path) -> dict[str, object]:
                if site.unhealthy and release.name == version:
                    raise LinuxInstallError("post_install_health_failed", "unhealthy")
                return super().verify(release)

        self.monkeypatch.setattr(
            cli, "extract_verified_bundle", lambda _v, *, destination: extracted
        )
        self.monkeypatch.setattr(cli, "SystemdServiceManager", lambda **_k: Manager())
        self.monkeypatch.setattr(
            cli,
            "install_composed_release",
            functools.partial(
                linux.install_composed_release,
                preparer=_Preparer(extracted, []),  # type: ignore[arg-type]
                health_verifier=Health(),  # type: ignore[arg-type]
            ),
        )
        arguments = ["install", "--bundle", "b", "--signature", "s", "--unattended"]
        arguments += ["--scope", scope, "--root", str(self.root), "--json"]
        arguments += [
            "--device-id",
            "ori-01",
            "--name",
            "Office",
            "--location",
            "Lagos",
        ]
        try:
            return cli.main([*arguments, *options])
        except SystemExit as exited:
            return exited.code

    def admitted(self) -> int | None:
        return operator_socket.read_operator_uid(
            self.root, service_uid=SERVICE, fs=self.view
        )

    def temporaries(self) -> list[str]:
        return [p.name for p in self.root.glob(".operator-uid*")]


@pytest.fixture
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Site:
    return Site(tmp_path, monkeypatch)


def _error(capsys: pytest.CaptureFixture[str]) -> dict[str, str]:
    return json.loads(capsys.readouterr().out)["error"]


# --- what is written ----------------------------------------------------------


def test_the_given_identity_is_recorded_as_the_runtime_reads_it(site: Site) -> None:
    previous = os.umask(0o077)
    try:
        assert site.run("--operator-uid", "1001") == 0
    finally:
        os.umask(previous)

    info = site.file.lstat()
    assert site.file.read_bytes() == b"1001\n"
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644
    assert site.owners[info.st_ino] == 0
    assert site.admitted() == OPERATOR
    assert site.temporaries() == []
    # In place before the service starts, which is when the socket is granted.
    assert site.at_restart == [b"1001\n"]


def test_no_identity_is_inferred(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("SUDO_UID", "ORI_OPERATOR_UID", "OPERATOR_UID"):
        site.monkeypatch.setenv(name, "1001")
    site.monkeypatch.setenv("SUDO_USER", "ada")
    (site.root / "data").mkdir(parents=True)
    site.root.chmod(0o700)
    (site.root / "data" / "ori.yaml").write_text(
        "device: {id: ori-01, name: Office, location: Lagos, operator_uid: 1001}\noperator-uid: 1001\n"
    )

    assert site.run() == 0, capsys.readouterr()
    assert not os.path.lexists(site.file)
    assert "operator" not in capsys.readouterr().err


# --- what is refused, before anything changes ---------------------------------

REFUSED_VALUES = {
    "root": "0",
    "the service account": "998",
    "empty": "",
    "a name": "ada",
    "a leading zero": "01001",
    "a plus sign": "+1001",
    "a minus sign": "-1001",
    "a leading space": " 1001",
    "a trailing space": "1001 ",
    "a trailing LF": "1001\n",
    "a carriage return": "1001\r",
    "two user IDs": "1001\n1002",
    "a separator": "1_001",
    "hexadecimal": "0x3e9",
    "a decimal point": "1001.0",
    "Arabic-Indic digits": "\u0661\u0660\u0660\u0661",
    "fullwidth digits": "\uff11\uff10\uff10\uff11",
    "undecodable bytes": "1001\udcff",
    "a NUL": "1001\x00",
    "the reserved user ID": "4294967295",
    "a 32-bit wrap to root": "4294967296",
    "a wrap to the operator": "4294968297",
    "a long number": "1" * 5000,
    "no account": "1003",
}


@pytest.mark.parametrize("name", REFUSED_VALUES)
def test_an_invalid_value_refuses_the_install_before_any_change(
    site: Site, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    value = REFUSED_VALUES[name]
    # Out of range is refused as such, even where the host names an account.
    site.accounts |= dict.fromkeys((2**32 - 1, 2**32, 2**32 + 1001), "high")

    assert site.run(f"--operator-uid={value}") == 2

    captured = capsys.readouterr()
    error = json.loads(captured.out)["error"]
    assert error["code"] == "config_validation_failed"
    assert error["detail"].startswith("--operator-uid ")
    if len(value) > 3:
        assert value not in captured.err
    assert not site.root.exists()
    assert site.verified == 0


def test_a_service_account_created_by_this_run_is_never_the_operator(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    """Its user ID is unknown when the value is judged, so the reader decides."""
    del site.accounts[SERVICE]

    def create(*_args: object, **_kwargs: object) -> bool:
        site.accounts[OPERATOR] = "ori-runtime"
        return True

    site.monkeypatch.setattr(cli, "ensure_service_account", create)

    assert site.run("--operator-uid", "1001") == 2
    assert "would not accept" in _error(capsys)["detail"]
    assert not site.root.exists()


def test_user_scope_refuses_the_option(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.monkeypatch.setattr(os, "geteuid", lambda: 1000)

    assert site.run("--operator-uid", "1001", scope="user") == 2
    assert _error(capsys) == {
        "code": "config_validation_failed",
        "detail": "--operator-uid is valid only for system scope",
    }
    assert not site.root.exists()


def test_a_root_others_can_replace_is_refused_before_any_change(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.untrusted_parent = True

    assert site.run("--operator-uid", "1001") == 2
    assert _error(capsys)["code"] == "unsafe_install_root"
    assert not site.root.exists() and site.verified == 0


def test_the_install_fails_when_the_runtime_would_not_accept_the_file(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.monkeypatch.setattr(
        operator_identity,
        "REAL_FILESYSTEM",
        operator_socket.FilesystemView(
            lambda path: site._as_root(os.lstat(path), 0, stat.S_IFDIR | 0o775),
            site._read,
        ),
    )

    assert site.run("--operator-uid", "1001") == 2
    assert _error(capsys)["code"] == "unsafe_install_root"
    assert not site.root.exists()


def _symlink(site: Site) -> None:
    target = site.tmp_path / "target"
    target.write_text("1002\n")
    site.file.symlink_to(target)


@pytest.mark.parametrize(
    "plant",
    [
        _symlink,
        lambda site: site.file.symlink_to("nowhere"),
        lambda site: site.file.mkdir(),
        lambda site: os.mkfifo(site.file),
        lambda site: site.file.write_bytes(b"1" * 4097),
    ],
    ids=["symlink", "dangling symlink", "directory", "fifo", "oversized"],
)
def test_what_a_rollback_could_not_restore_is_refused_untouched(
    site: Site, plant: Callable[[Site], None], capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.run() == 0
    plant(site)
    before, verified = site.file.lstat(), site.verified
    capsys.readouterr()

    assert site.run("--operator-uid", "1001", version="2.7.0") == 2
    assert site.verified == verified, "refused only after the run had begun"

    assert _error(capsys)["code"] == "unsafe_install_root"
    assert site.file.lstat().st_ino == before.st_ino
    if (site.tmp_path / "target").exists():
        assert (site.tmp_path / "target").read_text() == "1002\n"
    assert (site.root / "current").resolve().name == "2.6.0"


# --- reinstall, upgrade, rollback ---------------------------------------------


@pytest.mark.parametrize("version", ["2.6.0", "2.7.0"], ids=["reinstall", "upgrade"])
def test_a_run_without_the_option_keeps_the_identity(site: Site, version: str) -> None:
    assert site.run("--operator-uid", "1001") == 0
    before = site.file.lstat()

    assert site.run(version=version) == 0

    assert site.file.lstat() == before
    assert site.admitted() == OPERATOR


@pytest.mark.parametrize("version", ["2.6.0", "2.7.0"], ids=["reinstall", "upgrade"])
def test_a_run_with_the_option_replaces_the_identity(site: Site, version: str) -> None:
    assert site.run("--operator-uid", "1001") == 0
    assert site.run("--operator-uid", "1002", version=version) == 0

    assert site.admitted() == OTHER
    assert site.at_restart == [b"1001\n", b"1002\n"]


def _plant_invalid(site: Site) -> tuple[bytes, int]:
    site.file.write_bytes(b" 01001\r\n")
    site.file.chmod(0o666)
    info = site.file.lstat()
    site.owners[info.st_ino] = OTHER
    return site.file.read_bytes(), stat.S_IMODE(info.st_mode)


def test_an_upgrade_without_the_option_leaves_an_invalid_file_admitting_no_one(
    site: Site,
) -> None:
    assert site.run() == 0
    planted = _plant_invalid(site)

    assert site.run(version="2.7.0") == 0

    assert (site.file.read_bytes(), stat.S_IMODE(site.file.stat().st_mode)) == planted
    assert site.admitted() is None


def test_an_invalid_file_is_replaced_whole_when_directed(site: Site) -> None:
    assert site.run() == 0
    _plant_invalid(site)

    assert site.run("--operator-uid", "1001") == 0

    assert stat.S_IMODE(site.file.stat().st_mode) == 0o644
    assert site.admitted() == OPERATOR


def test_a_failed_first_install_leaves_no_identity(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.unhealthy = True

    assert site.run("--operator-uid", "1001") == 2
    assert _error(capsys)["code"] == "post_install_health_failed"
    assert site.at_restart == [b"1001\n"]
    assert not site.root.exists()


def test_a_failed_upgrade_restores_the_previous_identity(site: Site) -> None:
    assert site.run("--operator-uid", "1001") == 0
    site.unhealthy = True

    assert site.run("--operator-uid", "1002", version="2.7.0") == 2

    assert site.admitted() == OPERATOR
    assert site.at_restart == [b"1001\n", b"1002\n", b"1001\n"]


def test_a_failed_upgrade_restores_an_invalid_file_as_it_was(site: Site) -> None:
    assert site.run() == 0
    content, mode = _plant_invalid(site)
    site.unhealthy = True

    assert site.run("--operator-uid", "1002", version="2.7.0") == 2
    assert site.at_restart[1:] == [b"1002\n", content]

    info = site.file.lstat()
    assert (site.file.read_bytes(), stat.S_IMODE(info.st_mode)) == (content, mode)
    assert site.owners[info.st_ino] == OTHER


@pytest.mark.parametrize("step", ["fchown", "fsync", "replace"])
def test_a_write_that_fails_partway_changes_nothing(
    site: Site, step: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.run("--operator-uid", "1001") == 0
    capsys.readouterr()
    before = site.file.lstat()
    real = getattr(os, step)

    def failing(*args: object, **kwargs: object) -> object:
        replacing = step == "replace" and args[1] == site.file
        writing = step != "replace" and any(site.root.glob(".operator-uid*"))
        if replacing or writing:
            raise OSError(28, "No space left on device")
        return real(*args, **kwargs)

    site.monkeypatch.setattr(os, step, failing)

    assert site.run("--operator-uid", "1002") == 2
    assert _error(capsys)["code"] == "unsafe_install_root"
    assert site.file.lstat() == before
    assert site.temporaries() == []


def test_a_write_that_cannot_be_made_durable_is_undone(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.run("--operator-uid", "1001") == 0
    capsys.readouterr()
    real, calls = operator_identity._sync, []

    def failing_once(root: Path) -> None:
        calls.append(root)
        if len(calls) == 1:
            raise OSError(5, "Input/output error")
        real(root)

    site.monkeypatch.setattr(operator_identity, "_sync", failing_once)

    assert site.run("--operator-uid", "1002") == 2
    assert _error(capsys)["code"] == "unsafe_install_root"
    assert site.admitted() == OPERATOR


def test_a_restore_that_fails_is_reported_as_a_failed_rollback(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.unhealthy = True
    real = operator_identity._sync

    def failing_undo(root: Path) -> None:
        if site.at_restart:
            raise OSError(5, "Input/output error")
        real(root)

    site.monkeypatch.setattr(operator_identity, "_sync", failing_undo)

    assert site.run("--operator-uid", "1001") == 2
    assert _error(capsys)["code"] == "rollback_failed"


# --- uninstall ----------------------------------------------------------------


@pytest.mark.parametrize("extra", [[], ["--remove-data"]])
@pytest.mark.parametrize("plant", [None, _symlink], ids=["recorded", "symlink"])
def test_uninstall_removes_it(
    site: Site, extra: list[str], plant: Callable[[Site], None] | None
) -> None:
    assert site.run("--operator-uid", "1001") == 0
    if plant is not None:
        site.file.unlink()
        plant(site)
    site.monkeypatch.setattr(
        cli,
        "SystemdServiceManager",
        lambda **_k: SimpleNamespace(disable_and_remove=lambda: None),
    )

    arguments = ["uninstall", "--scope", "system", "--root", str(site.root), *extra]
    assert cli.main(arguments) == 0

    assert not os.path.lexists(site.file)
    if plant is not None:
        assert (site.tmp_path / "target").read_text() == "1002\n"


def test_an_identity_that_cannot_be_removed_fails_the_uninstall(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.run() == 0
    capsys.readouterr()
    site.file.mkdir()
    site.monkeypatch.setattr(
        cli,
        "SystemdServiceManager",
        lambda **_k: SimpleNamespace(disable_and_remove=lambda: None),
    )

    with pytest.raises(SystemExit):
        cli.main(["uninstall", "--scope", "system", "--root", str(site.root), "--json"])
    assert _error(capsys)["code"] == "unsafe_install_root"


# --- doctor -------------------------------------------------------------------


def _identity(site: Site, scope: str = "system") -> doctor.InstallIdentity:
    release = site.root / "releases" / "2.6.0"
    data = site.root / "data"
    return doctor.InstallIdentity(
        scope=scope,
        version="2.6.0",
        install_root=site.root,
        active_release=release,
        config_path=data / "ori.yaml",
        data_path=data,
        health_socket=data / "health.sock",
        unit_path=site.tmp_path / "unit",
        service_user="ori-runtime",
    )


def _unreadable(site: Site) -> None:
    site.file.write_bytes(b"1001\n")
    site.file.chmod(0o600)


@pytest.mark.parametrize(
    ("plant", "state", "status"),
    [
        (lambda _site: None, "missing", doctor.WARN),
        (_plant_invalid, "invalid", doctor.WARN),
        (_symlink, "invalid", doctor.WARN),
        (lambda site: site.file.write_bytes(b"998\n"), "invalid", doctor.WARN),
        (_unreadable, "invalid", doctor.WARN),
        (lambda site: site.file.write_bytes(b"1001\n"), "installed", doctor.PASS),
    ],
    ids=["missing", "invalid", "symlink", "service", "unreadable", "installed"],
)
def test_doctor_reports_the_posture_and_never_the_user_id(
    site: Site, plant: Callable[[Site], object], state: str, status: str
) -> None:
    site.root.mkdir(0o755)
    plant(site)
    if state == "installed":
        site.file.chmod(0o644)
    reader = operator_socket.read_operator_uid
    site.monkeypatch.setattr(
        operator_socket,
        "read_operator_uid",
        functools.partial(reader, fs=site.view),
    )
    # The test host's own user ID must not stand in for the service account's.
    site.monkeypatch.setattr(os, "getgrouplist", lambda _n, gid: [gid])

    (check,) = doctor.check_operator_identity(_identity(site))

    assert (check.name, check.status) == ("operator.identity", status)
    assert check.details == {"state": state}
    assert not check.mandatory
    assert "1001" not in repr(check).replace(str(site.root), "")


def test_the_doctor_report_carries_the_posture_without_the_user_id(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    assert site.run("--operator-uid", "1001") == 0
    capsys.readouterr()
    reader = functools.partial(operator_socket.read_operator_uid, fs=site.view)
    site.monkeypatch.setattr(operator_socket, "read_operator_uid", reader)
    site.monkeypatch.setattr(os, "getgrouplist", lambda _n, gid: [gid])
    site.monkeypatch.setattr(doctor, "assert_execution_allowed", lambda _i: None)

    checks = doctor.run_doctor(
        _identity(site),
        "ori-01",
        runner=lambda command: subprocess.CompletedProcess(command, 1, "", ""),
    )

    states = [c.details["state"] for c in checks if c.name == "operator.identity"]
    assert states == ["installed"]
    report = doctor.render_report(checks, _identity(site)) + repr(checks)
    assert "1001" not in report.replace(str(site.tmp_path), "")


def test_doctor_says_nothing_of_it_in_user_scope(site: Site) -> None:
    site.root.mkdir()
    site.monkeypatch.setattr(os, "getgrouplist", lambda _n, gid: [gid])
    site.accounts[os.getuid()] = "me"

    assert doctor.check_operator_identity(_identity(site, scope="user")) == []
