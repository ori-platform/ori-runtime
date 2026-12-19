# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The installer generates the evidence device secret, and never replaces one.

The secret seals the evidence device key, so every existing secret survives
byte for byte, and a generated one reaches only the service environment file,
owner-only, under the name the runtime reads. The step never fails an install:
where it writes nothing, it says why.
"""

from __future__ import annotations

import fcntl
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from ori.config._evidence import EvidenceConfig, parse_evidence
from ori.installer import cli, scope_prompt
from ori.installer import evidence_secret as module
from ori.installer.evidence_secret import (
    NAME_PREFIXES_NOT_ALLOWED,
    NAMES_NOT_ALLOWED,
    SecretOutcome,
    ensure_evidence_secret,
)
from ori.installer.service_environment import (
    parse_environment_file,
    service_environment,
)

DEFAULT = "ORI_EVIDENCE_DEVICE_SECRET"


@pytest.fixture
def site(tmp_path: Path) -> SimpleNamespace:
    data = tmp_path / "data"
    data.mkdir()
    return SimpleNamespace(
        env=tmp_path / "etc-ori" / "runtime.env",
        config=data / "ori.yaml",
        data=data,
        unit=tmp_path / "systemd" / "ori-runtime.service",
    )


def _ensure(site: SimpleNamespace, scope: str = "user") -> SecretOutcome:
    return ensure_evidence_secret(site.env, site.unit, site.data, scope)  # type: ignore[arg-type]


def _not_generated(site: SimpleNamespace, reason: str) -> None:
    outcome = _ensure(site)
    assert outcome.reason == reason
    assert outcome.added == {}
    assert outcome.notice == f"not_generated: {reason}"


def _state(path: Path) -> tuple[bytes, int, int]:
    info = os.lstat(path)
    return path.read_bytes(), stat.S_IMODE(info.st_mode), info.st_ino


def _existing(site: SimpleNamespace, content: bytes, mode: int = 0o600) -> None:
    site.env.parent.mkdir(mode=0o700, exist_ok=True)
    site.env.write_bytes(content)
    site.env.chmod(mode)


def _drop_in(site: SimpleNamespace, text: str, name: str = "10-site.conf") -> None:
    directory = site.unit.with_name(site.unit.name + ".d")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(text, encoding="utf-8")


# --- generation -------------------------------------------------------------


def test_a_fresh_host_gets_a_random_owner_only_secret(site: SimpleNamespace) -> None:
    outcome = _ensure(site)

    assert outcome.reason is None and outcome.notice == "generated"
    secret = outcome.added[DEFAULT]
    assert len(secret) >= 43
    assert secret not in repr(outcome)
    assert stat.S_IMODE(site.env.stat().st_mode) == 0o600
    assert stat.S_IMODE(site.env.parent.stat().st_mode) == 0o700
    assert parse_environment_file(site.env.read_bytes()) == {DEFAULT: secret}
    site.env.unlink()
    assert _ensure(site).added[DEFAULT] != secret


def test_the_name_written_is_the_name_the_runtime_reads(site: SimpleNamespace) -> None:
    added = _ensure(site).added

    assert list(added) == [parse_evidence({"enabled": True}).device_secret_env]
    assert list(added) == [EvidenceConfig().device_secret_env]
    assert service_environment(site.env, "user")[DEFAULT] == added[DEFAULT]


def test_the_configured_variable_name_is_the_one_generated(
    site: SimpleNamespace,
) -> None:
    site.config.write_text(
        "device: {id: ori-01}\nevidence:\n  enabled: true\n"
        "  device_secret_env: SITE_EVIDENCE_SECRET\n",
        encoding="utf-8",
    )

    assert list(_ensure(site).added) == ["SITE_EVIDENCE_SECRET"]
    assert list(parse_environment_file(site.env.read_bytes())) == [
        "SITE_EVIDENCE_SECRET"
    ]


@pytest.mark.parametrize(
    "evidence",
    [
        "{device_secret_env: '${SOME_NAME}'}",
        "{device_secret_env: 'not a name'}",
        "{device_secret_env: ''}",
        # parse_evidence refuses these; the default is never substituted.
        "{enabled: true, device_secret_env: 'not a name'}",
        "{authority_keys_path: /tmp/keys}",
    ],
)
def test_a_name_that_cannot_be_resolved_is_not_generated(
    site: SimpleNamespace, evidence: str
) -> None:
    site.config.write_text(
        f"device: {{id: ori-01}}\nevidence: {evidence}\n", encoding="utf-8"
    )

    _not_generated(site, "name_unresolved")
    assert not site.env.parent.exists()


def test_an_unreadable_configuration_is_not_given_the_default(
    site: SimpleNamespace,
) -> None:
    site.config.write_text("device: [unclosed\n", encoding="utf-8")

    _not_generated(site, "name_unresolved")
    assert not site.env.parent.exists()


@pytest.mark.parametrize(
    "name",
    sorted(NAMES_NOT_ALLOWED) + [f"{p}X" for p in NAME_PREFIXES_NOT_ALLOWED],
)
def test_a_name_the_process_or_runtime_already_uses_is_not_written(
    site: SimpleNamespace, name: str
) -> None:
    site.config.write_text(
        f"device: {{id: ori-01}}\nevidence: {{device_secret_env: {name}}}\n",
        encoding="utf-8",
    )

    _not_generated(site, "name_not_allowed")
    assert not site.env.parent.exists()


def test_the_closed_name_list_holds_the_runtime_credentials() -> None:
    required = {
        "PATH",
        "HOME",
        "SHELL",
        "USER",
        "ORI_DEVICE_API_KEY",
        "ORI_DEVICE_POLICY_PUBLIC_KEY_B64",
        "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64",
        "GATEWAY_SHARED_SECRET",
        "GATEWAY_PREVIOUS_SHARED_SECRET",
        "ORI_CUSTODY_SECRET",
        "ORI_CUSTODY_SECRET_PREVIOUS",
        "ORI_REMOTE_COMMAND_HMAC_SECRET",
        "ORI_SMS_WEBHOOK_TOKEN",
        "ORI_SMS_WEBHOOK_HMAC_SECRET",
        "TWILIO_AUTH_TOKEN",
        "AT_API_KEY",
    }
    assert required <= NAMES_NOT_ALLOWED
    for prefix in ("LD_", "DYLD_", "PYTHON", "SYSTEMD_", "ORI_CONFIG_TRUST_ANCHOR_"):
        assert prefix in NAME_PREFIXES_NOT_ALLOWED
    assert DEFAULT not in NAMES_NOT_ALLOWED
    assert not DEFAULT.startswith(NAME_PREFIXES_NOT_ALLOWED)


def test_other_assignments_are_kept_byte_for_byte(site: SimpleNamespace) -> None:
    original = b"# site secrets\nGATEWAY_SHARED_SECRET='a b $c'\nORI_SMS=1"
    _existing(site, original, 0o644)

    added = _ensure(site).added

    content = site.env.read_bytes()
    assert content.startswith(original + b"\n")
    assert parse_environment_file(content) == {
        "GATEWAY_SHARED_SECRET": "a b $c",
        "ORI_SMS": "1",
        DEFAULT: added[DEFAULT],
    }
    assert stat.S_IMODE(site.env.stat().st_mode) == 0o600


# --- an existing secret is never replaced -------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        b"ORI_EVIDENCE_DEVICE_SECRET=already-here\n",
        b'ORI_EVIDENCE_DEVICE_SECRET="  quoted whitespace  "\n',
        b"ORI_EVIDENCE_DEVICE_SECRET='   '\n",
        b"export X=1\nORI_EVIDENCE_DEVICE_SECRET=x\nORI_EVIDENCE_DEVICE_SECRET=last",
        b"ORI_EVIDENCE_DEVICE_SECRET=device-serial-0001\n",
    ],
)
def test_an_existing_secret_survives_every_run(
    site: SimpleNamespace, line: bytes
) -> None:
    _existing(site, line, 0o640)
    before = _state(site.env)

    for _ in range(3):
        _not_generated(site, "existing_secret")

    assert _state(site.env) == before


def test_an_existing_secret_under_the_configured_name_survives(
    site: SimpleNamespace,
) -> None:
    site.config.write_text(
        "device: {id: ori-01}\nevidence: {device_secret_env: SITE_SECRET}\n",
        encoding="utf-8",
    )
    _existing(site, b"SITE_SECRET=keep-me\n")
    before = _state(site.env)

    _not_generated(site, "existing_secret")
    assert _state(site.env) == before


@pytest.mark.parametrize(
    "line",
    [
        b"ORI_EVIDENCE_DEVICE_SECRET=\n",
        b"ORI_EVIDENCE_DEVICE_SECRET=''\n",
        b"A=1\nORI_EVIDENCE_DEVICE_SECRET=",
    ],
)
def test_an_empty_assignment_gets_a_generated_secret_after_it(
    site: SimpleNamespace, line: bytes
) -> None:
    # No key can be sealed under an empty secret, so nothing is orphaned.
    _existing(site, line)

    added = _ensure(site).added

    content = site.env.read_bytes()
    assert content.startswith(line)
    assert content.endswith(f"{DEFAULT}={added[DEFAULT]}\n".encode())
    assert added[DEFAULT]
    assert parse_environment_file(content)[DEFAULT] == added[DEFAULT]
    assert stat.S_IMODE(site.env.stat().st_mode) == 0o600


def test_an_empty_assignment_beside_a_sealed_key_is_left_alone(
    site: SimpleNamespace,
) -> None:
    _existing(site, b"ORI_EVIDENCE_DEVICE_SECRET=\n")
    (site.data / "ori_evidence.key").write_bytes(b"sealed")
    before = _state(site.env)

    _not_generated(site, "key_already_sealed")
    assert _state(site.env) == before


def test_a_sealed_key_without_a_secret_is_not_given_a_new_one(
    site: SimpleNamespace,
) -> None:
    (site.data / "ori_evidence.key").write_bytes(b"sealed")

    _not_generated(site, "key_already_sealed")
    assert not site.env.parent.exists()


def test_a_dangling_symlink_at_the_key_path_counts_as_a_key(
    site: SimpleNamespace, tmp_path: Path
) -> None:
    (site.data / "ori_evidence.key").symlink_to(tmp_path / "gone")

    _not_generated(site, "key_already_sealed")
    assert not site.env.parent.exists()


# --- any drop-in: the operator sets the secret ---------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "[Service]\nEnvironment=ORI_EVIDENCE_DEVICE_SECRET=from-drop-in\n",
        "[Service]\nEnvironment=A=1 \\\n# comment\n  ORI_EVIDENCE_DEVICE_SECRET=x\n",
        "[Service]\n# note \\\nEnvironment=ORI_EVIDENCE_DEVICE_SECRET=x\n",
        "\ufeff[Service]\nEnvironment=ORI_EVIDENCE_DEVICE_SECRET=x\n",
        "[Service]\nEnvironment=ORI_EVIDENCE_DEVICE\\x5fSECRET=x\n",
        '[Service]\nEnvironment=ORI_EVIDENCE_"DEVICE_SECRET"=x\n',
        "[Service]\nEnvironmentFile=/etc/ori/other.env\n",
        "# nothing at all\n",
    ],
)
def test_any_drop_in_means_nothing_is_generated(
    site: SimpleNamespace, text: str
) -> None:
    # What a drop-in assigns is systemd's to decide; a generated line could
    # shadow it, so its presence alone decides.
    _drop_in(site, text)

    _not_generated(site, "drop_in_present")
    assert not site.env.parent.exists()


def test_a_dangling_conf_symlink_counts_as_a_drop_in(
    site: SimpleNamespace, tmp_path: Path
) -> None:
    directory = site.unit.with_name(site.unit.name + ".d")
    directory.mkdir(parents=True)
    (directory / "10-site.conf").symlink_to(tmp_path / "gone.conf")

    _not_generated(site, "drop_in_present")


@pytest.mark.skipif(os.geteuid() == 0, reason="root lists a mode-000 directory")
def test_an_unreadable_drop_in_directory_counts_as_present(
    site: SimpleNamespace,
) -> None:
    directory = site.unit.with_name(site.unit.name + ".d")
    directory.mkdir(parents=True)
    directory.chmod(0o000)
    try:
        _not_generated(site, "drop_in_present")
    finally:
        directory.chmod(0o700)


def test_an_empty_drop_in_directory_leaves_generation_on(
    site: SimpleNamespace,
) -> None:
    site.unit.with_name(site.unit.name + ".d").mkdir(parents=True)

    assert _ensure(site).reason is None


def test_a_drop_in_directory_without_a_conf_leaves_generation_on(
    site: SimpleNamespace,
) -> None:
    _drop_in(site, "[Service]\nEnvironment=ORI_EVIDENCE_DEVICE_SECRET=x\n", "notes.txt")

    assert _ensure(site).reason is None


def test_a_secret_written_before_the_lock_is_kept(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _existing(site, b"A=1\n")
    real_flock = fcntl.flock

    def flock(descriptor: int, operation: int) -> None:
        # Another installer finished between the read and the lock.
        site.env.write_bytes(b"A=1\nORI_EVIDENCE_DEVICE_SECRET=theirs\n")
        real_flock(descriptor, operation)

    monkeypatch.setattr(module.fcntl, "flock", flock)

    _not_generated(site, "existing_secret")
    assert site.env.read_bytes() == b"A=1\nORI_EVIDENCE_DEVICE_SECRET=theirs\n"


# --- hostile files and directories: nothing written, the install goes on -------


def test_a_symlinked_env_file_is_left_alone(
    site: SimpleNamespace, tmp_path: Path
) -> None:
    site.env.parent.mkdir(mode=0o700)
    target = tmp_path / "elsewhere.env"
    target.write_bytes(b"A=1\n")
    site.env.symlink_to(target)

    _not_generated(site, "env_file_unsafe")
    assert target.read_bytes() == b"A=1\n"
    assert site.env.is_symlink()


def test_a_symlinked_env_directory_is_left_alone(
    site: SimpleNamespace, tmp_path: Path
) -> None:
    real = tmp_path / "real-dir"
    real.mkdir(mode=0o700)
    site.env.parent.symlink_to(real)

    _not_generated(site, "directory_unsafe")
    assert list(real.iterdir()) == []


def test_a_directory_others_can_write_is_left_alone(site: SimpleNamespace) -> None:
    site.env.parent.mkdir()
    site.env.parent.chmod(0o775)

    _not_generated(site, "directory_writable_by_others")
    assert not site.env.exists()


def test_a_directory_owned_by_another_account_is_left_alone(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    site.env.parent.mkdir(mode=0o700)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)

    _not_generated(site, "directory_unsafe")
    assert not site.env.exists()


def test_a_file_owned_by_another_account_is_not_rewritten(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _existing(site, b"A=1\n")
    before = _state(site.env)
    real_fstat = os.fstat
    uid = os.getuid()

    def fstat(descriptor: int) -> os.stat_result:
        info = real_fstat(descriptor)
        if stat.S_ISREG(info.st_mode):
            fields = list(info)
            fields[stat.ST_UID] = uid + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(module.os, "fstat", fstat)

    _not_generated(site, "env_file_unsafe")
    assert _state(site.env) == before


def test_a_non_regular_env_file_is_left_alone(site: SimpleNamespace) -> None:
    site.env.mkdir(parents=True)

    _not_generated(site, "env_file_unsafe")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_an_unreadable_env_file_is_left_alone(site: SimpleNamespace) -> None:
    _existing(site, b"A=1\n", 0o000)
    try:
        _not_generated(site, "env_file_unreadable")
    finally:
        site.env.chmod(0o600)
    assert site.env.read_bytes() == b"A=1\n"


@pytest.mark.parametrize(
    "content",
    [
        b'A="unterminated\n',
        b"A='open",
        b"A=continued\\",
        b"A=\xff\n",
        b"A=1\n\0ORI_EVIDENCE_DEVICE_SECRET=hidden\n",
    ],
)
def test_a_file_that_cannot_take_a_line_is_left_alone(
    site: SimpleNamespace, content: bytes
) -> None:
    _existing(site, content)
    before = _state(site.env)

    _not_generated(site, "unparseable_env_file")
    assert _state(site.env) == before


def test_system_scope_leaves_a_path_root_does_not_control(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "trust_failure", lambda _p: "'/etc' is not root's")

    outcome = _ensure(site, "system")

    assert outcome.reason == "directory_unsafe"
    assert not site.env.parent.exists()


# --- concurrency and interruption ---------------------------------------------


def test_a_concurrent_writer_leaves_the_file_to_it(site: SimpleNamespace) -> None:
    site.env.parent.mkdir(mode=0o700)
    holder = os.open(site.env.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        _not_generated(site, "locked_by_another_installer")
    finally:
        os.close(holder)
    assert not site.env.exists()


def test_a_failed_rename_leaves_the_file_and_no_temporary(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _existing(site, b"A=1\n")
    before = _state(site.env)

    def rename(*_args: object, **_kwargs: object) -> None:
        raise OSError("interrupted")

    monkeypatch.setattr(module.os, "rename", rename)

    _not_generated(site, "write_failed")
    assert _state(site.env) == before
    assert sorted(p.name for p in site.env.parent.iterdir()) == ["runtime.env"]


def test_the_secret_is_never_in_a_file_others_can_read(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.umask(0)
    real_write, real_fchmod = os.write, os.fchmod
    modes: list[int] = []

    def write(descriptor: int, data: bytes) -> int:
        modes.append(stat.S_IMODE(os.fstat(descriptor).st_mode))
        return real_write(descriptor, data)

    def fchmod(descriptor: int, mode: int) -> None:
        # As created: a reader that opens it now keeps its descriptor after.
        modes.append(stat.S_IMODE(os.fstat(descriptor).st_mode))
        real_fchmod(descriptor, mode)

    monkeypatch.setattr(module.os, "write", write)
    monkeypatch.setattr(module.os, "fchmod", fchmod)
    try:
        _ensure(site)
    finally:
        os.umask(0o022)

    assert modes and set(modes) == {0o600}


STALE = ".runtime.env." + "a" * 32 + ".tmp"


def test_a_writing_run_removes_its_own_stale_temporaries(
    site: SimpleNamespace, tmp_path: Path
) -> None:
    site.env.parent.mkdir(mode=0o700)
    (site.env.parent / STALE).write_bytes(b"ORI_EVIDENCE_DEVICE_SECRET=old\n")
    outside = tmp_path / "outside"
    outside.write_bytes(b"keep")
    link = ".runtime.env." + "b" * 32 + ".tmp"
    (site.env.parent / link).symlink_to(outside)
    (site.env.parent / ".runtime.env.notes.tmp").write_bytes(b"keep")

    assert _ensure(site).reason is None

    names = sorted(p.name for p in site.env.parent.iterdir())
    assert names == sorted([link, ".runtime.env.notes.tmp", "runtime.env"])
    assert outside.read_bytes() == b"keep"


def test_a_stale_temporary_of_another_account_is_kept(
    site: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    site.env.parent.mkdir(mode=0o700)
    (site.env.parent / STALE).write_bytes(b"x")
    real_stat = os.stat
    uid = os.getuid()

    def foreign(
        path: str, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        info = real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if path == STALE:
            fields = list(info)
            fields[stat.ST_UID] = uid + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(module.os, "stat", foreign)

    assert _ensure(site).reason is None
    assert (site.env.parent / STALE).exists()


def test_a_run_that_writes_nothing_leaves_stale_temporaries(
    site: SimpleNamespace,
) -> None:
    _existing(site, b"ORI_EVIDENCE_DEVICE_SECRET=kept\n")
    (site.env.parent / STALE).write_bytes(b"x")

    _not_generated(site, "existing_secret")
    assert (site.env.parent / STALE).exists()


# --- through the installer entry point ------------------------------------------


def _install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *extra: str
) -> tuple[int, dict[str, str], Path]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    extracted = tmp_path / "extracted"
    (extracted / "systemd").mkdir(parents=True, exist_ok=True)
    (extracted / "systemd" / "ori-runtime.service").write_text("t", encoding="utf-8")
    seen: dict[str, str] = {}

    def compose(**kwargs: object) -> object:
        seen.update(cast("dict[str, str]", kwargs["validator_environment"]))
        return SimpleNamespace(
            install=SimpleNamespace(changed=True, version="2.6.0"),
            health={"device_id": "ori-01", "critical": False},
            boot_persistence=SimpleNamespace(enabled=False),
        )

    monkeypatch.setattr(scope_prompt, "require_privilege", lambda *_a: None)
    monkeypatch.setattr(cli.prerequisites, "ensure", lambda **_k: [])
    monkeypatch.setattr(
        cli, "detected_release_target", lambda: "linux-x86_64-python3.12"
    )
    monkeypatch.setattr(cli, "load_release_key_registry", lambda _p: {"k": object()})
    monkeypatch.setattr(
        cli,
        "verify_release_bundle",
        lambda **_k: SimpleNamespace(runtime_version="2.6.0"),
    )
    monkeypatch.setattr(
        cli,
        "extract_verified_bundle",
        lambda _v, *, destination: SimpleNamespace(
            root=extracted, runtime_version="2.6.0"
        ),
    )
    monkeypatch.setattr(cli, "install_composed_release", compose)
    monkeypatch.setattr(cli, "SystemdServiceManager", lambda **_k: object())
    code = cli.main(
        [
            "install",
            "--bundle",
            str(tmp_path / "b.tar.gz"),
            "--signature",
            str(tmp_path / "b.sig"),
            "--root",
            str(tmp_path / "ori"),
            "--scope",
            "user",
            "--unattended",
            "--device-id",
            "ori-01",
            "--name",
            "Office",
            "--location",
            "Lagos",
            *extra,
        ]
    )
    return code, seen, home / ".config" / "ori" / "runtime.env"


def test_install_generates_it_without_printing_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, seen, env_path = _install(tmp_path, monkeypatch, "--json")

    out, err = capsys.readouterr()
    secret = parse_environment_file(env_path.read_bytes())[DEFAULT]
    assert code == 0
    assert seen[DEFAULT] == secret
    assert secret not in out and secret not in err
    assert json.loads(out)["evidence_secret"] == "generated"
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600


def test_reinstall_and_upgrade_keep_the_secret_byte_for_byte(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, _, env_path = _install(tmp_path, monkeypatch, "--json")
    capsys.readouterr()
    before = _state(env_path)
    secret = parse_environment_file(before[0])[DEFAULT]
    data = tmp_path / "ori" / "data"
    data.mkdir(parents=True)
    # An upgrade finds the deployed configuration, and the key sealed under it.
    (data / "ori.yaml").write_text(
        "device: {id: ori-01}\nevidence: {enabled: true}\n", encoding="utf-8"
    )
    (data / "ori_evidence.key").write_bytes(b"sealed")

    for _ in range(2):
        code, seen, _ = _install(tmp_path, monkeypatch)
        assert code == 0
        assert seen[DEFAULT] == secret

    out = capsys.readouterr().out
    assert _state(env_path) == before
    assert secret not in out
    assert "evidence  secret not_generated: existing_secret" in out


def test_install_generates_after_an_empty_assignment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    env_path = tmp_path / "home" / ".config" / "ori" / "runtime.env"
    env_path.parent.mkdir(parents=True, mode=0o700)
    env_path.write_bytes(b"ORI_EVIDENCE_DEVICE_SECRET=\n")

    code, seen, _ = _install(tmp_path, monkeypatch, "--json")

    content = env_path.read_bytes()
    secret = parse_environment_file(content)[DEFAULT]
    out, err = capsys.readouterr()
    assert code == 0
    assert json.loads(out)["ok"] is True
    assert (
        content == b"ORI_EVIDENCE_DEVICE_SECRET=\n" + f"{DEFAULT}={secret}\n".encode()
    )
    assert seen[DEFAULT] == secret
    assert secret not in out and secret not in err


@pytest.mark.parametrize(
    ("content", "notice"),
    [
        (b"ORI_EVIDENCE_DEVICE_SECRET=kept\n", "not_generated: existing_secret"),
        (b"A=1\n", "not_generated: directory_writable_by_others"),
    ],
)
def test_a_group_writable_directory_never_fails_the_install(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: bytes,
    notice: str,
) -> None:
    env_path = tmp_path / "home" / ".config" / "ori" / "runtime.env"
    env_path.parent.mkdir(parents=True)
    env_path.parent.chmod(0o775)
    env_path.write_bytes(content)

    code, _, _ = _install(tmp_path, monkeypatch, "--json")

    document = json.loads(capsys.readouterr().out)
    assert code == 0 and document["ok"] is True
    assert document["evidence_secret"] == notice
    assert env_path.read_bytes() == content
