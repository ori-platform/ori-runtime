# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""An upgrade or re-run keeps the operator's `ori.yaml`.

Driven through `install_composed_release` with the release's real validator:
the release interpreter is a wrapper around this test's Python, so
`ori.cli_bridge config validate` runs exactly as an install runs it.
"""

from __future__ import annotations

import os
import re
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

from ori.installer.linux import (
    BootPersistence,
    InstallerConfigInput,
    InstallLayout,
    LinuxInstallError,
    SystemdServiceProfile,
    install_composed_release,
)
from ori.installer.service_environment import service_environment
from ori.security.release_bundles import ExtractedReleaseBundle
from ori.security.release_signature import operating_policies

ROOT = Path(__file__).resolve().parents[1]
POLICIES = operating_policies()

DEPLOYED = """\
device:
  id: ori-01
  name: Office
  location: Lagos
  deployment_type: pi
  deployment_profile: development
sensors:
  - id: system-cpu
    type: cpu_percent
    protocol: psutil
    poll_interval_ms: 5000
skills: []
reasoning: {{}}
gateway:
  enabled: false
telemetry_export:
  enabled: false
device_policy:
  enabled: false
actions:
  primary_alert_channel: sms
  operator_contact: "+2348000000001"
  sms:
    enabled: false
  relay:
    enabled: true
    gpio_pin: 26
security:
  config_signature:
    require_signed: false
  skills:
    require_signed: false
health_socket:
  enabled: true
  path: {socket}
  mode: "0o660"
"""


class _Preparer:
    """A release whose interpreter records every command line it is given."""

    def __init__(self, argv_log: Path | None = None) -> None:
        self.argv_log = argv_log

    def prepare(self, release: Path) -> None:
        interpreter = release / "venv" / "bin" / "python"
        interpreter.parent.mkdir(parents=True)
        record = (
            f'printf "%s\\n" "$0" "$@" >> "{self.argv_log}"\n'
            if self.argv_log is not None
            else ""
        )
        interpreter.write_text(
            f'#!/bin/sh\n{record}exec "{sys.executable}" "$@"\n', encoding="utf-8"
        )
        interpreter.chmod(0o755)

    def validate(self, _release: Path) -> None:
        return


class _Manager:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def install_unit(self, _rendered: str) -> Callable[[], None]:
        return lambda: None

    def restart(self) -> None:
        self.events.append("restart")

    def stop(self) -> None:
        self.events.append("stop")

    def enable(self) -> BootPersistence:
        return BootPersistence(True, "enabled")

    def boot_persistence(self) -> BootPersistence:
        return BootPersistence(True, "enabled")


class _Health:
    def __init__(self, healthy: bool = True) -> None:
        self.healthy = healthy

    def verify(self, release: Path) -> dict[str, object]:
        # Only the candidate fails, so the rollback target comes back healthy.
        if not self.healthy and release.name != "2.3.0":
            raise LinuxInstallError("post_install_health_failed", "critical")
        return {"device_id": "ori-01", "critical": False}


def _env_path(layout: InstallLayout) -> Path:
    """Outside `data/`, as the installer keeps it: anything else there occupies it."""
    return layout.root.parent / "runtime.env"


def _install(
    layout: InstallLayout,
    version: str,
    events: list[str] | None = None,
    *,
    healthy: bool = True,
    values: InstallerConfigInput | None = None,
    argv_log: Path | None = None,
) -> bool:
    env_file = _env_path(layout)
    result = install_composed_release(
        layout=layout,
        bundle=ExtractedReleaseBundle(
            layout.root, version, "linux-x86_64-python3.12", "3.12", 1, POLICIES
        ),
        values=values or InstallerConfigInput("ori-01", "Office", "Lagos"),
        service_profile=SystemdServiceProfile.user(),
        service_manager=_Manager([] if events is None else events),  # type: ignore[arg-type]
        unit_template=(ROOT / "packaging/systemd/ori-runtime.service.in").read_text(
            encoding="utf-8"
        ),
        env_file=env_file,
        validator_environment=service_environment(env_file, "user"),
        preparer=_Preparer(argv_log),  # type: ignore[arg-type]
        health_verifier=_Health(healthy),  # type: ignore[arg-type]
    )
    return result.install.changed


@pytest.fixture
def installed(tmp_path: Path) -> InstallLayout:
    """A first install of 2.3.0, after which the operator configured the device."""
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.3.0")
    config = layout.data / "ori.yaml"
    config.write_text(
        DEPLOYED.format(socket=layout.data / "health.sock"), encoding="utf-8"
    )
    config.chmod(0o640)
    return layout


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_first_install_generates_a_minimal_document(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    assert _install(layout, "2.3.0") is True

    document = yaml.safe_load((layout.data / "ori.yaml").read_text(encoding="utf-8"))
    assert document["device"]["id"] == "ori-01"
    assert document["sensors"] == []
    assert document["actions"]["relay"] == {"enabled": False}
    assert _mode(layout.data / "ori.yaml") == 0o600


def test_upgrade_keeps_deployed_sensors_and_relay(installed: InstallLayout) -> None:
    config = installed.data / "ori.yaml"
    before = config.read_bytes()

    # Identity values that differ from the file shape only a generated document.
    assert _install(
        installed,
        "2.4.0",
        values=InstallerConfigInput("ori-01", "Elsewhere", "Abuja", "server"),
    )

    assert config.read_bytes() == before
    document = yaml.safe_load(before)
    assert document["sensors"][0]["id"] == "system-cpu"
    assert document["actions"]["relay"]["gpio_pin"] == 26
    assert _mode(config) == 0o600
    assert installed.current.resolve() == installed.release("2.4.0")
    assert list(installed.data.glob(".ori.yaml.*")) == []


def test_same_version_rerun_keeps_deployed_config(installed: InstallLayout) -> None:
    config = installed.data / "ori.yaml"
    before = config.read_bytes()

    assert _install(installed, "2.3.0") is False

    assert config.read_bytes() == before
    assert _mode(config) == 0o600


def test_failed_upgrade_restores_deployed_content_and_mode(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    before = config.read_bytes()

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0", healthy=False)

    assert raised.value.code == "post_install_health_failed"
    assert config.read_bytes() == before
    assert _mode(config) == 0o640
    assert installed.current.resolve() == installed.release("2.3.0")


def _assert_refused_before_activation(layout: InstallLayout, events: list[str]) -> None:
    assert events == []
    assert layout.current.resolve() == layout.release("2.3.0")
    assert not layout.release("2.4.0").exists()
    assert list(layout.data.glob(".ori.yaml.*")) == []


def test_upgrade_refused_config_stops_before_activation_and_names_field(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    config.write_text(
        DEPLOYED.format(socket=installed.data / "health.sock").replace(
            "type: cpu_percent\n    protocol: psutil",
            "type: current\n    protocol: i2c\n    address: 0x48",
        ),
        encoding="utf-8",
    )
    config.chmod(0o640)
    before = config.read_bytes()
    events: list[str] = []

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0", events)

    assert raised.value.code == "config_validation_failed"
    assert "deployed configuration" in raised.value.detail
    assert "sensors[0]" in raised.value.detail
    assert repr(str(config)) in raised.value.detail
    assert ".tmp" not in raised.value.detail
    assert config.read_bytes() == before
    assert _mode(config) == 0o640
    _assert_refused_before_activation(installed, events)


def test_empty_deployed_config_is_refused_not_regenerated(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    config.write_bytes(b"")
    events: list[str] = []

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0", events)

    assert raised.value.code == "config_validation_failed"
    assert "deployed configuration" in raised.value.detail
    # The validator read a private copy; the refusal names the operator's file.
    assert f"Config file {str(config)!r} must be a YAML mapping" in (
        raised.value.detail
    )
    assert ".tmp" not in raised.value.detail
    assert config.read_bytes() == b""
    _assert_refused_before_activation(installed, events)


def test_oversized_deployed_config_is_refused_unread(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    config.write_bytes(b"#" * (1024 * 1024 + 1))
    events: list[str] = []

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0", events)

    assert raised.value.code == "config_validation_failed"
    assert "could not be read" in raised.value.detail
    assert config.stat().st_size == 1024 * 1024 + 1
    _assert_refused_before_activation(installed, events)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_unreadable_deployed_config_is_refused_not_replaced(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    before = config.read_bytes()
    config.chmod(0o000)
    events: list[str] = []
    try:
        with pytest.raises(LinuxInstallError) as raised:
            _install(installed, "2.4.0", events)
        assert _mode(config) == 0o000
    finally:
        config.chmod(0o600)

    assert raised.value.code == "config_validation_failed"
    assert "could not be read" in raised.value.detail
    assert config.read_bytes() == before
    _assert_refused_before_activation(installed, events)


@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_deployed_config_that_is_not_a_regular_file_is_refused(
    installed: InstallLayout, tmp_path: Path, kind: str
) -> None:
    config = installed.data / "ori.yaml"
    target = tmp_path / "elsewhere.yaml"
    config.replace(target)
    if kind == "symlink":
        config.symlink_to(target)
    else:
        os.mkfifo(config)
    target_bytes = target.read_bytes()
    events: list[str] = []

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0", events)

    assert raised.value.code == "config_validation_failed"
    assert config.is_symlink() is (kind == "symlink")
    assert target.read_bytes() == target_bytes
    _assert_refused_before_activation(installed, events)


def test_missing_config_on_an_installed_root_is_generated(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    config.unlink()

    _install(installed, "2.4.0")

    document = yaml.safe_load(config.read_text(encoding="utf-8"))
    assert document["sensors"] == []
    assert document["actions"]["relay"] == {"enabled": False}


# --- the config check sees the service environment file ----------------------

SECRET = "Fabricated-S3cret-Value"
WEBHOOK = """\
    incoming_webhook:
      enabled: true
      host: "127.0.0.1"
      port: 8080
      allowed_source_cidrs: []
      token: "${ORI_SMS_TOKEN}"
      signature:
        mode: token_only
"""


def _with_webhook(layout: InstallLayout, extra: str = "") -> bytes:
    config = layout.data / "ori.yaml"
    text = DEPLOYED.format(socket=layout.data / "health.sock").replace(
        "  sms:\n    enabled: false\n", "  sms:\n    enabled: false\n" + WEBHOOK
    )
    config.write_text(text + extra, encoding="utf-8")
    return config.read_bytes()


def _write_env(layout: InstallLayout, text: str) -> None:
    _env_path(layout).write_text(text, encoding="utf-8")


def test_upgrade_resolves_a_variable_from_the_service_environment_file(
    installed: InstallLayout, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    before = _with_webhook(installed)
    _write_env(installed, f"# webhook\nORI_SMS_TOKEN='{SECRET}'\n")
    argv_log = tmp_path / "argv.log"

    assert _install(installed, "2.4.0", argv_log=argv_log)

    assert (installed.data / "ori.yaml").read_bytes() == before
    assert installed.current.resolve() == installed.release("2.4.0")
    argv = argv_log.read_text(encoding="utf-8")
    assert "config\nvalidate\n" in argv
    assert SECRET not in argv
    captured = capfd.readouterr()
    assert SECRET not in captured.out + captured.err


def test_a_variable_only_the_installer_shell_sets_is_refused_by_name(
    installed: InstallLayout,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    before = _with_webhook(installed)
    _write_env(installed, "OTHER=1\n")
    monkeypatch.setenv("ORI_SMS_TOKEN", SECRET)
    events: list[str] = []

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0", events)

    assert raised.value.code == "config_validation_failed"
    assert (
        "actions.sms.incoming_webhook.token names an environment variable that "
        "is not set: ORI_SMS_TOKEN"
    ) in raised.value.detail
    assert SECRET not in raised.value.detail
    captured = capfd.readouterr()
    assert SECRET not in captured.out + captured.err
    assert (installed.data / "ori.yaml").read_bytes() == before
    _assert_refused_before_activation(installed, events)


def test_an_export_line_is_ignored_as_systemd_ignores_it(
    installed: InstallLayout,
) -> None:
    _with_webhook(installed)
    _write_env(installed, f"export ORI_SMS_TOKEN={SECRET}\n")

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0")

    assert "not set: ORI_SMS_TOKEN" in raised.value.detail
    assert SECRET not in raised.value.detail


def test_a_partly_resolved_secret_names_only_the_missing_variable(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    _with_webhook(installed)
    config.write_text(
        config.read_text(encoding="utf-8").replace(
            "        mode: token_only\n",
            "        mode: token_and_hmac\n"
            '        shared_secret: "${ORI_SMS_TOKEN}:${ORI_SMS_SECRET}"\n',
        ),
        encoding="utf-8",
    )
    _write_env(installed, f"ORI_SMS_TOKEN={SECRET}\n")

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0")

    assert (
        "signature.shared_secret names an environment variable that is not set: "
        "ORI_SMS_SECRET"
    ) in raised.value.detail
    assert SECRET not in raised.value.detail


def test_a_refusal_quoting_a_resolved_value_shows_the_variable(
    installed: InstallLayout,
) -> None:
    config = installed.data / "ori.yaml"
    config.write_text(
        DEPLOYED.format(socket=installed.data / "health.sock").replace(
            "primary_alert_channel: sms", 'primary_alert_channel: "${ORI_CHANNEL}"'
        ),
        encoding="utf-8",
    )
    _write_env(installed, f"ORI_CHANNEL={SECRET}\n")

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0")

    assert "${ORI_CHANNEL}" in raised.value.detail
    assert SECRET.lower() not in raised.value.detail.lower()


@pytest.mark.parametrize(
    ("scalar", "environment"),
    [
        ("0x${ORI_NUM}", "ORI_NUM=1c\n"),
        ("${ORI_A}8", "ORI_A=2\n"),
        ("${ORI_A}${ORI_B}", "ORI_A=2\nORI_B=8\n"),
        ("${ORI_A}_${ORI_B}", "ORI_A=2\nORI_B=8\n"),
    ],
)
def test_a_refused_number_composed_from_the_environment_is_never_shown(
    installed: InstallLayout,
    capfd: pytest.CaptureFixture[str],
    scalar: str,
    environment: str,
) -> None:
    config = installed.data / "ori.yaml"
    config.write_text(
        DEPLOYED.format(socket=installed.data / "health.sock").replace(
            "poll_interval_ms: 5000", f"poll_interval_ms: {scalar}"
        ),
        encoding="utf-8",
    )
    _write_env(installed, environment)

    with pytest.raises(LinuxInstallError) as raised:
        _install(installed, "2.4.0")

    shown = raised.value.detail + "".join(capfd.readouterr())
    assert re.search(r"(?<![0-9])28(?![0-9])", shown) is None
    assert "${ORI_" in raised.value.detail
