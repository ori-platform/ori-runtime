# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A re-run under another supported interpreter never switches target silently.

The target an installed release was built for is the one in the verified
manifest it keeps. Activating a release built for another target is refused as
`target_changed` unless the operator passes `--allow-target-change`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from ori.installer import cli
from ori.installer.linux import (
    BootPersistence,
    ComposedInstallResult,
    InstallerConfigInput,
    InstallLayout,
    LinuxInstallError,
    SystemdServiceProfile,
    install_composed_release,
)
from ori.security.release_bundles import (
    MANIFEST_SCHEMA,
    RELEASE_MANIFEST,
    ExtractedReleaseBundle,
)
from ori.security.release_signature import ReleaseBundleError, operating_policies
from tests.test_linux_installer import _service_template

ELEVEN = "linux-aarch64-python3.11"
THIRTEEN = "linux-aarch64-python3.13"


class _Preparer:
    """Builds a release and leaves its manifest, as the offline preparer does."""

    def __init__(self, bundle: ExtractedReleaseBundle, built: list[str]) -> None:
        self._bundle = bundle
        self._built = built

    def prepare(self, release: Path) -> None:
        self._built.append(self._bundle.runtime_version)
        interpreter = release / "venv" / "bin" / "python"
        interpreter.parent.mkdir(parents=True)
        interpreter.write_bytes(b"python")
        interpreter.chmod(0o700)
        self._bundle.leave_manifest(release)

    def validate(self, _release: Path) -> None:
        return


class _Manager:
    def install_unit(self, _rendered: str) -> Callable[[], None]:
        return lambda: None

    def restart(self) -> None:
        return

    def stop(self) -> None:
        return

    def enable(self) -> BootPersistence:
        return BootPersistence(True, "enabled")


class _Health:
    def verify(self, _release: Path) -> dict[str, object]:
        return {"device_id": "ori-01", "critical": False}


def _bundle(tmp_path: Path, version: str, target: str) -> ExtractedReleaseBundle:
    root = tmp_path / "bundles" / f"{version}-{target}"
    root.mkdir(parents=True)
    python = target.rsplit("python", 1)[1]
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "runtime_version": version,
        "target": target,
        "python": python,
        "files": [],
    }
    (root / RELEASE_MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
    return ExtractedReleaseBundle(
        root, version, target, python, 0, operating_policies()
    )


def _install(
    tmp_path: Path,
    bundle: ExtractedReleaseBundle,
    built: list[str],
    allow_downgrade: bool = False,
    allow_target_change: bool = False,
) -> ComposedInstallResult:
    layout = InstallLayout.resolve(tmp_path / "ori")
    return install_composed_release(
        layout=layout,
        bundle=bundle,
        values=InstallerConfigInput("ori-01", "Office", "Lagos"),
        service_profile=SystemdServiceProfile.user(),
        service_manager=_Manager(),  # type: ignore[arg-type]
        unit_template=_service_template(),
        env_file=layout.data / "runtime.env",
        validator_environment={},
        preparer=_Preparer(bundle, built),  # type: ignore[arg-type]
        health_verifier=_Health(),  # type: ignore[arg-type]
        allow_downgrade=allow_downgrade,
        allow_target_change=allow_target_change,
    )


@pytest.fixture(autouse=True)
def _no_config_provisioning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "ori.installer.linux.provision_runtime_config",
        lambda **_kwargs: lambda: None,
    )


def _active(tmp_path: Path) -> str:
    return (tmp_path / "ori" / "current").resolve().name


def test_an_upgrade_built_for_another_target_is_refused_before_it_is_built(
    tmp_path: Path,
) -> None:
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.5.0", ELEVEN), built)

    with pytest.raises(ReleaseBundleError) as refused:
        _install(tmp_path, _bundle(tmp_path, "2.6.0", THIRTEEN), built)

    assert refused.value.code == "target_changed"
    assert ELEVEN in refused.value.detail and THIRTEEN in refused.value.detail
    assert "--allow-target-change" in refused.value.detail
    assert built == ["2.5.0"]
    assert _active(tmp_path) == "2.5.0"
    assert not (tmp_path / "ori" / "releases" / "2.6.0").exists()


def test_allow_target_change_installs_the_other_target(tmp_path: Path) -> None:
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.5.0", ELEVEN), built)

    _install(
        tmp_path,
        _bundle(tmp_path, "2.6.0", THIRTEEN),
        built,
        allow_target_change=True,
    )

    assert _active(tmp_path) == "2.6.0"
    manifest = tmp_path / "ori" / "releases" / "2.6.0" / RELEASE_MANIFEST
    assert json.loads(manifest.read_text(encoding="utf-8"))["target"] == THIRTEEN


def test_an_upgrade_on_the_same_target_is_admitted(tmp_path: Path) -> None:
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.5.0", ELEVEN), built)

    _install(tmp_path, _bundle(tmp_path, "2.6.0", ELEVEN), built)

    assert _active(tmp_path) == "2.6.0"


def test_a_same_version_rerun_keeps_the_release_it_has(tmp_path: Path) -> None:
    """Nothing is rebuilt, so the active target does not change and nothing is
    refused."""
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.5.0", ELEVEN), built)

    result = _install(tmp_path, _bundle(tmp_path, "2.5.0", THIRTEEN), built)

    assert result.install.changed is False
    assert built == ["2.5.0"]


def test_switching_to_a_release_already_built_for_another_target_is_refused(
    tmp_path: Path,
) -> None:
    """A kept release keeps the target it was built for, whatever this run's."""
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.5.0", THIRTEEN), built)
    _install(
        tmp_path,
        _bundle(tmp_path, "2.6.0", ELEVEN),
        built,
        allow_target_change=True,
    )

    with pytest.raises(ReleaseBundleError) as refused:
        _install(
            tmp_path,
            _bundle(tmp_path, "2.5.0", ELEVEN),
            built,
            allow_downgrade=True,
        )

    assert refused.value.code == "target_changed"
    assert _active(tmp_path) == "2.6.0"


def test_a_downgrade_to_another_target_keeps_the_downgrade_refusal(
    tmp_path: Path,
) -> None:
    """The target check follows every earlier refusal, which keeps its own code."""
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.6.0", ELEVEN), built)

    with pytest.raises(LinuxInstallError) as refused:
        _install(tmp_path, _bundle(tmp_path, "2.5.0", THIRTEEN), built)

    assert refused.value.code == "downgrade_forbidden"
    assert built == ["2.6.0"]
    assert _active(tmp_path) == "2.6.0"


def test_allow_target_change_overrides_no_downgrade_refusal(tmp_path: Path) -> None:
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.6.0", ELEVEN), built)

    with pytest.raises(LinuxInstallError) as refused:
        _install(
            tmp_path,
            _bundle(tmp_path, "2.5.0", THIRTEEN),
            built,
            allow_target_change=True,
        )

    assert refused.value.code == "downgrade_forbidden"
    assert _active(tmp_path) == "2.6.0"


def test_an_active_release_without_a_manifest_compares_nothing(
    tmp_path: Path,
) -> None:
    built: list[str] = []
    _install(tmp_path, _bundle(tmp_path, "2.5.0", ELEVEN), built)
    (tmp_path / "ori" / "releases" / "2.5.0" / RELEASE_MANIFEST).unlink()

    _install(tmp_path, _bundle(tmp_path, "2.6.0", THIRTEEN), built)

    assert _active(tmp_path) == "2.6.0"


@pytest.mark.parametrize("flag", [False, True])
def test_the_installer_cli_forwards_the_flag_to_the_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flag: bool,
) -> None:
    extracted_root = tmp_path / "extracted"
    (extracted_root / "systemd").mkdir(parents=True)
    (extracted_root / "systemd" / "ori-runtime.service").write_text("unit")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    monkeypatch.setattr(cli.prerequisites, "ensure", lambda **_kwargs: [])
    monkeypatch.setattr(cli, "ensure_evidence_secret", _existing_secret)
    monkeypatch.setattr(cli, "detected_release_target", lambda: THIRTEEN)
    monkeypatch.setattr(cli, "pinned_release_keys", dict)
    monkeypatch.setattr(
        cli, "verify_release_bundle", lambda **_kwargs: SimpleNamespace()
    )
    monkeypatch.setattr(
        cli,
        "extract_verified_bundle",
        lambda _verified, *, destination: SimpleNamespace(root=extracted_root),
    )
    monkeypatch.setattr(cli, "SystemdServiceManager", lambda **_kwargs: object())
    seen: dict[str, object] = {}

    def compose(**kwargs: object) -> object:
        seen.update(kwargs)
        raise ReleaseBundleError("target_changed", "refused for the test")

    monkeypatch.setattr(cli, "install_composed_release", compose)
    arguments = [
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
        "--json",
    ] + (["--allow-target-change"] if flag else [])

    with pytest.raises(SystemExit) as exited:
        cli.main(arguments)

    assert exited.value.code == 2
    assert seen["allow_target_change"] is flag
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["code"] == "target_changed"


def _existing_secret(*_args: object) -> object:
    from ori.installer.evidence_secret import SecretOutcome

    return SecretOutcome("existing_secret")
