# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-release-bundle/v3's kept policies, through the install transaction.

What the corpus cannot show: the candidate's policies are recorded before the
switch and after every other step, a prior release is probed and rolled back
to only when the rule admits it, a stop between recording and switching
leaves the active release running and refuses to re-activate it, and the
record outlives `--uninstall` but not data removal.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.installer import linux
from ori.installer.linux import (
    InstallLayout,
    LinuxInstallError,
    SystemdServiceProfile,
    install_release,
    uninstall_runtime,
)
from ori.installer.release_policies import (
    KEPT_POLICIES,
    read_kept,
    record_kept,
)
from ori.security.release_bundles import RELEASE_POLICIES
from ori.security.release_signature import (
    Policy,
    ReleaseBundleError,
    operating_policies,
)
from tests.test_linux_installer import _prepare, _validate

S1 = operating_policies()
S3 = {
    **S1,
    "runtime_release_bundle": Policy(
        2, frozenset({"ed25519", "ml-dsa-87"}), frozenset({"ed25519", "ml-dsa-87"})
    ),
}
SECOND_PURPOSE = {
    **S1,
    "other_purpose": Policy(1, frozenset({"ed25519"}), frozenset({"ed25519"})),
}


def _install(
    layout: InstallLayout, version: str, policies: Any = S1, **overrides: Any
) -> Any:
    arguments: dict[str, Any] = {
        "layout": layout,
        "version": version,
        "policies": policies,
        "prepare": _prepare,
        "validate": _validate,
        "restart_service": lambda: None,
        "stop_service": lambda: None,
        "check_health": lambda _path: None,
    }
    arguments.update(overrides)
    return install_release(**arguments)


def _kept_file(layout: InstallLayout) -> Path:
    return layout.root / KEPT_POLICIES


def test_a_first_install_records_its_policies_at_the_root_and_with_the_release(
    tmp_path: Path,
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0", SECOND_PURPOSE)

    assert read_kept(layout.root) == SECOND_PURPOSE
    assert stat.S_IMODE(_kept_file(layout).stat().st_mode) == 0o600
    declared = json.loads((layout.release("2.6.0") / RELEASE_POLICIES).read_text())
    assert set(declared) == set(SECOND_PURPOSE)
    # Outside data/, which a system service owns.
    assert not _kept_file(layout).is_relative_to(layout.data)


def test_policies_are_recorded_after_every_other_step_and_before_the_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    order: list[str] = []
    real_record, real_switch = linux.record_kept, linux._set_active

    def record(root: Path, policies: Any) -> None:
        order.append("record")
        real_record(root, policies)

    def switch(layout_: InstallLayout, release: Path) -> None:
        order.append(f"switch {release.name}")
        real_switch(layout_, release)

    monkeypatch.setattr(linux, "record_kept", record)
    monkeypatch.setattr(linux, "_set_active", switch)
    _install(
        layout,
        "2.7.0",
        S3,
        prepare_activation=lambda _release: order.append("prepare_activation"),
        restart_service=lambda: order.append("restart"),
        check_health=lambda _path: order.append("health"),
    )

    assert order == [
        "prepare_activation",
        "record",
        "switch 2.7.0",
        "restart",
        "health",
    ]
    assert read_kept(layout.root) == S3


def test_a_release_below_a_kept_policy_is_refused_under_the_lock(
    tmp_path: Path,
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0", S3)
    prepared: list[Path] = []

    with pytest.raises(ReleaseBundleError) as refused:
        _install(layout, "2.7.0", S1, prepare=prepared.append)

    assert refused.value.code == "release_policy_rollback"
    assert prepared == []
    assert layout.current.resolve() == layout.release("2.6.0")


def test_a_release_omitting_a_kept_purpose_is_refused(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0", SECOND_PURPOSE)
    with pytest.raises(ReleaseBundleError) as refused:
        _install(layout, "2.7.0", S1)
    assert refused.value.code == "release_policy_rollback"


def test_rollback_is_admitted_after_an_upgrade_that_changes_no_policy(
    tmp_path: Path,
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")

    def health(path: Path) -> None:
        if path.name == "2.7.0":
            raise RuntimeError("critical health")

    with pytest.raises(LinuxInstallError) as failed:
        _install(layout, "2.7.0", check_health=health)

    assert failed.value.code == "post_install_health_failed"
    assert "rolled back" in failed.value.detail
    assert layout.current.resolve() == layout.release("2.6.0")
    assert not layout.release("2.7.0").exists()


def test_rollback_is_refused_after_a_raise_and_says_why(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    undone: list[str] = []

    def health(path: Path) -> None:
        if path.name == "2.7.0":
            raise RuntimeError("critical health")

    with pytest.raises(LinuxInstallError) as failed:
        _install(
            layout,
            "2.7.0",
            S3,
            check_health=health,
            rollback_activation=lambda: undone.append("assets"),
        )

    assert failed.value.code == "post_install_health_failed"
    assert "automatic rollback refused (release_policy_rollback)" in failed.value.detail
    assert "kept policies" in failed.value.detail
    # The candidate stays, with its assets; the prior release is not restored.
    assert layout.current.resolve() == layout.release("2.7.0")
    assert undone == []
    assert read_kept(layout.root) == S3


def test_rollback_to_a_release_that_predates_v3_is_refused(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.5.2")
    (layout.release("2.5.2") / RELEASE_POLICIES).unlink()
    linux._set_active(layout, layout.release("2.5.2"))
    _kept_file(layout).unlink()

    def health(path: Path) -> None:
        if path.name == "2.6.0":
            raise RuntimeError("critical health")

    with pytest.raises(LinuxInstallError) as failed:
        _install(layout, "2.6.0", check_health=health)

    assert "refused (release_predates_contract)" in failed.value.detail
    assert layout.current.resolve() == layout.release("2.6.0")


def test_a_prior_release_is_probed_only_when_the_rule_admits_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    probed: list[str] = []
    scopes: list[list[str]] = []
    monkeypatch.setattr(
        linux, "_assert_release_starts", lambda r: probed.append(r.name)
    )
    monkeypatch.setattr(linux.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        linux.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=1001, pw_gid=1002)
    )
    monkeypatch.setattr(
        linux,
        "apply_system_service_permissions",
        lambda _layout, _profile, *, allowed_data_sockets, releases: scopes.append(
            [r.name for r in releases]
        ),
    )
    system = SystemdServiceProfile.system()

    _install(layout, "2.7.0", service_profile=system)
    _install(layout, "2.8.0", S3, service_profile=system)

    assert probed == ["2.6.0"]
    assert scopes == [["2.7.0", "2.6.0"], ["2.8.0"]]


def test_a_stop_between_recording_and_switching_keeps_the_active_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")

    def power_cut(_layout: InstallLayout, _release: Path) -> None:
        raise KeyboardInterrupt  # the process stops; no handler runs

    monkeypatch.setattr(linux, "_set_active", power_cut)
    with pytest.raises(KeyboardInterrupt):
        _install(layout, "2.7.0", S3)
    monkeypatch.undo()

    assert layout.current.resolve() == layout.release("2.6.0")
    assert read_kept(layout.root) == S3
    # Re-activating 2.6.0, by reinstalling it, is refused; installing the
    # candidate again recovers.
    with pytest.raises(ReleaseBundleError) as refused:
        _install(layout, "2.6.0", S1)
    assert refused.value.code == "release_policy_rollback"
    _install(layout, "2.7.0", S3)
    assert layout.current.resolve() == layout.release("2.7.0")


def test_reinstalling_the_same_version_is_idempotent_while_admitted(
    tmp_path: Path,
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    assert _install(layout, "2.6.0").changed is False
    record_kept(layout.root, S3)
    with pytest.raises(ReleaseBundleError) as refused:
        _install(layout, "2.6.0")
    assert refused.value.code == "release_policy_rollback"


def test_a_downgrade_flag_never_overrides_a_kept_policy(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.7.0", S3)
    with pytest.raises(ReleaseBundleError) as refused:
        _install(layout, "2.6.0", S1, allow_downgrade=True)
    assert refused.value.code == "release_policy_rollback"


def test_an_unreadable_record_refuses_every_activation(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    _kept_file(layout).write_text("{not json")
    with pytest.raises(ReleaseBundleError) as refused:
        _install(layout, "2.7.0")
    assert refused.value.code == "release_policy_rollback"


def test_a_symlinked_record_is_refused(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_bytes(_kept_file(layout).read_bytes())
    _kept_file(layout).unlink()
    _kept_file(layout).symlink_to(elsewhere)
    with pytest.raises(ReleaseBundleError) as refused:
        read_kept(layout.root)
    assert refused.value.code == "release_policy_rollback"


def test_a_failed_record_leaves_the_active_release_and_undoes_the_assets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0")
    undone: list[str] = []

    def unwritable(_root: Path, _policies: Any) -> None:
        raise OSError("read-only filesystem")

    monkeypatch.setattr(linux, "record_kept", unwritable)
    with pytest.raises(LinuxInstallError) as failed:
        _install(layout, "2.7.0", rollback_activation=lambda: undone.append("assets"))

    assert failed.value.code == "unsafe_install_root"
    assert undone == ["assets"]
    assert layout.current.resolve() == layout.release("2.6.0")
    assert not layout.release("2.7.0").exists()


def test_a_failed_first_install_takes_its_record_with_the_root(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")

    def health(_path: Path) -> None:
        raise RuntimeError("critical health")

    with pytest.raises(LinuxInstallError):
        _install(layout, "2.6.0", check_health=health)
    assert not layout.root.exists()


def test_a_failed_install_into_a_kept_root_keeps_the_record(tmp_path: Path) -> None:
    """A root that outlived `--uninstall` holds a record this run did not make."""
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0", S3)
    uninstall_runtime(layout=layout, stop_service=lambda: None)

    def health(_path: Path) -> None:
        raise RuntimeError("critical health")

    with pytest.raises(LinuxInstallError):
        _install(layout, "2.7.0", S3, check_health=health)
    assert read_kept(layout.root) == S3


def test_the_record_outlives_uninstall_but_not_data_removal(tmp_path: Path) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.7.0", S3)

    uninstall_runtime(layout=layout, stop_service=lambda: None)
    assert read_kept(layout.root) == S3
    with pytest.raises(ReleaseBundleError):
        _install(layout, "2.6.0", S1)

    uninstall_runtime(layout=layout, stop_service=lambda: None, remove_data=True)
    assert read_kept(layout.root) == {}
    assert not os.path.lexists(_kept_file(layout))


# --- every entry point reads the kept policies at step 5 ---------------------


class _VerifiedError(Exception):
    """Raised by the stand-in verifier with the kept policies it was given."""


def _capture_kept(**kwargs: Any) -> Any:
    raise _VerifiedError(kwargs["kept"]())


def _write_kept(root: Path, policies: Any) -> None:
    root.mkdir(parents=True, exist_ok=True)
    record_kept(root, policies)


def test_the_installer_cli_verifies_against_its_roots_kept_policies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.installer import cli
    from tests.test_linux_installer_cli import _install_args

    _write_kept(tmp_path / "ori", S3)
    monkeypatch.setattr(
        cli, "detected_release_target", lambda: "linux-x86_64-python3.12"
    )
    monkeypatch.setattr(cli, "require_trusted_base_interpreter", lambda _profile: None)
    monkeypatch.setattr(cli, "verify_release_bundle", _capture_kept)
    with pytest.raises(_VerifiedError) as verified:
        cli._install(cli.build_parser().parse_args(_install_args(tmp_path)))
    assert verified.value.args[0] == [S3]


@pytest.mark.parametrize(
    ("given", "answer", "read"),
    [
        ({"root": "system-root"}, "2", [S3]),
        ({"scope": "user"}, None, [S1]),
        ({}, "1", [S3]),
        ({}, "2", [S1]),
    ],
    ids=["root-then-prompt", "scope", "prompt-system", "prompt-user"],
)
def test_the_upgrade_path_settles_the_scope_then_reads_that_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    given: dict[str, str],
    answer: str | None,
    read: list[Any],
) -> None:
    import argparse

    from ori.installer import upgrade

    roots = {"user": tmp_path / "user", "system": tmp_path / "system"}
    _write_kept(roots["user"], S1)
    _write_kept(roots["system"], S3)
    root = roots["system"] if given.get("root") else None
    monkeypatch.setattr(
        upgrade,
        "release_layout",
        lambda scope, chosen: InstallLayout.resolve(chosen or roots[scope]),
    )
    monkeypatch.setattr(
        upgrade, "operator_channel", lambda: ((lambda _q: answer or ""), print)
    )
    monkeypatch.setattr(upgrade.scope_prompt.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(
        upgrade, "detected_release_target", lambda: "linux-x86_64-python3.12"
    )
    monkeypatch.setattr(upgrade, "verify_release_bundle", _capture_kept)
    for name in ("bundle", "signature"):
        (tmp_path / name).write_bytes(b"x")
    args = argparse.Namespace(
        bundle=str(tmp_path / "bundle"),
        signature=str(tmp_path / "signature"),
        expected_version=None,
        scope=given.get("scope"),
        root=root,
        unattended=False,
    )
    with pytest.raises(_VerifiedError) as verified:
        upgrade.install_from_bundle(args)
    assert verified.value.args[0] == read
    # The settled scope is what the incoming installer is handed.
    assert args.scope in {"user", "system"}


def test_an_unattended_upgrade_naming_no_scope_is_refused_before_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse

    from ori.installer import upgrade

    monkeypatch.setattr(upgrade, "verify_release_bundle", _capture_kept)
    for name in ("bundle", "signature"):
        (tmp_path / name).write_bytes(b"x")
    args = argparse.Namespace(
        bundle=str(tmp_path / "bundle"),
        signature=str(tmp_path / "signature"),
        expected_version=None,
        scope=None,
        root=None,
        unattended=True,
    )
    with pytest.raises(upgrade.UpgradeError, match="requires --scope"):
        upgrade.install_from_bundle(args)


@pytest.mark.parametrize("kind", ["fifo", "directory"])
def test_a_record_that_is_not_a_file_refuses_without_blocking(
    tmp_path: Path, kind: str
) -> None:
    record = tmp_path / KEPT_POLICIES
    os.mkfifo(record) if kind == "fifo" else record.mkdir()
    with pytest.raises(ReleaseBundleError) as refused:
        read_kept(tmp_path)
    assert refused.value.code == "release_policy_rollback"


def test_a_failed_first_install_keeps_its_record_when_the_root_survives(
    tmp_path: Path,
) -> None:
    """The candidate ran and left data: it operated, so its policies stay."""
    layout = InstallLayout.resolve(tmp_path / "ori")

    def health(_path: Path) -> None:
        (layout.data / "ori_state.db").write_bytes(b"state")
        raise RuntimeError("critical health")

    with pytest.raises(LinuxInstallError):
        _install(layout, "2.6.0", S3, check_health=health)
    assert read_kept(layout.root) == S3


def test_reinstalling_an_existing_release_tree_rewrites_its_record(
    tmp_path: Path,
) -> None:
    layout = InstallLayout.resolve(tmp_path / "ori")
    _install(layout, "2.6.0", S1)
    _install(layout, "2.7.0", S1)
    (layout.release("2.6.0") / RELEASE_POLICIES).write_text("{}")
    _install(layout, "2.6.0", S1, allow_downgrade=True)
    recorded = json.loads((layout.release("2.6.0") / RELEASE_POLICIES).read_text())
    assert set(recorded) == set(S1)
