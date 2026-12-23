# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Where the record lives: from the running release, never from an argument."""

from __future__ import annotations

from pathlib import Path

import pytest

from ori.config_set.location import RecordLocationError, record_directory

_MODULE = Path("venv/lib/python3.12/site-packages/ori/config_set/location.py")


def _install(root: Path, *versions: str, current: str | None = None) -> None:
    for version in versions:
        (root / "releases" / version).mkdir(parents=True)
    (root / "data").mkdir(parents=True)
    if current is not None:
        (root / "current").symlink_to(root / "releases" / current)


def test_a_managed_release_keeps_the_record_under_its_installation(
    tmp_path: Path,
) -> None:
    root = tmp_path / "ori"
    _install(root, "2.6.0", current="2.6.0")
    module = root / "releases" / "2.6.0" / _MODULE
    assert record_directory(module) == root.resolve() / "data" / "config-set"


def test_a_symlinked_root_resolves_to_one_record(tmp_path: Path) -> None:
    real = tmp_path / "real"
    _install(real, "2.6.0", current="2.6.0")
    (tmp_path / "opt").symlink_to(real)
    through_link = tmp_path / "opt" / "releases" / "2.6.0" / _MODULE
    direct = real / "releases" / "2.6.0" / _MODULE
    assert record_directory(through_link) == record_directory(direct)
    assert record_directory(through_link) == real.resolve() / "data" / "config-set"


def test_a_release_the_installation_does_not_run_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "ori"
    _install(root, "2.5.2", "2.6.0", current="2.6.0")
    with pytest.raises(RecordLocationError, match="not the active release"):
        record_directory(root / "releases" / "2.5.2" / _MODULE)


def test_a_release_with_no_active_installation_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "ori"
    _install(root, "2.6.0")
    with pytest.raises(RecordLocationError, match="not an installation's active"):
        record_directory(root / "releases" / "2.6.0" / _MODULE)


def test_current_pointing_outside_the_releases_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "ori"
    _install(root, "2.6.0")
    outside = tmp_path / "planted" / "releases" / "2.6.0"
    outside.mkdir(parents=True)
    (root / "current").symlink_to(outside)
    with pytest.raises(RecordLocationError):
        record_directory(root / "releases" / "2.6.0" / _MODULE)


def test_a_managed_location_reads_no_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record's place comes from the layout, never from parsing ori.yaml."""
    root = tmp_path / "ori"
    _install(root, "2.6.0", current="2.6.0")
    (root / "data" / "ori.yaml").write_text("device: {id: other-device}\n")

    def _refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("the record location read a configuration document")

    monkeypatch.setattr("ori.installer.paths.read_config_document", _refuse)
    module = root / "releases" / "2.6.0" / _MODULE
    assert record_directory(module) == root.resolve() / "data" / "config-set"


def test_an_unmanaged_run_keeps_the_record_per_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = tmp_path / "checkout" / "ori" / "config_set" / "location.py"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert record_directory(module) == tmp_path / "state" / "ori" / "config-set"
    # A relative XDG_STATE_HOME is invalid under the base-directory rule.
    monkeypatch.setenv("XDG_STATE_HOME", "relative/state")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert record_directory(module) == (
        tmp_path / "home" / ".local" / "state" / "ori" / "config-set"
    )


def test_no_configuration_path_or_variable_moves_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "ori"
    _install(root, "2.6.0", current="2.6.0")
    module = root / "releases" / "2.6.0" / _MODULE
    expected = record_directory(module)
    for name in ("ORI_CONFIG", "ORI_CONFIG_PATH", "ORI_DATA_DIR", "XDG_STATE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "attacker"))
    assert record_directory(module) == expected
