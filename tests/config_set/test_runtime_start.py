# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The runtime's start decides the presented document against the record.

Driven through `OriRuntime.start()`. The store stage is replaced by a stop, so
each test also shows the record is committed, or the start refused, before the
state store opens.
"""

from __future__ import annotations

import os
import textwrap
from pathlib import Path

import pytest

from ori.config import ConfigValidationError
from ori.config_set import location as location_module
from ori.config_set.location import record_directory
from ori.config_set.record import Unlatched, read_record
from ori.runtime import OriRuntime
from tests.package_layout import patch_runtime

_MODULE = Path("venv/lib/python3.12/site-packages/ori/config_set/location.py")


class _StoreReachedError(Exception):
    """The configuration stage passed and the start reached the store."""


@pytest.fixture(autouse=True)
def _stop_at_the_store(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _stop(self: OriRuntime, context: object) -> None:
        raise _StoreReachedError

    monkeypatch.setattr(OriRuntime, "_stage_store", _stop)


def _document(path: Path, device_id: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        textwrap.dedent(f"""\
            device:
              id: {device_id}
              name: Test Device
              location: Test Lab
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
            actions:
              primary_alert_channel: sms
              whatsapp: {{enabled: false}}
              sms: {{enabled: false}}
              relay: {{enabled: false}}
            logging:
              file: {path.parent.parent / "ori.log"}
        """),
        encoding="utf-8",
    )
    return path


def _managed(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An installation whose active release is the code running the start."""
    (root / "releases" / "2.6.0").mkdir(parents=True)
    (root / "data").mkdir()
    (root / "current").symlink_to(root / "releases" / "2.6.0")
    monkeypatch.setattr(
        location_module, "__file__", str(root / "releases" / "2.6.0" / _MODULE)
    )
    return root.resolve() / "data"


async def _start(config: Path) -> None:
    await OriRuntime(config_path=str(config)).start()


async def test_a_fresh_managed_install_is_accepted_and_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _managed(tmp_path / "ori", monkeypatch)
    config = _document(data / "ori.yaml", "site-a-01")
    with pytest.raises(_StoreReachedError):
        await _start(config)
    stored = read_record(data / "config-set")
    assert isinstance(stored, Unlatched) and stored.device_id == "site-a-01"
    assert stored.legacy_document


@pytest.mark.parametrize("held", ["ori_state.db", "ori_evidence.db", "notes.txt"])
async def test_an_occupied_managed_install_is_judged_by_its_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    """Anything in `data/` besides the document and the record directory occupies it.

    The presented document sits in an empty directory of its own, so the
    paths it anchors (the store, the evidence key) name nothing that exists.
    """
    data = _managed(tmp_path / "ori", monkeypatch)
    _document(data / "ori.yaml", "site-a-01")
    (data / held).write_bytes(b"x")
    elsewhere = _document(tmp_path / "empty" / "conf" / "ori.yaml", "site-a-01")
    for config in (data / "ori.yaml", elsewhere):
        with pytest.raises(
            ConfigValidationError, match=rf"occupied installation \(.*{held}"
        ):
            await _start(config)
    assert not (data / "config-set" / "record.json").exists()


async def test_an_empty_record_directory_leaves_a_managed_install_fresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _managed(tmp_path / "ori", monkeypatch)
    (data / "config-set").mkdir(mode=0o700)
    config = _document(data / "ori.yaml", "site-a-01")
    with pytest.raises(_StoreReachedError):
        await _start(config)
    assert (data / "config-set" / "record.json").exists()


async def test_an_unmanaged_store_beside_the_document_occupies_it(
    tmp_path: Path,
) -> None:
    config = _document(tmp_path / "dev" / "conf" / "ori.yaml", "dev-01")
    (config.parent / "ori_state.db").write_bytes(b"")
    with pytest.raises(ConfigValidationError, match="occupied installation"):
        await _start(config)
    assert not (record_directory() / "record.json").exists()


async def test_a_second_device_on_one_account_is_refused(tmp_path: Path) -> None:
    first = _document(tmp_path / "a" / "conf" / "ori.yaml", "dev-a")
    with pytest.raises(_StoreReachedError):
        await _start(first)
    before = (record_directory() / "record.json").read_bytes()
    second = _document(tmp_path / "b" / "conf" / "ori.yaml", "dev-b")
    with pytest.raises(ConfigValidationError, match="bound to device 'dev-a'"):
        await _start(second)
    assert (record_directory() / "record.json").read_bytes() == before
    with pytest.raises(_StoreReachedError):
        await _start(first)


async def test_each_test_has_its_own_unmanaged_record(
    tmp_path: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """The suite's fixture points XDG_STATE_HOME into this test's temporary tree."""
    state_home = Path(os.environ["XDG_STATE_HOME"])
    assert state_home.is_relative_to(tmp_path_factory.getbasetemp())
    assert record_directory() == state_home / "ori" / "config-set"
    assert not record_directory().exists()
    with pytest.raises(_StoreReachedError):
        await _start(_document(tmp_path / "x" / "conf" / "ori.yaml", "dev-b"))
    assert (record_directory() / "record.json").exists()


async def test_a_data_root_that_cannot_be_listed_is_occupied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _managed(tmp_path / "ori", monkeypatch)
    elsewhere = _document(tmp_path / "empty" / "conf" / "ori.yaml", "site-a-01")
    data.chmod(0o300)
    try:
        with pytest.raises(ConfigValidationError, match="occupied installation"):
            await _start(elsewhere)
    finally:
        data.chmod(0o700)


async def test_a_refused_document_commits_nothing_in_any_posture(
    tmp_path: Path,
) -> None:
    """A document the start step refuses after reading the record stops the start."""
    config = _document(tmp_path / "p" / "conf" / "ori.yaml", "prod-01")
    config.write_text(
        config.read_text().replace(
            "  location: Test Lab\n",
            "  location: Test Lab\n  deployment_profile: production\n",
        )
    )
    with pytest.raises(ConfigValidationError, match="production posture requires"):
        await _start(config)
    assert not (record_directory() / "record.json").exists()


@pytest.mark.parametrize("presented", ["binding.json", ".binding.json.k3x_9qaz.tmp"])
async def test_a_binding_delivered_before_the_first_start_leaves_it_fresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, presented: str
) -> None:
    """`commissioning deliver` before a first start lays down no runtime state."""
    data = _managed(tmp_path / "ori", monkeypatch)
    config = _document(data / "ori.yaml", "site-a-01")
    (data / "commissioning").mkdir()
    (data / "commissioning" / presented).write_bytes(b"{}")
    with pytest.raises(_StoreReachedError):
        await _start(config)
    assert (data / "config-set" / "record.json").exists()


@pytest.mark.parametrize("held", ["ori_state.db", "binding.json.bak"])
async def test_anything_else_in_the_binding_directory_occupies_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    data = _managed(tmp_path / "ori", monkeypatch)
    config = _document(data / "ori.yaml", "site-a-01")
    (data / "commissioning").mkdir()
    (data / "commissioning" / "binding.json").write_bytes(b"{}")
    (data / "commissioning" / held).write_bytes(b"x")
    with pytest.raises(
        ConfigValidationError, match=rf"occupied installation \(.*commissioning/{held}"
    ):
        await _start(config)
    assert not (data / "config-set" / "record.json").exists()


async def test_a_host_refusal_commits_no_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The start's host checks run on the decided Config before the commit."""
    config = _document(tmp_path / "c" / "conf" / "ori.yaml", "host-01")

    def _refuse(*_args: object) -> None:
        raise ConfigValidationError("simulated: a required backend is missing")

    patch_runtime(monkeypatch, "validate_required_runtime_capabilities", _refuse)
    with pytest.raises(ConfigValidationError, match="a required backend"):
        await _start(config)
    assert not (record_directory() / "record.json").exists()


async def test_the_start_runs_on_the_decided_config_without_reloading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ori.config import Config
    from ori.startup_stages import StartupContext

    loads: list[Config] = []
    original = Config.load.__func__  # type: ignore[attr-defined]

    def _counted(cls: type[Config], *args: object, **kwargs: object) -> Config:
        loaded = original(cls, *args, **kwargs)
        loads.append(loaded)
        return loaded

    monkeypatch.setattr(Config, "load", classmethod(_counted))
    config = _document(tmp_path / "d" / "conf" / "ori.yaml", "dev-01")
    runtime = OriRuntime(config_path=str(config))
    context = StartupContext()
    await runtime._stage_configuration(context)
    assert len(loads) == 1 and context.config is loads[0]


@pytest.mark.parametrize("kind", ["directory", "symlink"])
async def test_a_binding_name_that_is_no_regular_file_occupies_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    data = _managed(tmp_path / "ori", monkeypatch)
    config = _document(data / "ori.yaml", "site-a-01")
    binding = data / "commissioning" / "binding.json"
    binding.parent.mkdir()
    if kind == "directory":
        binding.mkdir()
    else:
        (tmp_path / "elsewhere.json").write_bytes(b"{}")
        binding.symlink_to(tmp_path / "elsewhere.json")
    with pytest.raises(
        ConfigValidationError, match=r"occupied installation \(.*binding\.json"
    ):
        await _start(config)
    assert not (data / "config-set" / "record.json").exists()
