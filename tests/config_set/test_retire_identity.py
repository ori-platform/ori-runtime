# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Identity replacement on the same installation, through the start and the CLI."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from ori import cli
from ori.config_set import location as location_module
from ori.config_set.location import RecordLocation
from ori.config_set.record import Latched, Unlatched, encode, read_record, retired_name
from ori.config_set.retire import RetireError, retire_identity
from ori.config_set.transitions import RecordBoundError

from .test_set_transitions_vectors import DEVICE, Case
from .test_start import _bind, _doc, _start, case

__all__ = ["case"]


def _live(case: Case, device_id: str) -> None:
    case.record_dir.mkdir(mode=0o700, exist_ok=True)
    (case.record_dir / "record.json").write_bytes(encode(Unlatched(device_id)))


def _retire(case: Case) -> str:
    return asyncio.run(retire_identity(RecordLocation(case.record_dir, None)))


def _retired_by(case: Case, *device_ids: str) -> None:
    """Records retired for *device_ids*, beside the state they left."""
    for device_id in device_ids:
        _live(case, device_id)
        assert _retire(case) == device_id
    case.store.write_bytes(b"")


def test_a_new_identity_starts_fresh_beside_the_retired_ones_state(
    case: Case,
) -> None:
    _retired_by(case, "edge-0")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert (report.outcome, report.verdict) == ("start", "accepted")
    stored = read_record(case.record_dir)
    assert isinstance(stored, Latched) and stored.device_id == DEVICE
    assert (case.record_dir / retired_name("edge-0")).exists()
    # The next start reads the new identity's live record.
    assert _start(case, hardened=False).outcome == "start"


def test_every_retired_identity_is_refused_and_nothing_is_written(
    case: Case,
) -> None:
    _retired_by(case, "edge-0", DEVICE)
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "retired" in report.reason
    assert not (case.record_dir / "record.json").exists()


def test_a_retired_identity_cannot_bind(case: Case) -> None:
    _retired_by(case, "edge-0")
    with pytest.raises(RecordBoundError, match="retired"):
        _bind(case, "edge-0")
    assert not (case.record_dir / "record.json").exists()


def test_a_live_record_beside_a_retired_one_still_binds_its_device(
    case: Case,
) -> None:
    _retired_by(case, "edge-0")
    _live(case, "edge-2")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "edge-2" in report.reason


def test_a_retired_record_beside_anything_else_is_occupied(case: Case) -> None:
    _retired_by(case, "edge-0")
    (case.record_dir / "notes.txt").write_bytes(b"")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "occupied" in report.reason


def test_a_retired_record_named_for_another_device_is_refused(case: Case) -> None:
    _retired_by(case, "edge-0")
    os.rename(
        case.record_dir / retired_name("edge-0"),
        case.record_dir / retired_name("edge-9"),
    )
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "another device" in report.reason


def test_an_unreadable_retired_record_is_refused(case: Case) -> None:
    _retired_by(case, "edge-0")
    (case.record_dir / retired_name("edge-0")).write_bytes(b"{}")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "retired record" in report.reason


def test_nothing_to_retire_is_refused(case: Case) -> None:
    with pytest.raises(RetireError, match="no configuration record"):
        _retire(case)


def test_a_corrupt_record_is_not_retired(case: Case) -> None:
    case.record_dir.mkdir(mode=0o700, exist_ok=True)
    (case.record_dir / "record.json").write_bytes(b"{}")
    with pytest.raises(RetireError, match="refused"):
        _retire(case)
    assert (case.record_dir / "record.json").read_bytes() == b"{}"


def test_an_existing_retired_record_is_never_replaced(case: Case) -> None:
    _live(case, "edge-0")
    kept = case.record_dir / retired_name("edge-0")
    kept.write_bytes(b"audit")
    with pytest.raises(RetireError, match="already exists"):
        _retire(case)
    assert kept.read_bytes() == b"audit"
    assert (case.record_dir / "record.json").exists()


def test_a_retire_stopped_after_its_link_completes_when_run_again(
    case: Case,
) -> None:
    _live(case, "edge-0")
    os.link(case.record_dir / "record.json", case.record_dir / retired_name("edge-0"))
    assert _retire(case) == "edge-0"
    assert not (case.record_dir / "record.json").exists()


def test_a_system_installation_is_retired_by_root_only(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    _live(case, "edge-0")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    system = RecordLocation(case.record_dir, case.record_dir.parent, "ori-runtime")
    with pytest.raises(RetireError, match="root only"):
        asyncio.run(retire_identity(system))
    assert (case.record_dir / "record.json").exists()


def test_the_command_retires_the_running_releases_record(
    case: Case,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _live(case, "edge-0")
    monkeypatch.setattr(
        location_module,
        "record_location",
        lambda: RecordLocation(case.record_dir, None),
    )
    assert cli.main(["config-set", "retire-identity", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out) == {"retired_device_id": "edge-0"}
    assert cli.main(["config-set", "retire-identity"]) == cli.EXIT_FAILED


def test_the_command_refuses_a_release_that_is_not_active(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def refused() -> RecordLocation:
        raise location_module.RecordLocationError("not the active release")

    monkeypatch.setattr(location_module, "record_location", refused)
    assert cli.main(["config-set", "retire-identity"]) == cli.EXIT_UNUSABLE


def test_the_installer_derives_no_identity_where_only_retired_records_are(
    tmp_path: Path,
) -> None:
    from ori.installer.config_record import config_record_refusal

    data = tmp_path / "data"
    records = data / "config-set"
    records.mkdir(parents=True, mode=0o700)
    (records / "record.json").write_bytes(encode(Unlatched("edge-0")))
    asyncio.run(retire_identity(RecordLocation(records, data)))
    (data / "ori_state.db").write_bytes(b"")
    config = data / "ori.yaml"
    refusal = config_record_refusal(config, None)
    assert refusal is not None and "derives no identity" in refusal
    # A presented document for the new device.id is decided by the start.
    config.write_text("device: {id: edge-1}\n")
    assert config_record_refusal(config, None) is None


def test_a_temporary_beside_retired_records_still_starts_fresh(case: Case) -> None:
    _retired_by(case, "edge-0")
    (case.record_dir / ".record.json.0123456789abcdef.tmp").write_bytes(b"{}")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert (report.outcome, report.verdict) == ("start", "accepted")
