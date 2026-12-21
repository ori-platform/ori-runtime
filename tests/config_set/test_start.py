# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The start step attacked through its entry point: rotation, replay, other devices."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ori.config_set import start
from ori.config_set.lock import RecordLockError
from ori.config_set.record import Latched, Unlatched, encode, read_record

from .test_set_transitions_vectors import _CLEARED, _ENV, Case, _key, _public_b64

ANCHORS = {
    "provisioning_current": {
        "class": "provisioning",
        "generation": "current",
        "key": "P1",
    },
    "provisioning_previous": {
        "class": "provisioning",
        "generation": "previous",
        "key": "P0",
    },
    "commissioning_current": {
        "class": "commissioning",
        "generation": "current",
        "key": "K1",
    },
}


@pytest.fixture
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Case:
    for name in _CLEARED:
        monkeypatch.delenv(name, raising=False)
    for name, anchor in ANCHORS.items():
        monkeypatch.setenv(_ENV[name], _public_b64(_key(anchor["key"])))
    materialised = Case({"anchors": ANCHORS, "initial": {}, "events": []}, tmp_path)
    materialised.write_image({"record": "missing"})
    return materialised


def _doc(
    generation: int, content: str, signed_by: str = "provisioning_current"
) -> dict[str, Any]:
    return {
        "generation": generation,
        "content": content,
        "hardware": False,
        "signed_by": signed_by,
    }


def _start(case: Case, *, hardened: bool = True) -> start.StartReport:
    return case.startup("production" if hardened else "development")


def _rotate(monkeypatch: pytest.MonkeyPatch, case: Case) -> None:
    """The old current key becomes previous; a new key is current."""
    case.anchors = {
        **ANCHORS,
        "provisioning_current": {
            "class": "provisioning",
            "generation": "current",
            "key": "P2",
        },
        "provisioning_previous": {
            "class": "provisioning",
            "generation": "previous",
            "key": "P1",
        },
    }
    monkeypatch.setenv(_ENV["provisioning_current"], _public_b64(_key("P2")))
    monkeypatch.setenv(_ENV["provisioning_previous"], _public_b64(_key("P1")))


def test_the_first_start_on_an_empty_root_records_the_set(case: Case) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case)
    assert (report.outcome, report.verdict) == ("start", "accepted")
    stored = read_record(case.record_dir)
    assert isinstance(stored, Latched) and stored.provisioning.generation == 3


def test_a_rotated_signer_keeps_the_retained_document_and_refuses_a_new_one(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    assert _start(case).outcome == "start"
    _rotate(monkeypatch, case)
    # Signed by the key now demoted to previous: retained, so still accepted.
    assert (_start(case).outcome, _start(case).verdict) == ("start", "accepted")
    # A new document signed by the demoted key cannot author.
    before = (case.record_dir / "record.json").read_bytes()
    case.present(case.document(_doc(4, "c4", "provisioning_previous"))[0])
    report = _start(case, hardened=False)
    assert (report.outcome, report.verdict) == ("refuse", "superseded_signer")
    assert (case.record_dir / "record.json").read_bytes() == before


def test_the_same_document_is_not_retained_on_a_record_that_never_accepted_it(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    _rotate(monkeypatch, case)
    report = _start(case, hardened=False)
    assert (report.outcome, report.verdict) == ("refuse", "superseded_signer")
    assert read_record(case.record_dir).__class__.__name__ == "Missing"


def test_a_stale_replay_stops_the_start_and_changes_nothing(case: Case) -> None:
    case.present(case.document(_doc(5, "c5"))[0])
    assert _start(case).outcome == "start"
    before = (case.record_dir / "record.json").read_bytes()
    case.present(case.document(_doc(4, "c4"))[0])
    for hardened in (True, False):
        report = _start(case, hardened=hardened)
        assert (report.outcome, report.verdict) == ("refuse", "stale")
    assert (case.record_dir / "record.json").read_bytes() == before


def test_a_record_bound_to_another_device_refuses(case: Case) -> None:
    case.record_dir.mkdir(mode=0o700, exist_ok=True)
    (case.record_dir / "record.json").write_bytes(encode(Unlatched("edge-2")))
    before = (case.record_dir / "record.json").read_bytes()
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "edge-2" in report.reason
    assert (case.record_dir / "record.json").read_bytes() == before


def test_a_missing_record_beside_runtime_state_refuses_and_writes_nothing(
    case: Case,
) -> None:
    case.store.write_bytes(b"")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert report.outcome == "refuse" and "occupied" in report.reason
    assert not (case.record_dir / "record.json").exists()


def test_a_missing_record_beside_a_leftover_temporary_refuses(case: Case) -> None:
    case.record_dir.mkdir(mode=0o700, exist_ok=True)
    (case.record_dir / ".record.json.0.tmp").write_bytes(b"{}")
    case.present(case.document(_doc(3, "c3"))[0])
    assert _start(case, hardened=False).outcome == "refuse"


def test_no_presented_document_refuses(case: Case) -> None:
    report = _start(case, hardened=False)
    assert report.outcome == "refuse"
    assert not (case.record_dir / "record.json").exists()


def test_a_symlinked_record_directory_refuses(case: Case, tmp_path: Path) -> None:
    case.record_dir.rmdir()
    (tmp_path / "outside").mkdir(mode=0o700)
    case.record_dir.symlink_to(tmp_path / "outside")
    case.present(case.document(_doc(3, "c3"))[0])
    with pytest.raises(RecordLockError):
        _start(case)
    assert list((tmp_path / "outside").iterdir()) == []


def test_load_set_writes_nothing(case: Case) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    state = asyncio.run(
        start.load_set(directory=case.record_dir, runtime_state=(case.store,))
    )
    assert state == start.Fresh()
    assert list(case.record_dir.iterdir()) == []
