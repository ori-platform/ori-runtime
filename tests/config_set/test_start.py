# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The start step attacked through its entry point: rotation, replay, other devices."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from ori.config._config import Config
from ori.config._fields import ConfigValidationError
from ori.config._provisioning import ProvisioningDocument
from ori.config_set import _commit, start
from ori.config_set import start as start_module
from ori.config_set.record import (
    BindingPosition,
    Latched,
    Missing,
    Unlatched,
    encode,
    read_record,
)
from ori.config_set.transitions import BindingArrival
from ori.security.config_signatures import (
    CONFIG_SIGNATURE_SCHEMA,
    canonical_config_signature_payload,
)

from . import test_set_transitions_vectors as vectors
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
    report = _start(case)
    assert report.outcome == "refuse" and "cannot be held" in report.reason
    assert list((tmp_path / "outside").iterdir()) == []


def test_load_set_writes_nothing(case: Case) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    state = asyncio.run(
        start.load_set(directory=case.record_dir, runtime_state=(case.store,))
    )
    assert state == start.Fresh()
    assert list(case.record_dir.iterdir()) == []


# ── Nothing is committed for a document that is not accepted whole ──────────


def _latched_at_three(case: Case) -> bytes:
    case.present(case.document(_doc(3, "c3"))[0])
    assert _start(case).outcome == "start"
    return (case.record_dir / "record.json").read_bytes()


def _unsigned_production(case: Case, generation: int) -> dict[str, Any]:
    document = case._v2(_doc(generation, "forged"))
    document["device"]["deployment_profile"] = "production"
    return document


@pytest.mark.parametrize("hardened", [True, False])
def test_an_unsigned_document_full_acceptance_refuses_commits_nothing(
    case: Case, hardened: bool
) -> None:
    before = _latched_at_three(case)
    case.present(_unsigned_production(case, 999_999_999))
    report = _start(case, hardened=hardened)
    assert report.outcome == "refuse" and report.config is None
    # The document's own production posture decides, whatever the caller says.
    assert "production posture" in report.reason
    assert (case.record_dir / "record.json").read_bytes() == before
    # The legitimately signed next generation is still fresh.
    case.present(case.document(_doc(4, "c4"))[0])
    report = _start(case)
    assert (report.outcome, report.verdict) == ("start", "accepted")


def test_a_signed_document_posture_refuses_commits_nothing(case: Case) -> None:
    before = _latched_at_three(case)
    spec = _doc(4, "c4")
    document = case._v2(spec)
    document["device"]["deployment_profile"] = "production"
    case.present(case._sign_v2(document, spec))
    report = _start(case)
    assert report.outcome == "refuse" and "production posture" in report.reason
    assert (case.record_dir / "record.json").read_bytes() == before


def test_the_record_is_committed_only_after_config_load_accepts(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The precondition, enforced: any `Config.load` refusal commits nothing."""

    def refuse(*_: object, **__: object) -> None:
        raise ConfigValidationError("a later stage refuses")

    monkeypatch.setattr(start_module.Config, "load", refuse)
    case.present(case.document(_doc(3, "c3"))[0])
    for hardened in (True, False):
        report = _start(case, hardened=hardened)
        assert (report.outcome, report.verdict) == ("refuse", None)
        assert report.reason == "a later stage refuses"
    assert read_record(case.record_dir) == Missing()


def test_the_report_carries_the_configuration_it_accepted(case: Case) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case)
    assert report.config is not None and report.config.device.id == vectors.DEVICE


# ── Every refusal is a report, never an exception ───────────────────────────


def _signed_legacy(case: Case, device: dict[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = {"device": device}
    document["config_signature"] = {
        "schema": CONFIG_SIGNATURE_SCHEMA,
        "signer_id": "set-transitions",
        "signed_at_ms": 1_800_000_000_000,
        "signature": "ed25519:",
    }
    key = _key(case.anchors["provisioning_current"]["key"])
    signature = key.sign(canonical_config_signature_payload(document))
    document["config_signature"]["signature"] = (
        "ed25519:" + base64.b64encode(signature).decode()
    )
    return document


@pytest.mark.parametrize("device_id", [None, "", "d" * 200])
def test_a_legacy_document_naming_no_holdable_device_is_malformed(
    case: Case, device_id: str | None
) -> None:
    device = {"name": "Legacy", "location": "Lagos"}
    if device_id is not None:
        device["id"] = device_id
    case.present(_signed_legacy(case, device))
    for hardened in (True, False):
        report = _start(case, hardened=hardened)
        assert (report.outcome, report.verdict) == ("refuse", "malformed")
    assert not (case.record_dir / "record.json").exists()


def test_a_failed_commit_is_a_refusal(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: object, **__: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_commit.os, "replace", full)
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case)
    assert report.outcome == "refuse" and "No space left" in report.reason
    assert read_record(case.record_dir) == Missing()


def test_an_uncreatable_record_directory_is_a_refusal(
    case: Case, tmp_path: Path
) -> None:
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    case.record_dir = locked / "data" / "config-set"
    case.present(case.document(_doc(3, "c3"))[0])
    try:
        report = _start(case)
    finally:
        locked.chmod(0o700)
    assert report.outcome == "refuse" and "cannot be held" in report.reason


def test_a_record_directory_others_may_write_is_a_refusal(case: Case) -> None:
    case.record_dir.chmod(0o777)
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case)
    assert report.outcome == "refuse" and "others may write" in report.reason
    assert not (case.record_dir / "record.json").exists()


def _bind(case: Case, device_id: str) -> start.Decision:
    arrival = BindingArrival(device_id, BindingPosition(1, "1" * 64, 3, None))
    return asyncio.run(
        start.accept_binding(
            directory=case.record_dir,
            arrival=arrival,
            revision=lambda _: None,
            wait_s=1.0,
        )
    )


@pytest.mark.parametrize("device_id", ["", "d" * 200])
def test_a_binding_naming_no_holdable_device_is_malformed(
    case: Case, device_id: str
) -> None:
    assert _bind(case, device_id).verdict == "malformed"
    assert read_record(case.record_dir) == Missing()


def test_a_binding_over_a_record_directory_that_cannot_be_held_is_value_error(
    case: Case,
) -> None:
    case.record_dir.chmod(0o777)
    with pytest.raises(ValueError, match="cannot be held"):
        _bind(case, vectors.DEVICE)


# ── A writer's uncommitted temporary does not occupy a fresh install ────────


def test_a_power_cut_during_the_first_commit_does_not_brick_the_install(
    case: Case,
) -> None:
    (case.record_dir / ".record.json.0123456789abcdef.tmp").write_bytes(b"{")
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case)
    assert (report.outcome, report.verdict) == ("start", "accepted")
    assert sorted(p.name for p in case.record_dir.iterdir()) == ["record.json"]


# ── A retained envelope's signer facts are not reported as verified ─────────


def test_a_forged_envelope_on_the_retained_document_reports_no_signer(
    case: Case,
) -> None:
    _latched_at_three(case)
    forged = {**_doc(3, "c3"), "signature": "invalid", "signed_at_ms": "t2"}
    case.present(case.document(forged)[0])
    report = _start(case)
    assert (report.outcome, report.verdict) == ("start", "accepted")
    assert report.document is not None and report.config is not None
    assert report.document.signature.signer_id == ""
    assert report.document.signature.signed_at_ms is None
    signature = report.config.security["config_signature"]
    assert (signature["signer_id"], signature["signed_at_ms"]) == ("", None)


def test_an_arriving_document_reports_its_verified_signer(case: Case) -> None:
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case)
    assert report.document is not None
    assert report.document.signature.signer_id == "set-transitions"


# ── A document with no canonical spelling is judged by its envelope ─────────


@pytest.mark.parametrize(
    "value", ["2026-01-01", "!!binary aGVsbG8=", "!!set {a: null}"]
)
def test_a_signed_document_canonical_json_cannot_hold_is_a_bad_signature(
    case: Case, value: str
) -> None:
    before = _latched_at_three(case)
    text = yaml.safe_dump(case.document(_doc(4, "c4"))[0])
    case.config.write_text(text + f"note: {value}\n", encoding="utf-8")
    report = _start(case)
    assert (report.outcome, report.verdict) == ("refuse", "bad_signature")
    assert (case.record_dir / "record.json").read_bytes() == before


def test_a_v2_document_with_no_config_digest_is_malformed(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record cannot hold an accepted document with no digest; it never tries."""
    decide = start_module.decide_provisioning_document

    def digestless(
        path: str, *, retained_config_sha256: str = ""
    ) -> ProvisioningDocument:
        document = decide(path, retained_config_sha256=retained_config_sha256)
        return replace(document, config_sha256="")

    monkeypatch.setattr(start_module, "decide_provisioning_document", digestless)
    case.present(case.document(_doc(3, "c3"))[0])
    report = _start(case, hardened=False)
    assert (report.outcome, report.verdict) == ("refuse", "malformed")
    assert read_record(case.record_dir) == Missing()


def test_a_refused_admission_leaves_the_accepted_generation(case: Case) -> None:
    """A host check that refuses the decided Config commits nothing, so the
    accepted generation is not advanced past a document the start refused."""
    case.present(case.document(_doc(3, "c3"))[0])
    assert _start(case).outcome == "start"
    before = (case.record_dir / "record.json").read_bytes()
    case.present(case.document(_doc(4, "c4"))[0])
    seen: list[Config] = []

    def _refuse(config: Config) -> None:
        seen.append(config)
        raise ConfigValidationError("simulated host refusal")

    report = asyncio.run(
        start.accept_presented(
            directory=case.record_dir,
            config_path=str(case.config),
            runtime_state=(case.store,),
            admit=_refuse,
            wait_s=1.0,
        )
    )
    assert report.outcome == "refuse" and report.reason == "simulated host refusal"
    assert len(seen) == 1 and report.config is None
    assert (case.record_dir / "record.json").read_bytes() == before
    assert (_start(case).outcome, _start(case).verdict) == ("start", "accepted")
    stored = read_record(case.record_dir)
    assert isinstance(stored, Latched) and stored.provisioning.generation == 4
