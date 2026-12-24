# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""gateway-api/v2's gateway floor: named in the release notes, and what it adopts.

The floor is one statement per release. A build names the tokens adopted
gateway first only when its notes name the gateway release that accepts them;
with no floor it names only what gateway-api/v1 accepts.
"""

from __future__ import annotations

import json
import pathlib
import re
import tomllib
from typing import Any

import pytest

from ori.gateway import node_heartbeat as node_heartbeat_module
from ori.gateway.node_heartbeat import (
    DEGRADATION_REASONS,
    FLOOR_DEGRADATION_REASONS,
    GATEWAY_FLOOR_RELEASE,
    SNAPSHOT_ONLY_REASONS,
    adopted_degradation_reasons,
    snapshot_degradation_reasons,
)
from ori.runtime import OriRuntime
from ori.runtime._health_status import named_floor_conditions
from tests.empty_outbox import EmptyOutboxStore

ROOT = pathlib.Path(__file__).resolve().parent.parent
RELEASES = ROOT / "docs" / "releases"
PYPROJECT = ROOT / "pyproject.toml"
UNRELEASED = RELEASES / "unreleased.md"
FLOOR_NOTE = re.compile(r"\*\*Gateway floor: ori-gateway `([^`]+)`\.\*\*")
HEALTH_V4 = json.loads(
    (
        ROOT / "tests" / "vectors" / "runtime_health" / "health-vectors-v4.json"
    ).read_text()
)


def _named_floors(text: str) -> list[str]:
    return FLOOR_NOTE.findall(" ".join(text.split()))


def _packaged_version() -> str:
    """The build's PEP 440 version, which the release workflow holds to its tag."""
    return str(
        tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["version"]
    )


def _shipping_notes(releases: pathlib.Path, version: str) -> list[pathlib.Path]:
    """The notes describing the build packaged as *version*.

    `unreleased.md` until release prep resets it to `_No changes yet._`; then
    the notes of the release being prepared, from the packaged version: an
    rc's notes may be `vX.Y.Z-rc.N.md` or, as prep has written them, `vX.Y.Z.md`.
    A missing file is returned too, so the check reports it.
    """
    unreleased = releases / "unreleased.md"
    if "_No changes yet._" not in unreleased.read_text(encoding="utf-8"):
        return [unreleased]
    found = re.fullmatch(r"(\d+\.\d+\.\d+)(?:rc(\d+))?", version)
    assert found, f"unrecognised packaged version {version!r}"
    base, rc = found.groups()
    names = [f"v{base}.md"] + ([f"v{base}-rc.{rc}.md"] if rc else [])
    present = [releases / name for name in names if (releases / name).exists()]
    return present or [releases / names[-1]]


def _floor_problem(path: pathlib.Path, floor: str | None) -> str | None:
    if not path.exists():
        return f"docs/releases/{path.name}, the notes of this build, is missing"
    floors = _named_floors(path.read_text(encoding="utf-8"))
    expected = [] if floor is None else [floor]
    if floors == expected:
        return None
    return (
        f"docs/releases/{path.name} names gateway floor(s) {floors}, and "
        f"GATEWAY_FLOOR_RELEASE is {floor!r}; state it once, in Upgrade notes, "
        "as '**Gateway floor: ori-gateway `<tag>`.**'"
    )


def test_the_release_notes_name_the_floor_this_build_emits_under() -> None:
    """A build naming floor tokens has notes naming its gateway release, and
    notes naming a floor belong to a build that emits under it."""
    for notes in _shipping_notes(RELEASES, _packaged_version()):
        problem = _floor_problem(notes, GATEWAY_FLOOR_RELEASE)
        assert problem is None, problem


FLOOR_LINE = "- **Gateway floor: ori-gateway `v1.0.0-rc.1`.** Upgrade.\n"
RESET = "# Unreleased\n\n_No changes yet._\n"


def _problems(releases: pathlib.Path, version: str) -> list[str]:
    return [
        problem
        for notes in _shipping_notes(releases, version)
        if (problem := _floor_problem(notes, "v1.0.0-rc.1")) is not None
    ]


def test_before_release_prep_the_unreleased_notes_are_checked(
    tmp_path: pathlib.Path,
) -> None:
    (tmp_path / "v2.5.0.md").write_text("# v2.5.0\n", encoding="utf-8")
    (tmp_path / "unreleased.md").write_text("# Unreleased\n\n" + FLOOR_LINE)
    assert _shipping_notes(tmp_path, "2.5.0") == [tmp_path / "unreleased.md"]
    assert _problems(tmp_path, "2.5.0") == []


@pytest.mark.parametrize(
    ("version", "notes"),
    [
        ("2.5.1", "v2.5.1.md"),
        ("2.5.1rc1", "v2.5.1.md"),
        ("2.5.1rc1", "v2.5.1-rc.1.md"),
    ],
)
def test_after_release_prep_the_build_s_own_notes_must_name_the_floor(
    tmp_path: pathlib.Path, version: str, notes: str
) -> None:
    """An older release naming the floor never stands in for this build's notes."""
    (tmp_path / "v2.5.0.md").write_text("# v2.5.0\n\n" + FLOOR_LINE)
    # A leftover bullet beside the reset marker still reads as reset.
    (tmp_path / "unreleased.md").write_text(RESET + "\n" + FLOOR_LINE)
    (tmp_path / notes).write_text("# notes\n\n## Upgrade notes\n")
    assert _problems(tmp_path, version) != []
    (tmp_path / notes).write_text("# notes\n\n## Upgrade notes\n\n" + FLOOR_LINE)
    assert _problems(tmp_path, version) == []


def test_after_release_prep_missing_notes_are_refused(tmp_path: pathlib.Path) -> None:
    (tmp_path / "v2.5.0.md").write_text("# v2.5.0\n\n" + FLOOR_LINE)
    (tmp_path / "unreleased.md").write_text(RESET)
    assert _problems(tmp_path, "2.5.1rc1") != []


def test_the_floor_check_reads_a_floor_across_a_line_wrap() -> None:
    text = "- **Gateway floor: ori-gateway\n  `v1.0.0-rc.1`.** Upgrade"
    assert _named_floors(text) == ["v1.0.0-rc.1"]
    assert _named_floors("no floor named here") == []


def test_every_floor_token_is_a_degraded_v4_condition() -> None:
    """The heartbeat still publishes a local critical as degraded, and
    gateway-api/v2 refuses a token more severe than the status it rides on, so
    a critical token is never adopted before that mapping is."""
    assert FLOOR_DEGRADATION_REASONS == {
        "gateway_publication_clock_refused",
        "evidence_registration_overdue",
        "evidence_delivery_stopped",
        "evidence_application_defect",
        "firmware_signing_domains_undeclared",
        "subsystem_starting",
    }
    for token in FLOOR_DEGRADATION_REASONS:
        assert HEALTH_V4["conditions"][token] == "degraded", token
    assert not FLOOR_DEGRADATION_REASONS & DEGRADATION_REASONS


def test_a_critical_token_is_named_in_the_snapshot_and_never_adopted_on_the_wire() -> (
    None
):
    assert {"subsystem_state_unknown_critical"} == SNAPSHOT_ONLY_REASONS
    for token in SNAPSHOT_ONLY_REASONS:
        assert HEALTH_V4["conditions"][token] == "critical", token
    assert not SNAPSHOT_ONLY_REASONS & adopted_degradation_reasons()
    assert snapshot_degradation_reasons() == (
        adopted_degradation_reasons() | SNAPSHOT_ONLY_REASONS
    )


async def test_a_critical_snapshot_never_carries_a_token_above_its_wire_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Through the real publisher: a local critical with every floor token
    goes out as degraded, and no token on it is more severe than degraded."""
    from tests.test_runtime_node_heartbeat import _FakeClient, _publisher

    monkeypatch.setattr(node_heartbeat_module, "now_ms", lambda: 1_000_000)
    client = _FakeClient()
    publisher = _publisher(
        client=client,
        snapshot={
            "status": "critical",
            "critical": True,
            "active_triggers": [],
            "degradation_reasons": sorted(
                FLOOR_DEGRADATION_REASONS
                | SNAPSHOT_ONLY_REASONS
                | {"protection_degraded_alert_delivery_unconfirmed"}
            ),
        },
    )
    await publisher._publish_once(client)
    payload = json.loads(client.published[0][1])
    assert payload["status"] == "degraded"
    assert payload["degradation_reasons"] == sorted(FLOOR_DEGRADATION_REASONS)
    assert all(
        HEALTH_V4["conditions"][token] == "degraded"
        for token in payload["degradation_reasons"]
    )


def test_with_no_floor_only_v1_tokens_are_adopted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(node_heartbeat_module, "GATEWAY_FLOOR_RELEASE", None)
    assert adopted_degradation_reasons() == DEGRADATION_REASONS
    assert snapshot_degradation_reasons() == DEGRADATION_REASONS
    assert (
        node_heartbeat_module._wire_degradation_reasons(
            sorted(FLOOR_DEGRADATION_REASONS)
        )
        == []
    )


def test_under_the_floor_each_floor_token_reaches_the_wire() -> None:
    assert GATEWAY_FLOOR_RELEASE is not None
    assert node_heartbeat_module._wire_degradation_reasons(
        sorted(FLOOR_DEGRADATION_REASONS)
    ) == sorted(FLOOR_DEGRADATION_REASONS)


def _holding_every_floor_condition() -> dict[str, Any]:
    return {
        "gateway_publication": {
            "state": "available",
            "heartbeat_clock_out_of_range": True,
            "signing_clock_refusing": False,
        },
        "alert_outbox": {"state": "unavailable"},
        "firmware_liveness": {
            "state": "starting",
            "undeclared_device_ids": ["fw-01"],
        },
        "evidence": {
            "registration_confirmation_overdue": True,
            "delivery_stop_status": "epoch_stopped",
            "application_defect_fault": True,
        },
    }


def test_with_no_floor_the_snapshot_names_no_floor_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = _holding_every_floor_condition()
    assert named_floor_conditions(snapshot) == [
        "subsystem_starting",
        "firmware_signing_domains_undeclared",
        "subsystem_state_unknown_critical",
        "gateway_publication_clock_refused",
        "evidence_registration_overdue",
        "evidence_delivery_stopped",
        "evidence_application_defect",
    ]
    monkeypatch.setattr(node_heartbeat_module, "GATEWAY_FLOOR_RELEASE", None)
    assert named_floor_conditions(snapshot) == []


@pytest.mark.parametrize(
    "evidence",
    [
        {"registration_confirmation_overdue": True},
        {"delivery_stop_status": "identity_stopped"},
        {"application_defect_fault": True},
    ],
    ids=["registration-overdue", "delivery-stopped", "application-defect"],
)
async def test_with_no_floor_the_evidence_conditions_fold_nothing(
    monkeypatch: pytest.MonkeyPatch, evidence: dict[str, Any]
) -> None:
    """runtime-health/v4 lets status read ok while an unnamed one holds."""

    async def _evidence() -> dict[str, Any]:
        return dict(evidence)

    runtime = OriRuntime(config_path="ori.yaml")
    runtime._device_id = "dev-01"
    runtime._state_store = EmptyOutboxStore()  # type: ignore[assignment]
    monkeypatch.setattr(runtime, "_evidence_health", _evidence)
    named = await runtime._build_health_snapshot()
    assert named["status"] == "degraded"
    assert len(named["degradation_reasons"]) == 1

    monkeypatch.setattr(node_heartbeat_module, "GATEWAY_FLOOR_RELEASE", None)
    unnamed = await runtime._build_health_snapshot()
    assert "status" not in unnamed
    assert unnamed["degradation_reasons"] == []
