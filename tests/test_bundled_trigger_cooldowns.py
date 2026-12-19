# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Every trigger in a bundled skill declares a cooldown.

With no cooldown a held condition re-dispatches the trigger's notices on every
reading. A cooldown never limits a Tier D act (the coordinator attempts it and
holds only the rest of the plan), so Tier D triggers are no exception.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

SKILLS = Path(__file__).resolve().parent.parent / "skills"
MANIFESTS = sorted(SKILLS.glob("*/skill.yaml"))


def _triggers() -> list[tuple[str, str, object]]:
    found = []
    for manifest in MANIFESTS:
        document = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
        for trigger in document.get("triggers") or []:
            found.append(
                (manifest.parent.name, trigger["name"], trigger.get("cooldown_seconds"))
            )
    return found


TRIGGERS = _triggers()


def test_the_scan_reads_the_bundled_skills() -> None:
    directories = sorted(
        d.name
        for d in SKILLS.iterdir()
        if d.is_dir() and not d.name.startswith((".", "__"))
    )
    assert directories == sorted(m.parent.name for m in MANIFESTS)
    assert len(MANIFESTS) >= 8
    assert len(TRIGGERS) >= 40


@pytest.mark.parametrize(
    ("skill", "trigger", "cooldown"),
    TRIGGERS,
    ids=[f"{skill}:{trigger}" for skill, trigger, _ in TRIGGERS],
)
def test_every_bundled_trigger_has_a_cooldown(
    skill: str, trigger: str, cooldown: object
) -> None:
    assert isinstance(cooldown, int) and not isinstance(cooldown, bool), (
        f"{skill}:{trigger} declares no integer cooldown_seconds"
    )
    assert cooldown > 0, f"{skill}:{trigger} re-dispatches on every reading"
