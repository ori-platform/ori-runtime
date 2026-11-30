# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The skill loader against skills-package/v3's field-type corpus, every case."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from ori.skills._validation import MAX_COOLDOWN_SECONDS
from ori.skills.loader import SkillLoader, SkillValidationError

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "skills_package" / "field-types.json"
    ).read_text()
)
CASES: list[dict[str, Any]] = CORPUS["cases"]

#: Published case count at the pinned revision. A re-vendor that adds or drops
#: cases fails here until the change is reviewed.
EXPECTED_CASES = 76


def _load(manifest: dict[str, Any], root: Path) -> Any:
    skill_dir = root / "skill"
    skill_dir.mkdir()
    (skill_dir / "skill.yaml").write_text(yaml.safe_dump(manifest))
    loader = SkillLoader()
    loader._is_core_bundled_skill = lambda _dir: True  # type: ignore[method-assign]
    return loader.load_one(skill_dir, load_hooks=False)


def test_every_case_is_driven() -> None:
    names = [case["name"] for case in CASES]
    assert len(names) == EXPECTED_CASES
    assert len(set(names)) == len(names), "case names are not unique"
    assert {case["expect"] for case in CASES} == {"accepted", "refused"}
    assert {
        "cooldown_zero_accepted",
        "cooldown_at_bound_accepted",
        "cooldown_over_bound_refused",
        "config_schema_null_refused",
        "config_schema_wrong_type_refused",
        "action_tier_lowercase_refused",
    } <= set(names)
    assert MAX_COOLDOWN_SECONDS == 86_400


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_field_type_case(case: dict[str, Any], tmp_path: Path) -> None:
    if case["expect"] == "accepted":
        skill = _load(case["manifest"], tmp_path)
        if case["field"] == "triggers[0].cooldown_seconds":
            declared = case["manifest"]["triggers"][0]["cooldown_seconds"]
            assert skill.triggers[0].cooldown_seconds == declared
        return
    assert case["error"] == SkillValidationError.__name__
    with pytest.raises(SkillValidationError) as refusal:
        _load(case["manifest"], tmp_path)
    missing = [name for name in case["must_name"] if name not in str(refusal.value)]
    assert not missing, f"the refusal does not name {missing}: {refusal.value}"
