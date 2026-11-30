# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The skill loader against skills-package/v3's cooldown_seconds field cases.

v3 types `cooldown_seconds` as an integer from 0 to 86,400. The cases come
from the vendored field-type corpus; its other fields are not driven here.
"""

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
CASES: list[dict[str, Any]] = [
    case for case in CORPUS["cases"] if case["field"] == "triggers[0].cooldown_seconds"
]


def _load(manifest: dict[str, Any], root: Path) -> Any:
    skill_dir = root / "skill"
    skill_dir.mkdir()
    (skill_dir / "skill.yaml").write_text(yaml.safe_dump(manifest))
    loader = SkillLoader()
    loader._is_core_bundled_skill = lambda _dir: True  # type: ignore[method-assign]
    return loader.load_one(skill_dir, load_hooks=False)


def test_the_corpus_carries_the_bound_and_its_edges() -> None:
    names = {case["name"] for case in CASES}
    assert {
        "cooldown_zero_accepted",
        "cooldown_at_bound_accepted",
        "cooldown_over_bound_refused",
        "cooldown_negative_refused",
        "trigger_cooldown_seconds_boolean_refused",
        "trigger_cooldown_seconds_float_refused",
    } <= names
    assert MAX_COOLDOWN_SECONDS == 86_400


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_cooldown_case(case: dict[str, Any], tmp_path: Path) -> None:
    if case["expect"] == "accepted":
        skill = _load(case["manifest"], tmp_path)
        declared = case["manifest"]["triggers"][0]["cooldown_seconds"]
        assert skill.triggers[0].cooldown_seconds == declared
        return
    assert case["error"] == SkillValidationError.__name__
    with pytest.raises(SkillValidationError) as refusal:
        _load(case["manifest"], tmp_path)
    missing = [name for name in case["must_name"] if name not in str(refusal.value)]
    assert not missing, f"the refusal does not name {missing}: {refusal.value}"
