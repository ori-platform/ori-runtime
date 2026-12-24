# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""What a bundled prompt may tell the local model.

The runtime owns an answer's length and format, so a prompt that also sets one
contradicts it. The model writes before any action runs, so a prompt that says
Ori acted puts an act that did not happen in front of an operator.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from ori.reasoning.local_llm import _OUTPUT_CONTRACT, MAX_SENTENCES, LocalLLM

_SKILLS = Path(__file__).parent.parent / "skills"

PROMPTS = [
    pytest.param(" ".join(str(text).split()), id=f"{path.parent.name}-{name}")
    for path in sorted(_SKILLS.glob("*/skill.yaml"))
    for name, text in (
        yaml.safe_load(path.read_text(encoding="utf-8")).get("prompts") or {}
    ).items()
]

LENGTH = re.compile(
    r"\bsentences?\b|\bwords?\b|\bparagraphs?\b|\bbullets?\b|\bbriefly\b"
    r"|\b(?:\d+|one|two|three)\s+(?:short|plain)\b",
    re.IGNORECASE,
)
ORI = re.compile(r"\bOri\b(?P<rest>[^.\"]*)")
#: The only ways a bundled prompt names Ori: denying an act or a role.
DENIES = re.compile(r"(?:imply that|do not present) Ori\b[^.\"]*", re.IGNORECASE)


def test_every_bundled_prompt_is_read() -> None:
    assert len(PROMPTS) > 30


@pytest.mark.parametrize("prompt", PROMPTS)
def test_a_bundled_prompt_sets_no_length_or_format(prompt: str) -> None:
    assert LENGTH.search(prompt) is None


@pytest.mark.parametrize("prompt", PROMPTS)
def test_a_bundled_prompt_never_says_ori_acted(prompt: str) -> None:
    assert ORI.search(DENIES.sub("", prompt)) is None


@pytest.mark.parametrize(
    "bad",
    [
        "Write one plain sentence.",
        "Answer in 2-3 plain sentences.",
        "Give 2 short operator actions.",
    ],
)
def test_the_length_check_catches_the_forms_prompts_used(bad: str) -> None:
    assert LENGTH.search(bad)


@pytest.mark.parametrize(
    "bad",
    [
        "explaining why Ori switched the building back to grid power.",
        "Grid power dropped out, so Ori moved the building to generator supply.",
        "The battery dropped critically low, so Ori cut it off.",
        "Do not imply that Ori acted. Ori tripped the relay.",
    ],
)
def test_the_act_check_catches_the_forms_prompts_used(bad: str) -> None:
    assert ORI.search(DENIES.sub("", bad))


def test_the_runtime_contract_states_the_length_it_enforces() -> None:
    assert MAX_SENTENCES == 2
    assert "one or two short sentences" in _OUTPUT_CONTRACT
    assert "Never say that Ori has acted" in _OUTPUT_CONTRACT
    assert LocalLLM._normalize_output("One. Two. Three.") == "One. Two."
