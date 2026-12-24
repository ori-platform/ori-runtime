# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""What a bundled prompt may tell the local model.

The runtime owns an answer's length and format, so a prompt that also sets one
contradicts it. The model is not told whether an action ran, so a prompt that
says one did puts an act that may not have happened in front of an operator.

Both checks are lexical: they catch the wordings below, and do not prove that a
prompt makes no claim.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from ori.reasoning.local_llm import MAX_SENTENCES, OUTPUT_CONTRACT, LocalLLM

_SKILLS = Path(__file__).parent.parent / "skills"

PROMPTS = [
    pytest.param(" ".join(str(text).split()), id=f"{path.parent.name}-{name}")
    for path in sorted(_SKILLS.glob("*/skill.yaml"))
    for name, text in (
        yaml.safe_load(path.read_text(encoding="utf-8")).get("prompts") or {}
    ).items()
]

LENGTH = re.compile(
    r"\b(?:sentences?|words?|paragraphs?|bullets?|headings?|markdown|briefly|brief"
    r"|concise(?:ly)?)\b"
    r"|\b(?:as|in|write|give|use)\s+(?:an?\s+)?(?:\w+\s+)?(?:lists?|lines?)\b"
    r"|\bone\s+line\b"
    r"|\b(?:\d+(?:-\d+)?|one|two|three|four|five)\s+(?:short|plain|specific)\b",
    re.IGNORECASE,
)
#: The only sentences in which a bundled prompt names Ori or an act: each denies
#: one. Matched whole, so nothing added to one passes with it.
DENIALS = (
    "Do not command the inverter or imply that Ori changed any setting.",
    "Do not command the generator or inverter or imply that Ori changed any setting.",
    "Do not say that any load was shed or reduced.",
    "Do not present Ori as the regulator, DisCo, NERC, NEMSA, or billing meter"
    " of record.",
)
_ACTED = (
    r"(?:cut|switched|shed|tripped|moved|turned|disconnected|isolated|stopped"
    r"|closed|opened|shut|restored|throttled)"
)
ACT = re.compile(
    r"\bori\b"
    rf"|\b(?:I|we|the (?:system|device|runtime|agent))\s+(?:\w+\s+)?{_ACTED}\b"
    rf"|\b(?:was|were|has been|have been|is being)\s+(?:\w+\s+)?{_ACTED}\b",
    re.IGNORECASE,
)


def _says_an_act(prompt: str) -> bool:
    for denial in DENIALS:
        prompt = prompt.replace(denial, "")
    return ACT.search(prompt) is not None


def test_every_bundled_prompt_is_read() -> None:
    assert len(PROMPTS) > 30


@pytest.mark.parametrize("prompt", PROMPTS)
def test_a_bundled_prompt_sets_no_length_or_format(prompt: str) -> None:
    assert LENGTH.search(prompt) is None


@pytest.mark.parametrize("prompt", PROMPTS)
def test_a_bundled_prompt_never_says_an_act_happened(prompt: str) -> None:
    assert not _says_an_act(prompt)


@pytest.mark.parametrize(
    "bad",
    [
        "Write one plain sentence.",
        "Answer in 2-3 plain sentences.",
        "Give 2 short operator actions.",
        "Name 2-3 specific locations to check first.",
        "Keep it to one line.",
        "Be concise.",
        "Answer in four short lines.",
        "Reply as a list.",
        "Use markdown headings.",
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
        "Do not imply that Ori acted, but Ori tripped the relay.",
        "Explain why the battery was cut off before full discharge.",
        "The system switched the building to the generator.",
        "I tripped the relay.",
        "Power was switched back to grid supply.",
        "Explain why the load was shed.",
        "ORI moved the load.",
    ],
)
def test_the_act_check_catches_the_forms_prompts_used(bad: str) -> None:
    assert _says_an_act(bad)


def test_the_runtime_contract_states_the_length_it_enforces() -> None:
    assert MAX_SENTENCES == 2
    assert "one or two short sentences" in OUTPUT_CONTRACT
    assert "Never say that Ori has acted" in OUTPUT_CONTRACT
    assert LocalLLM._normalize_output("One. Two. Three.") == "One. Two."
