# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""`commissioning deliver` reports what the next start decides for a binding.

Delivery judges the record as it stands before the start; the start then
decides the presented document and the binding, through the same functions.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from types import SimpleNamespace
from typing import cast

import pytest

from ori.config_set import start
from ori.config_set.transitions import BindingArrival, binding_position
from ori.security.commissioning.binding import AcceptedBinding
from ori.security.commissioning.delivery import staged_verdict

from .test_set_transitions_vectors import DEVICE, Case, _hash
from .test_start import _doc, case  # noqa: F401 - the fixture


def _binding(
    seq: int, generation: int, supersedes: str | None, label: str = ""
) -> AcceptedBinding:
    return cast(
        AcceptedBinding,
        SimpleNamespace(
            device_id=DEVICE,
            binding_seq=seq,
            canonical_hash="sha256:" + _hash(label or f"b{seq}"),
            inventory_generation=generation,
            supersedes="sha256:" + _hash(supersedes) if supersedes else None,
        ),
    )


def _start_binding(site: Case, binding: AcceptedBinding) -> str:
    """The next start: the presented document, then the binding."""
    report = site.startup("development")
    assert report.config is not None, report.reason
    decision = asyncio.run(
        start.accept_binding(
            directory=site.record_dir,
            arrival=BindingArrival(DEVICE, binding_position(binding)),
            revision=lambda _: None,
            wait_s=1.0,
        )
    )
    return decision.verdict


def _deliver(site: Case, binding: AcceptedBinding) -> str:
    held = asyncio.run(
        start.load_set(directory=site.record_dir, runtime_state=(), wait_s=1.0)
    )
    assert not isinstance(held, str), held
    return staged_verdict(held, binding, str(site.config))


def _v2(site: Case, generation: int) -> None:
    site.present(site.document(_doc(generation, f"c{generation}"))[0])


def _legacy(site: Case) -> None:
    site.present(site.document({"legacy": True})[0])


def _accepted_first(site: Case) -> None:
    """A start at generation 3 that accepted b1."""
    _v2(site, 3)
    assert _start_binding(site, _binding(1, 3, None)) == "accepted"


_STATES: dict[str, tuple[Callable[[Case], None], AcceptedBinding, str]] = {
    # No record: the start latches at generation 3 and then accepts b1.
    "fresh": (lambda c: _v2(c, 3), _binding(1, 3, None), "accepted"),
    # No record and a legacy document: unlatched, and b1 is accepted.
    "unlatched": (_legacy, _binding(1, 1, None), "accepted"),
    # Latched with b1 accepted: its revision b2 is accepted.
    "latched": (_accepted_first, _binding(2, 3, "b1"), "accepted"),
    # Ahead of the latched generation: held pending.
    "pending": (_accepted_first, _binding(2, 4, "b1"), "inventory_ahead"),
    # b1 delivered again: the record names it.
    "named": (_accepted_first, _binding(1, 3, None), "accepted"),
    # Another binding at b1's sequence: stale.
    "stale": (_accepted_first, _binding(1, 3, None, "other"), "stale"),
    # Behind the latched generation.
    "behind": (_accepted_first, _binding(2, 2, "b1"), "inventory_behind"),
}


@pytest.mark.parametrize("name", sorted(_STATES))
def test_delivery_and_the_next_start_agree(case: Case, name: str) -> None:  # noqa: F811
    prepare, binding, expected = _STATES[name]
    prepare(case)
    delivered = _deliver(case, binding)
    assert delivered == _start_binding(case, binding) == expected


def test_a_new_document_applies_a_pending_binding_before_delivery_judges(
    case: Case,  # noqa: F811
) -> None:
    """The start applies b2, pending at generation 4, when generation 4 arrives;
    delivery judges b3 over that set, not the record as it stands."""
    _accepted_first(case)
    assert _start_binding(case, _binding(2, 4, "b1")) == "inventory_ahead"
    _v2(case, 4)
    revision = _binding(3, 4, "b2")
    assert _deliver(case, revision) == _start_binding(case, revision) == "accepted"
