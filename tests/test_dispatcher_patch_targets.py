# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A test patches the dispatcher where its code reads, never the package.

``ori.reasoning.action_dispatcher`` only re-exports; its code is in private
modules that import what they call by value. ``tests/package_layout.py``
refuses every rebinding of a re-export while the suite runs. These tests hold
that guard to the package.
"""

from __future__ import annotations

from unittest import mock

import pytest

import ori.reasoning.action_dispatcher as package
from tests.package_layout import ReexportRebindError, dispatcher_owners

REFUSED = "is a re-export; rebinding it reaches no caller"


def test_the_guard_is_installed() -> None:
    assert type(package).__name__ == "_ReexportsHeld"


def test_every_export_has_an_owner_in_a_private_module() -> None:
    owners = dispatcher_owners()
    assert set(owners) == set(package.__all__)
    prefix = "ori.reasoning.action_dispatcher._"
    for name, where in owners.items():
        assert where and all(target.startswith(prefix) for target in where), name


@pytest.mark.parametrize(
    "rebind",
    [
        pytest.param(
            lambda mp: mp.setattr(
                "ori.reasoning.action_dispatcher.ActionDispatcher", None
            ),
            id="setattr-string",
        ),
        pytest.param(
            lambda mp: mp.setattr(package, "UngovernedActionError", None),
            id="setattr-object",
        ),
        pytest.param(
            lambda mp: mock.patch("ori.reasoning.action_dispatcher.ActionTier").start(),
            id="mock-patch",
        ),
    ],
)
def test_rebinding_a_re_export_is_refused(
    rebind: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    try:
        with pytest.raises(ReexportRebindError, match=REFUSED):
            rebind(monkeypatch)  # type: ignore[operator]
    finally:
        mock.patch.stopall()
