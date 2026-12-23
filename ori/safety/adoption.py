# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Whether an orphaned trip may adopt the binding in force.

An orphan resumes only through adoption, and adoption is decided from the
retained, verified records of the zone in both bindings, never by
`zone_id`: the zone must be in force, its actuation path unchanged, and the
pair's profile must still activate there. The comparison covers the whole
actuator record, so a field a later binding grammar adds is compared too.
"""

from __future__ import annotations

import json
from typing import Protocol


class ActuatorRecord(Protocol):
    """The actuator part of a retained zone record."""

    @property
    def kind(self) -> str: ...

    @property
    def identity(self) -> dict[str, object]: ...

    @property
    def mapping(self) -> dict[str, str]: ...


def _encoded(value: object) -> str | None:
    try:
        return json.dumps(value, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        return None


def _same(left: object, right: object) -> bool:
    # Compared encoded, so that `True` never equals `1` and a pin never
    # equals its float; a value that cannot be encoded matches nothing.
    encoded = _encoded(left)
    return encoded is not None and encoded == _encoded(right)


def actuation_path_change(held: ActuatorRecord, in_force: ActuatorRecord) -> str | None:
    """The first actuator field the two records disagree on, or None when
    the path is unchanged. A mapping is compared whole: its fields are only
    meaningful against each other."""
    if not _same(held.kind, in_force.kind):
        return "actuator.kind"
    for field in sorted(set(held.identity) | set(in_force.identity)):
        if field not in held.identity or field not in in_force.identity:
            return f"actuator.identity.{field}"
        if not _same(held.identity[field], in_force.identity[field]):
            return f"actuator.identity.{field}"
    if not _same(dict(held.mapping), dict(in_force.mapping)):
        return "actuator.commissioned_mapping"
    return None


def adoption_decline(
    *,
    retired: bool,
    in_force_zone: ActuatorRecord | None,
    held_zone: ActuatorRecord | None,
    activates: bool,
) -> str | None:
    """Why an orphan may not adopt the binding in force, or None when it may.

    Checked in the contract's order: the zone is in force, the actuation path
    is unchanged (which needs a retained record of the binding the pair is
    held under), and the pair's profile still activates on the zone. A
    retired orphan is never adopted.
    """
    if retired:
        return "retired"
    if in_force_zone is None:
        return "zone_absent"
    if held_zone is None:
        return "not_retained"
    change = actuation_path_change(held_zone, in_force_zone)
    if change is not None:
        return change
    if not activates:
        return "profile_inactive"
    return None
