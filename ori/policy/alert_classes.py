# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The runtime's map from an alert trigger to a customer-disableable class.

A class is disableable because a customer turned it off in a signed policy, so
what belongs to it is a decision about which notices a customer may silence --
never something derived from a trigger's name, its display text, its action
tier or the channel it would use.

**The runtime owns this binding, per release** (device-policy/v2 *Alert Class
Preferences*): no contract names its entries, and a class with no entry
withholds nothing. This release binds no class; that is a fact of the release,
not a wait on any contract. An entry names a first-party skill and trigger
together, because a bare trigger name is not an identity: trigger names come
from `skill.yaml`, which is untrusted input, so any skill declaring a trigger
of the same name would otherwise inherit the customer's toggle.

`binding_problems` holds every entry to the rules a release must keep; the
release's own skills are checked against it in the test suite, and the loaded
ones at every load. `supported_alert_classes` is what the runtime-posture
record reports as the classes the installed release can honour, and the only
classes `alert_class_for_trigger` resolves to.

Absence of an entry is always enablement. That is the direction a gap has to
fail in: an unmapped trigger keeps notifying, whereas a wrong guess silences
something the customer never chose to silence.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final

GENERATOR_RUNNING_TOO_LONG: Final = "generator_running_too_long"
UNUSUAL_CONSUMPTION_SPIKE: Final = "unusual_consumption_spike"
BATTERY_UNDERPERFORMING: Final = "battery_underperforming"
GRID_POWER_RESTORED: Final = "grid_power_restored"

#: Every class the signed policy may carry a toggle for.
ALERT_CLASSES: Final[frozenset[str]] = frozenset(
    {
        GENERATOR_RUNNING_TOO_LONG,
        UNUSUAL_CONSUMPTION_SPIKE,
        BATTERY_UNDERPERFORMING,
        GRID_POWER_RESTORED,
    }
)

#: (first-party skill name, trigger name) -> class, owned by this release.
TRIGGER_ALERT_CLASS: Final[dict[tuple[str, str], str]] = {}

#: Trigger names the runtime's own mandatory notices use; a binding to one
#: could reach a notice no preference may withhold.
_MANDATORY_TRIGGER_PREFIXES: Final = ("safety_", "measurement_degraded")
_MANDATORY_TRIGGER_NAMES: Final = frozenset(
    {"sensor_unconnected_warning", "sensor_connected_notice"}
)

#: Classes no entry resolves to.
UNBOUND_ALERT_CLASSES: Final[frozenset[str]] = ALERT_CLASSES - frozenset(
    TRIGGER_ALERT_CLASS.values()
)


def alert_class_for_trigger(
    skill_name: str,
    trigger_name: str,
    *,
    first_party: bool,
    loaded_skills: Iterable[Any],
) -> str | None:
    """The disableable class this trigger belongs to, or None if it has none.

    A class resolves only when `supported_alert_classes` reports it against
    *loaded_skills*, the judgement posture reports, so an entry that breaks a
    rule, or shares a class with one that does, withholds nothing; before any
    skill loads, nothing resolves. A community skill never resolves to a class:
    its trigger names are its own to choose, so honouring one would let any
    skill take over a customer's toggle by naming a trigger after a first-party
    one.
    """
    if not first_party:
        return None
    key = (str(skill_name or "").strip(), str(trigger_name or "").strip())
    if not key[0] or not key[1]:
        return None
    alert_class = TRIGGER_ALERT_CLASS.get(key)
    if alert_class is None or alert_class not in supported_alert_classes(loaded_skills):
        return None
    return alert_class


def binding_problems(
    skills: Iterable[Any],
    bindings: Mapping[tuple[str, str], str] | None = None,
) -> list[str]:
    """Every rule an entry of *bindings* breaks against *skills*; empty if none.

    Each entry must name a first-party skill among *skills*, a trigger that
    skill declares, and a class in `ALERT_CLASSES`, and must never bind a
    mandatory notice: a Tier C or D trigger, one that bypasses the LLM, or a
    name the runtime's protection notices use.
    """
    by_name = {str(getattr(skill, "name", "")): skill for skill in skills}
    problems = []
    for (skill_name, trigger_name), alert_class in sorted(
        (TRIGGER_ALERT_CLASS if bindings is None else bindings).items()
    ):
        entry = f"{skill_name}:{trigger_name} -> {alert_class}"
        skill = by_name.get(skill_name)
        if skill is None or getattr(skill, "first_party", False) is not True:
            problems.append(f"{entry}: not a first-party skill this release loads")
            continue
        trigger = next(
            (t for t in skill.triggers if _trigger_name(t) == trigger_name), None
        )
        if trigger is None:
            problems.append(f"{entry}: the skill declares no such trigger")
            continue
        if alert_class not in ALERT_CLASSES:
            problems.append(f"{entry}: not a class the policy defines")
        if (
            str(_member(trigger, "action_tier")).upper() in {"C", "D"}
            or _member(trigger, "bypass_llm") is True
            or trigger_name.startswith(_MANDATORY_TRIGGER_PREFIXES)
            or trigger_name in _MANDATORY_TRIGGER_NAMES
        ):
            problems.append(f"{entry}: binds a mandatory notice")
    return problems


def supported_alert_classes(
    skills: Iterable[Any],
    bindings: Mapping[tuple[str, str], str] | None = None,
) -> tuple[str, ...]:
    """The classes whose entries all hold against *skills*, in byte order.

    A class with any entry that breaks a rule is not reported, so the report
    never names a class the release cannot honour.
    """
    loaded = list(skills)
    entries = TRIGGER_ALERT_CLASS if bindings is None else bindings
    broken = {
        entries[key] for key in entries if binding_problems(loaded, {key: entries[key]})
    }
    classes = set(entries.values()) - broken
    return tuple(sorted(classes, key=lambda name: name.encode("ascii")))


def _member(trigger: Any, name: str) -> Any:
    return (
        trigger.get(name) if isinstance(trigger, dict) else getattr(trigger, name, None)
    )


def _trigger_name(trigger: Any) -> str:
    return str(_member(trigger, "name") or "")
