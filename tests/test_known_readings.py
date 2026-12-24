# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Every sensor type and unit the release ships is one an app notice can show."""

import ast
from importlib import import_module
from pathlib import Path

import yaml

from ori.runtime._known_readings import KNOWN_SENSOR_TYPES, KNOWN_UNITS

ROOT = Path(__file__).resolve().parents[1]
HAL = ROOT / "ori" / "hal"
TABLES = ("_SUPPORTED", "_SUPPORTED_SENSOR_TYPES", "_SENSOR_MAP", "_SENSOR_UNITS")


def _tables() -> list[object]:
    """Each adapter's own tables of the types it reads."""
    modules = [import_module(f"ori.hal.{p.stem}") for p in HAL.glob("*_adapter.py")]
    return [getattr(m, name) for m in modules for name in TABLES if hasattr(m, name)]


def _profile_metrics() -> dict[str, dict]:
    metrics: dict[str, dict] = {}
    for path in (HAL / "inverter_profiles").glob("*.yaml"):
        metrics |= yaml.safe_load(path.read_text(encoding="utf-8"))["metrics"]
    return metrics


def test_every_shipped_sensor_type_is_known() -> None:
    types = set(_profile_metrics())
    for table in _tables():
        assert isinstance(table, (dict, frozenset))
        types |= set(table)
    adapters = len(types)
    for path in (ROOT / "skills").glob("*/skill.yaml"):
        skill = yaml.safe_load(path.read_text(encoding="utf-8"))
        types |= {item["type"] for item in skill.get("sensors_required") or []}
    assert 50 < adapters < len(types)
    assert types == KNOWN_SENSOR_TYPES


def test_every_shipped_unit_is_known() -> None:
    units = {str(m["unit"]) for m in _profile_metrics().values() if m.get("unit")}
    for table in _tables():
        if isinstance(table, dict):
            for entry in table.values():
                # A row names its unit last, or last before a signedness flag.
                row = (entry,) if isinstance(entry, str) else entry
                units.add([part for part in row if isinstance(part, str)][-1])
    for path in HAL.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.keyword)
                and node.arg == "unit"
                and isinstance(node.value, ast.Constant)
                and node.value.value
            ):
                units.add(str(node.value.value))
    assert len(units) > 15
    assert units <= set(KNOWN_UNITS)
