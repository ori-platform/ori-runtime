# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The loader against sensor-configuration/v2's refusals corpus.

Each case carries an illustrative declaration and document. The declaration and
the document go through the runtime's own validators, then the shared rules
run on the keys the case's `key_roles` names, through the functions config load
calls. A second test holds the runtime's own binding of those roles to keys to
what the corpus names for real protocols.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ori.config._config import DEVICE_ENDPOINT_KEYS, URL_ENDPOINT_PROTOCOLS
from ori.config._fields import ConfigValidationError, checked_device_endpoint
from ori.config._sensors import _MQTT_TOPIC_KEYS, refuse_wildcard_mqtt_topic
from ori.hal.config_schema import (
    DocumentError,
    SchemaError,
    validate_document,
    validate_schema,
)

VECTORS = Path(__file__).parent / "vectors" / "sensor_configuration"
CORPUS = json.loads((VECTORS / "refusals-v2.json").read_text())
CASES: list[dict[str, Any]] = CORPUS["cases"]
RULES = {
    "declared_vocabulary",
    "required_not_blank",
    "subscription_literal",
    "device_path_absolute",
    "finite_number",
}

#: Published case count at the pinned revision; a re-vendor that adds or drops
#: cases fails here until the change is reviewed.
EXPECTED_CASES = 21


def _load(case: dict[str, Any]) -> dict[str, Any]:
    # An overflow case carries its bytes as text, so the parser sees them.
    declared = (
        json.loads(case["schema_text"]) if "schema_text" in case else case["schema"]
    )
    document = (
        json.loads(case["document_text"])
        if "document_text" in case
        else case["document"]
    )
    schema = validate_schema(declared, name=case["protocol"])
    resolved = validate_document(document, schema, context=case["protocol"])
    for key, role in (case.get("key_roles") or {}).items():
        value = resolved.get(key)
        if role == "subscription":
            refuse_wildcard_mqtt_topic(0, "s1", {key: value})
        elif isinstance(value, str):
            checked_device_endpoint(value, key, urls_supported=role == "device_or_url")
    return resolved


def test_every_case_is_driven_and_every_rule_is_exercised() -> None:
    assert CORPUS["contract"] == "sensor-configuration/v2"
    names = [case["name"] for case in CASES]
    assert len(names) == EXPECTED_CASES
    assert len(set(names)) == len(names)
    refused = [case for case in CASES if case["expect"] == "refused"]
    assert {case["rule"] for case in refused} == RULES


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_refusal_case(case: dict[str, Any]) -> None:
    if case["expect"] == "accepted":
        _load(case)
        return
    with pytest.raises((SchemaError, DocumentError, ConfigValidationError)) as refusal:
        _load(case)
    missing = [name for name in case["must_name"] if name not in str(refusal.value)]
    assert not missing, f"the refusal does not name {missing}: {refusal.value}"


@pytest.mark.parametrize(
    "case",
    [case for case in CASES if case.get("key_roles")],
    ids=lambda case: case["name"],
)
def test_the_runtime_binds_each_role_to_the_key_the_corpus_names(
    case: dict[str, Any],
) -> None:
    protocol = case["protocol"]
    for key, role in case["key_roles"].items():
        if role == "subscription":
            assert key in _MQTT_TOPIC_KEYS, (protocol, key)
        else:
            assert DEVICE_ENDPOINT_KEYS.get(protocol) == key, (protocol, key)
            assert (protocol in URL_ENDPOINT_PROTOCOLS) == (role == "device_or_url")


@pytest.mark.parametrize("value", ["", " \t "])
def test_a_blank_required_string_inside_an_object_is_refused(value: str) -> None:
    """Rule 1 holds at every depth, not only for a top-level key."""
    schema = validate_schema(
        {
            "auth": {
                "type": "object",
                "properties": {"user": {"type": "string", "required": True}},
            }
        },
        name="t",
    )
    with pytest.raises(DocumentError, match=r"auth\.user: required and blank"):
        validate_document({"auth": {"user": value}}, schema, context="t")


def test_an_optional_blank_string_is_left_to_its_adapter() -> None:
    schema = validate_schema({"note": {"type": "string"}}, name="t")
    assert validate_document({"note": " "}, schema, context="t") == {"note": " "}


def test_an_alias_is_refused_under_the_name_it_was_written_with() -> None:
    """A deprecated alias is held to its canonical key's declaration, and the
    refusal names the key the producer wrote."""
    schema = validate_schema(
        {
            "transport": {"type": "string", "enum": ["tcp", "websockets"]},
            "mqtt_transport": {
                "type": "string",
                "deprecated": True,
                "supersedes": "transport",
            },
        },
        name="t",
    )
    with pytest.raises(DocumentError) as refusal:
        validate_document({"mqtt_transport": "udp"}, schema, context="t")
    assert str(refusal.value).startswith("t.mqtt_transport: ")


@pytest.mark.parametrize(
    ("entry", "where"),
    [
        (
            {
                "id": "s1",
                "type": "cpu_percent",
                "protocol": "psutil",
                "poll_interval_ms": 5,
            },
            "sensors[0] (id='s1').poll_interval_ms",
        ),
        (
            {"id": "s1", "type": "cpu_percent", "protocol": "psutil", "calibration": 3},
            "sensors[0].calibration (id='s1', protocol='psutil', type='cpu_percent')",
        ),
        (
            {
                "id": "s1",
                "type": "cpu_percent",
                "protocol": "psutil",
                "calibration": {"k": 1},
            },
            "sensors[0].calibration (id='s1', protocol='psutil', type='cpu_percent')",
        ),
    ],
)
def test_a_load_refusal_names_the_sensor_by_its_id(
    entry: dict[str, Any], where: str
) -> None:
    """v2: a load refusal names the sensor, and the key, as the producer wrote them."""
    from ori.config._sensors import parse_sensors

    with pytest.raises(ConfigValidationError) as refusal:
        parse_sensors([entry])
    assert str(refusal.value).startswith(where), refusal.value


def test_no_refusal_builds_a_sensor_name_by_hand() -> None:
    """Every sensor-scoped refusal names its sensor through `sensor_where` (or
    an index plus an escaped id), so no message carries an id raw."""
    import re

    root = Path(__file__).resolve().parents[1] / "ori" / "config"
    by_raw_id = re.compile(r"sensors\[\{(?!i\}|index\}|seen_ids\[)")
    unescaped_id = re.compile(r"\(id=\{[^}]*(?<!!r)\}")
    offenders = [
        f"{path.name}:{number}: {line.strip()}"
        for path in sorted(root.glob("*.py"))
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if by_raw_id.search(line) or unescaped_id.search(line)
    ]
    assert not offenders, offenders


@pytest.mark.parametrize("sensor_id", ['a"b', "a\nb", "a'b"])
def test_an_id_is_rendered_escaped(sensor_id: str) -> None:
    from ori.config._sensors import sensor_where

    rendered = sensor_where(3, sensor_id)
    assert "\n" not in rendered
    assert rendered == f"sensors[3] (id={sensor_id!r})"


ID_CORPUS = json.loads((VECTORS / "sensor-id-v2.json").read_text())
ID_CASES: list[dict[str, Any]] = ID_CORPUS["cases"]


@pytest.mark.parametrize("case", ID_CASES, ids=lambda case: case["name"])
def test_sensor_id_case(case: dict[str, Any]) -> None:
    """v2's sensor id pattern, through the production loader, as written."""
    from ori.config._sensors import parse_sensors

    assert ID_CORPUS["contract"].startswith("sensor-configuration/v2")
    if case["expect"] == "accepted":
        (sensor,) = parse_sensors(case["sensors"])
        assert sensor.id == case["sensors"][0]["id"]
        return
    with pytest.raises(ConfigValidationError) as refusal:
        parse_sensors(case["sensors"])
    missing = [name for name in case["must_name"] if name not in str(refusal.value)]
    assert not missing, f"the refusal does not name {missing}: {refusal.value}"
