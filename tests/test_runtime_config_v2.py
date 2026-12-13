# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-config/v2's provisioning document load against the vendored corpora.

Every `schema-load.json` fragment goes through `load_descriptor`; every
`documents.json` case goes through `validate_document` and, written to a file,
through `load_provisioning_document`. Hostile inputs below cover the
boundaries the corpora do not reach: the document as read, the schema's own
header and retired table, and the portable pattern subset.
"""

from __future__ import annotations

import copy
import json
import math
import os
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from ori.config._fields import ConfigValidationError
from ori.config._runtime_config_v2 import (
    SCHEMA_MARKER,
    Accepted,
    LegacyDocument,
    Outcome,
    Refused,
    SchemaLoadError,
    Verdict,
    load_descriptor,
    load_provisioning_document,
    load_schema,
    migrate_legacy_document,
    read_provisioning_document,
    validate_document,
)

VECTORS = Path(__file__).parent / "vectors" / "runtime_config"
SCHEMA_RAW: dict[str, Any] = json.loads((VECTORS / "schema.json").read_text())
SCHEMA = load_schema(SCHEMA_RAW)
DOCUMENTS = json.loads((VECTORS / "documents.json").read_text())
DOCUMENT_CASES: list[dict[str, Any]] = DOCUMENTS["cases"]
MIGRATION_CASES: list[dict[str, Any]] = DOCUMENTS["migrations"]
SCHEMA_LOAD_CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "schema-load.json").read_text()
)["cases"]

DOCUMENT_OUTCOMES = {
    "accepted",
    "legacy_document",
    "refused:malformed",
    "refused:foreign_field",
    "refused:forbidden_content",
}
MINIMAL: dict[str, Any] = next(
    case["document"]
    for case in DOCUMENT_CASES
    if case["name"] == "minimal_document_accepted"
)


def _decode_non_finite(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {"non_finite"}:
            return {"nan": math.nan, "+inf": math.inf, "-inf": -math.inf}[
                value["non_finite"]
            ]
        return {k: _decode_non_finite(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_non_finite(v) for v in value]
    return value


def _outcome_name(outcome: Outcome) -> str:
    if isinstance(outcome, Accepted):
        return "accepted"
    if isinstance(outcome, LegacyDocument):
        return "legacy_document"
    return f"refused:{outcome.refusals[0].verdict.value}"


def _assert_case(case: dict[str, Any], outcome: Outcome) -> None:
    assert _outcome_name(outcome) == case["expect"], [
        str(r) for r in getattr(outcome, "refusals", ())
    ]
    if isinstance(outcome, Refused):
        # Each refused case carries exactly one defect, named by its full path.
        assert len(outcome.refusals) == 1, [str(r) for r in outcome.refusals]
        (refusal,) = outcome.refusals
        assert refusal.path == case["must_name"][0]
        for word in case["must_name"]:
            assert word in str(refusal)


def _minimal(**sections: Any) -> dict[str, Any]:
    document = copy.deepcopy(MINIMAL)
    document.update(sections)
    return document


def _write(tmp_path: Path, text: str | bytes, name: str = "ori.yaml") -> str:
    path = tmp_path / name
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return str(path)


# ── The corpora ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", SCHEMA_LOAD_CASES, ids=lambda case: case["name"])
def test_schema_load_case(case: dict[str, Any]) -> None:
    if "descriptor" in case:
        descriptor = _decode_non_finite(case["descriptor"])
    else:
        descriptor = json.loads(case["descriptor_text"])
    if case["expect"] == "loaded":
        load_descriptor(descriptor)
        return
    assert case["expect"] == "schema_error"
    with pytest.raises(SchemaLoadError) as refused:
        load_descriptor(descriptor)
    for word in case["must_name"]:
        assert word in str(refused.value)


@pytest.mark.parametrize("case", DOCUMENT_CASES, ids=lambda case: case["name"])
def test_document_case(case: dict[str, Any]) -> None:
    if "document" in case:
        document = case["document"]
    else:
        document = json.loads(case["document_text"])
    outcome = validate_document(document, SCHEMA)
    _assert_case(case, outcome)
    if not isinstance(outcome, Refused):
        assert outcome.document is document


# JSON text read as YAML 1.1 means the same document, except that YAML 1.1 reads
# an exponent with no dot, such as `1e400`, as a string. The case's YAML twin is
# `test_a_yaml_non_finite_number_is_malformed`.
READ_DIFFERENTLY_AS_YAML = {
    "overflowing_decimal_number_has_no_finite_double_refused": "expected number, got str"
}


@pytest.mark.parametrize("case", DOCUMENT_CASES, ids=lambda case: case["name"])
def test_document_case_through_the_file(case: dict[str, Any], tmp_path: Path) -> None:
    """JSON text is YAML flow text; the file reader reaches the same refusal."""
    text = case.get("document_text") or json.dumps(case.get("document"))
    outcome = load_provisioning_document(_write(tmp_path, text), SCHEMA)
    _assert_case(case, outcome)
    if not isinstance(outcome, Refused):
        return
    direct = validate_document(
        case["document"] if "document" in case else json.loads(case["document_text"]),
        SCHEMA,
    )
    assert isinstance(direct, Refused)
    if case["name"] in READ_DIFFERENTLY_AS_YAML:
        assert READ_DIFFERENTLY_AS_YAML[case["name"]] in outcome.refusals[0].detail
        assert "no finite double" in direct.refusals[0].detail
        return
    assert outcome.refusals == direct.refusals


@pytest.mark.parametrize("case", MIGRATION_CASES, ids=lambda case: case["name"])
def test_migration_case(case: dict[str, Any]) -> None:
    legacy = case["legacy"]
    before = copy.deepcopy(legacy)
    derived, notes = migrate_legacy_document(legacy, SCHEMA)
    assert [note for note in notes if note.startswith("skills[")] == case["skill_notes"]
    assert legacy == before
    assert derived["schema"] == SCHEMA_MARKER
    assert derived["device"]["inventory_generation"] == 1
    assert all("config" not in skill for skill in derived["skills"])


def test_every_case_kind_and_outcome_is_driven() -> None:
    expects = [case["expect"] for case in DOCUMENT_CASES]
    assert set(expects) == DOCUMENT_OUTCOMES
    assert len({case["name"] for case in DOCUMENT_CASES}) == len(DOCUMENT_CASES)
    assert {"document", "document_text"} <= {
        key for case in DOCUMENT_CASES for key in case
    }
    assert all(
        ("document" in case) != ("document_text" in case) for case in DOCUMENT_CASES
    )
    assert all(
        case["must_name"]
        for case in DOCUMENT_CASES
        if case["expect"].startswith("refused")
    )
    assert {case["expect"] for case in SCHEMA_LOAD_CASES} == {"loaded", "schema_error"}
    assert {"descriptor", "descriptor_text"} <= {
        key for case in SCHEMA_LOAD_CASES for key in case
    }
    assert any("non_finite" in json.dumps(case) for case in SCHEMA_LOAD_CASES)
    assert MIGRATION_CASES


# ── Documents: boundaries the corpus does not reach ──────────────────────────


@pytest.mark.parametrize("document", [[], None, "schema", 1])
def test_a_root_that_is_not_an_object_is_malformed(document: Any) -> None:
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert outcome.refusals[0].verdict is Verdict.MALFORMED
    assert outcome.refusals[0].path == ""


def test_a_null_marker_is_a_v2_document_and_malformed() -> None:
    outcome = validate_document(_minimal(schema=None), SCHEMA)
    assert isinstance(outcome, Refused)
    assert [(r.verdict, r.path) for r in outcome.refusals] == [
        (Verdict.MALFORMED, "schema")
    ]


def test_a_document_without_a_marker_is_legacy_whatever_it_carries() -> None:
    document = {"device": {"rated_capacity_amps": 40}, "cloud": {}}
    assert isinstance(validate_document(document, SCHEMA), LegacyDocument)


def test_a_key_that_is_not_a_string_is_malformed() -> None:
    document = _minimal()
    document["device"][1] = "x"
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert [(r.verdict, r.path) for r in outcome.refusals] == [
        (Verdict.MALFORMED, "device")
    ]


def test_every_defect_is_reported_in_document_order() -> None:
    document = _minimal(
        cloud={},
        evidence={"authority_keys_path": "/k"},
    )
    document["device"]["rated_capacity_amps"] = 40
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert [(r.verdict, r.path) for r in outcome.refusals] == [
        (Verdict.FOREIGN_FIELD, "device.rated_capacity_amps"),
        (Verdict.MALFORMED, "cloud"),
        (Verdict.FORBIDDEN_CONTENT, "evidence.authority_keys_path"),
    ]


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf, 10**400, True])
def test_a_number_without_a_finite_double_is_malformed(value: Any) -> None:
    document = _minimal(actions={"alert_outbox": {"retry_interval_minutes": value}})
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert outcome.refusals[0].path == "actions.alert_outbox.retry_interval_minutes"


@pytest.mark.parametrize(
    ("sections", "path"),
    [
        ({"device.rated_capacity_amps": 40}, "device.rated_capacity_amps"),
        (
            {"evidence": {"checkpoint_interval_s[12]": 1}},
            "evidence.checkpoint_interval_s[12]",
        ),
    ],
)
def test_a_key_spelling_a_retired_path_is_undeclared_not_retired(
    sections: dict[str, Any], path: str
) -> None:
    outcome = validate_document(_minimal(**sections), SCHEMA)
    assert isinstance(outcome, Refused)
    assert [(r.verdict, r.path) for r in outcome.refusals] == [
        (Verdict.MALFORMED, path)
    ]


def test_an_indexed_spelling_of_a_retired_key_is_undeclared() -> None:
    document = _minimal()
    document["device"]["rated_capacity_amps[0]"] = 1
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert [(r.verdict, r.path) for r in outcome.refusals] == [
        (Verdict.MALFORMED, "device.rated_capacity_amps[0]")
    ]


def test_a_retired_value_is_refused_whatever_its_value() -> None:
    for value in (None, {}, [], "", 0):
        document = _minimal(device_policy={"public_key_env": value})
        outcome = validate_document(document, SCHEMA)
        assert isinstance(outcome, Refused)
        assert [r.verdict for r in outcome.refusals] == [Verdict.FORBIDDEN_CONTENT]


def test_a_refusal_never_echoes_a_string_that_misses_its_pattern() -> None:
    document = _minimal()
    document["device"]["id"] = "secret value"
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert "secret" not in str(outcome.refusals[0])


def test_a_placeholder_is_validated_as_written() -> None:
    document = _minimal(gateway={"auth": {"max_clock_skew_ms": "${SKEW}"}})
    outcome = validate_document(document, SCHEMA)
    assert isinstance(outcome, Refused)
    assert outcome.refusals[0].path == "gateway.auth.max_clock_skew_ms"


# ── The document as read ─────────────────────────────────────────────────────


MINIMAL_YAML = (
    f"schema: {SCHEMA_MARKER}\n"
    "device:\n"
    "  id: dev-1\n"
    "  name: Dev\n"
    "  location: Lab\n"
    "  inventory_generation: 1\n"
)


def test_a_minimal_yaml_document_is_accepted(tmp_path: Path) -> None:
    outcome = load_provisioning_document(_write(tmp_path, MINIMAL_YAML), SCHEMA)
    assert isinstance(outcome, Accepted)


def test_environment_placeholders_are_not_expanded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_TEST_NAME", "expanded")
    text = MINIMAL_YAML.replace("name: Dev", "name: ${ORI_TEST_NAME}")
    document = read_provisioning_document(_write(tmp_path, text))
    assert document["device"]["name"] == "${ORI_TEST_NAME}"


def test_exactly_one_mebibyte_is_accepted_and_one_byte_more_is_refused(
    tmp_path: Path,
) -> None:
    limit = 1_048_576
    padded = MINIMAL_YAML + "#" + "x" * (limit - len(MINIMAL_YAML) - 2) + "\n"
    assert len(padded.encode()) == limit
    outcome = load_provisioning_document(_write(tmp_path, padded), SCHEMA)
    assert isinstance(outcome, Accepted)
    with pytest.raises(ConfigValidationError, match="larger than"):
        read_provisioning_document(_write(tmp_path, padded + "#", "big.yaml"))


def test_a_symbolic_link_is_refused(tmp_path: Path) -> None:
    target = _write(tmp_path, MINIMAL_YAML, "target.yaml")
    link = tmp_path / "ori.yaml"
    link.symlink_to(target)
    with pytest.raises(ConfigValidationError, match="symbolic link"):
        read_provisioning_document(str(link))


def test_a_file_that_is_not_regular_is_refused(tmp_path: Path) -> None:
    fifo = tmp_path / "ori.yaml"
    os.mkfifo(fifo)
    with pytest.raises(ConfigValidationError, match="not a regular file"):
        read_provisioning_document(str(fifo))
    with pytest.raises(ConfigValidationError, match="not a regular file"):
        read_provisioning_document(str(tmp_path))


@pytest.mark.parametrize(
    ("text", "refusal"),
    [
        (b"device: \xff\n", "not valid UTF-8"),
        ("device: [\n", "YAML parse error"),
        ("a: &x {b: 1}\nc: *x\n", "aliases"),
        ("a: 1\na: 2\n", "duplicate"),
        ("a: {b: 1, <<: {b: 2}}\n", "duplicate"),
        ("<<: [{bb: 1}, {bb: 2}]\n", "duplicate"),
        ("1: x\n", "must be strings"),
        ("true: x\n", "must be strings"),
        ("null: x\n", "must be strings"),
    ],
)
def test_a_document_the_reader_refuses(
    tmp_path: Path, text: str | bytes, refusal: str
) -> None:
    with pytest.raises(ConfigValidationError, match=refusal):
        read_provisioning_document(_write(tmp_path, text))


# PyYAML's flattening dropped a merged key whose string it had already seen,
# so a short key's repeat inside a merge loaded silently.
@pytest.mark.parametrize(
    "text",
    [
        "<<: [{b: 1}, {b: 2}]\n",
        "<<: {b: 1, b: 2}\n",
        "a: {<<: {b: 1}, b: 2}\n",
        "a: {<<: {<<: {b: 1}, b: 2}}\n",
    ],
)
def test_a_repeat_hidden_by_merge_key_flattening_is_refused(
    tmp_path: Path, text: str
) -> None:
    with pytest.raises(ConfigValidationError, match="duplicate"):
        read_provisioning_document(_write(tmp_path, text))


def test_a_repeated_merge_key_is_a_repeated_key(tmp_path: Path) -> None:
    with pytest.raises(ConfigValidationError, match="duplicate"):
        read_provisioning_document(_write(tmp_path, "<<: {y: 1}\n<<: {z: 2}\n"))


def test_a_nested_merge_flattens_inside_out(tmp_path: Path) -> None:
    loaded = read_provisioning_document(
        _write(tmp_path, "a: {<<: {<<: {b: 1}, c: 2}, d: 3}\n")
    )
    assert loaded == {"a": {"b": 1, "c": 2, "d": 3}}


def test_the_value_key_reads_as_a_string(tmp_path: Path) -> None:
    assert read_provisioning_document(_write(tmp_path, "=: 1\n")) == {"=": 1}


def test_a_merge_of_distinct_keys_still_loads(tmp_path: Path) -> None:
    loaded = read_provisioning_document(
        _write(tmp_path, "a: {<<: [{b: 1}, {c: 2}], d: 3}\n")
    )
    assert loaded == {"a": {"b": 1, "c": 2, "d": 3}}


def test_a_merge_of_a_scalar_is_refused(tmp_path: Path) -> None:
    for text in ("a: {<<: 5}\n", "a: {<<: [{b: 1}, 5]}\n"):
        with pytest.raises(ConfigValidationError, match="merge must name mappings"):
            read_provisioning_document(_write(tmp_path, text))


def _nodes(count: int) -> str:
    """A document of exactly `count` nodes: the root, then keys holding lists."""
    lines, remaining, index = [], count - 1, 0
    while remaining:
        items = min(998, remaining - 2)
        lines.append(f"k{index}: [" + ", ".join(["1"] * items) + "]\n")
        remaining -= items + 2
        index += 1
    return "".join(lines)


def _nested(depth: int) -> str:
    """A document whose scalar sits at `depth`, the root at level 1."""
    return "{a: " * (depth - 1) + "x" + "}" * (depth - 1) + "\n"


@pytest.mark.parametrize(
    ("accepted", "refused"),
    [
        (_nested(32), _nested(33)),
        ("a: " + "x" * 8_192 + "\n", "a: " + "x" * 8_193 + "\n"),
        ("? " + "x" * 8_192 + "\n: a\n", "? " + "x" * 8_193 + "\n: a\n"),
        (
            "a: [" + ", ".join(["1"] * 1_000) + "]\n",
            "a: [" + ", ".join(["1"] * 1_001) + "]\n",
        ),
        (
            "".join(f"k{i}: 1\n" for i in range(1_000)),
            "".join(f"k{i}: 1\n" for i in range(1_001)),
        ),
        (_nodes(20_000), _nodes(20_001)),
    ],
    ids=["depth", "value", "key", "sequence", "mapping", "nodes"],
)
def test_structural_limits_admit_the_limit_and_refuse_beyond_it(
    tmp_path: Path, accepted: str, refused: str
) -> None:
    read_provisioning_document(_write(tmp_path, accepted, "accepted.yaml"))
    with pytest.raises(ConfigValidationError, match="exceeds document limits"):
        read_provisioning_document(_write(tmp_path, refused, "refused.yaml"))


def test_a_mapping_limit_counts_keys_before_merge_keys_flatten(tmp_path: Path) -> None:
    merged = "{" + ", ".join(f"m{i}: 1" for i in range(10)) + "}"
    text = "a:\n  <<: " + merged + "\n" + "".join(f"  k{i}: 1\n" for i in range(999))
    read_provisioning_document(_write(tmp_path, text))


@pytest.mark.parametrize("digits", [4_301, 8_192])
def test_a_long_decimal_integer_reads_whatever_the_digit_limit(
    tmp_path: Path, digits: int
) -> None:
    literal = "9" * digits
    block = MINIMAL_YAML + "actions:\n  alert_outbox:\n"
    integer = load_provisioning_document(
        _write(tmp_path, block + f"    max_non_tier_d_attempts: {literal}\n", "i.yaml"),
        SCHEMA,
    )
    assert isinstance(integer, Accepted)
    attempts = integer.document["actions"]["alert_outbox"]["max_non_tier_d_attempts"]
    assert attempts == int(Decimal(literal))
    number = load_provisioning_document(
        _write(tmp_path, block + f"    retry_interval_minutes: {literal}\n", "n.yaml"),
        SCHEMA,
    )
    assert isinstance(number, Refused)
    assert [(r.verdict, r.path, r.detail) for r in number.refusals] == [
        (
            Verdict.MALFORMED,
            "actions.alert_outbox.retry_interval_minutes",
            "the number has no finite double value",
        )
    ]
    document = read_provisioning_document(_write(tmp_path, "a: " + literal + "\n"))
    assert document == {"a": int(Decimal(literal))}


def test_a_long_sexagesimal_part_reads_whatever_the_digit_limit(tmp_path: Path) -> None:
    part = "1" + "0" * 4_400
    document = read_provisioning_document(_write(tmp_path, f"a: {part}:30\n"))
    assert document == {"a": int(Decimal(part)) * 60 + 30}


def test_an_explicit_integer_tag_does_not_admit_an_exponent(tmp_path: Path) -> None:
    with pytest.raises(ConfigValidationError):
        read_provisioning_document(_write(tmp_path, "a: !!int 1e3\n"))


def test_integers_keep_their_yaml_1_1_readings(tmp_path: Path) -> None:
    text = (
        "a: [0, -0, +7, 1_000, 0b101, 0x1f, 017, 1:30, -1:30, '12', 0x_ff, 1__0, 1_]\n"
    )
    assert read_provisioning_document(_write(tmp_path, text)) == {
        "a": [0, 0, 7, 1000, 5, 31, 15, 90, -90, "12", 255, 10, 1]
    }


@pytest.mark.parametrize("literal", [".nan", ".inf", "-.inf", "1.0e400"])
def test_a_yaml_non_finite_number_is_malformed(tmp_path: Path, literal: str) -> None:
    """The YAML twin of the corpus's overflowing decimal case, among others."""
    text = (
        MINIMAL_YAML
        + f"actions:\n  alert_outbox:\n    retry_interval_minutes: {literal}\n"
    )
    outcome = load_provisioning_document(_write(tmp_path, text), SCHEMA)
    assert isinstance(outcome, Refused)
    assert outcome.refusals[0].path == "actions.alert_outbox.retry_interval_minutes"


# ── The schema's own header and retired table ────────────────────────────────


def _schema_with(**members: Any) -> dict[str, Any]:
    raw = copy.deepcopy(SCHEMA_RAW)
    for key, value in members.items():
        if value is _DROP:
            raw.pop(key)
        else:
            raw[key] = value
    return raw


_DROP = object()


@pytest.mark.parametrize(
    "raw",
    [
        [],
        _schema_with(contract="runtime-config/v1"),
        _schema_with(version=True),
        _schema_with(version=2.0),
        _schema_with(version=3),
        _schema_with(adopts="schema-descriptor/v1"),
        _schema_with(
            extensions=["description", "pattern", "exclusive_minimum", "entries"]
        ),
        _schema_with(
            extensions=[
                "description",
                "pattern",
                "exclusive_minimum",
                "entries",
                "delegate",
                "delegate",
            ]
        ),
        _schema_with(extensions="description"),
        _schema_with(comment=1),
        _schema_with(undeclared=1),
        _schema_with(properties=_DROP),
        _schema_with(retired=_DROP),
        _schema_with(retired={}),
        _schema_with(retired={"cloud": {"verdict": "malformed"}}),
        _schema_with(
            retired={
                "cloud": {
                    "verdict": "lost",
                    "authority": "",
                    "destination": "",
                    "why": "",
                }
            }
        ),
        _schema_with(
            retired={
                "cloud": {
                    "verdict": "malformed",
                    "authority": 1,
                    "destination": "",
                    "why": "",
                }
            }
        ),
        _schema_with(
            retired={
                "device.id": {
                    "verdict": "malformed",
                    "authority": "",
                    "destination": "",
                    "why": "",
                }
            }
        ),
        _schema_with(
            retired={
                "": {
                    "verdict": "malformed",
                    "authority": "",
                    "destination": "",
                    "why": "",
                }
            }
        ),
    ],
)
def test_a_schema_with_a_bad_header_or_retired_table_is_refused(raw: Any) -> None:
    with pytest.raises(SchemaLoadError):
        load_schema(raw)


@pytest.mark.parametrize(
    "marker",
    [
        {"type": "string", "enum": [SCHEMA_MARKER]},
        {"type": "string", "required": True, "enum": [SCHEMA_MARKER, "other"]},
        {"type": "string", "required": True},
    ],
)
def test_the_marker_must_be_required_and_fixed(marker: dict[str, Any]) -> None:
    raw = copy.deepcopy(SCHEMA_RAW)
    raw["properties"]["schema"] = marker
    with pytest.raises(SchemaLoadError, match="marker"):
        load_schema(raw)


def test_a_loaded_schema_does_not_follow_later_edits_to_its_source() -> None:
    raw = copy.deepcopy(SCHEMA_RAW)
    schema = load_schema(raw)
    raw["properties"]["cloud"] = {"type": "object", "properties": {}}
    outcome = validate_document(_minimal(cloud={}), schema)
    assert isinstance(outcome, Refused)


def test_a_retired_path_under_an_array_is_matched_without_its_index() -> None:
    raw = copy.deepcopy(SCHEMA_RAW)
    raw["retired"]["skills.config"] = {
        "verdict": "foreign_field",
        "authority": "test",
        "destination": "elsewhere",
        "why": "test",
    }
    document = _minimal(skills=[{"name": "a", "config": {}}])
    outcome = validate_document(document, load_schema(raw))
    assert isinstance(outcome, Refused)
    assert [(r.verdict, r.path) for r in outcome.refusals] == [
        (Verdict.FOREIGN_FIELD, "skills[0].config")
    ]


# ── Descriptors: boundaries the corpus does not reach ────────────────────────


@pytest.mark.parametrize(
    "descriptor",
    [
        "string",
        {1: "x", "type": "string"},
        {"type": ["string"]},
        {"type": "string", "description": 1},
        {"type": "object", "properties": []},
        {"type": "object", "properties": {"": {"type": "string"}}},
        {"type": "object", "properties": {1: {"type": "string"}}},
        {"type": "string", "entries": {"type": "string"}},
        {"type": "string", "delegate": "sensor-configuration/v2"},
        {"type": "object", "properties": {}, "delegate": ["sensor-configuration/v2"]},
        {"type": "array", "items": "string"},
        {"type": "string", "pattern": 1},
        {"type": "number", "maximum": 10**400},
        {"type": "number", "exclusive_minimum": -(10**400)},
        {"type": "number", "exclusive_minimum": math.nan},
        {"type": "string", "exclusive_minimum": 1},
        {"type": "integer", "exclusive_minimum": 0.5},
        {"type": "string", "enum": "a"},
        {"type": "string", "pattern": "^[a-z]+$", "enum": ["a", "B"]},
        {"type": "integer", "exclusive_minimum": 0, "default": 0},
        {"type": "array", "items": {"type": "integer", "minimum": 1}, "default": [0]},
        {"type": "object", "entries": {"type": "integer"}, "default": {"a": "x"}},
    ],
)
def test_a_descriptor_the_loader_refuses(descriptor: Any) -> None:
    with pytest.raises(SchemaLoadError):
        load_descriptor(descriptor)


@pytest.mark.parametrize(
    "descriptor",
    [
        {"type": "integer", "minimum": -(10**400), "maximum": 10**400},
        {"type": "number", "minimum": 1, "maximum": 1},
        {"type": "number", "exclusive_minimum": 0},
        {"type": "object", "entries": {"type": "integer"}, "default": {"a": 1}},
        {"type": "object", "properties": {}, "delegate": "sensor-configuration/v2"},
        {"type": "array", "items": {"type": "string"}, "default": []},
    ],
)
def test_a_descriptor_the_loader_admits(descriptor: Any) -> None:
    load_descriptor(descriptor)


@pytest.mark.parametrize(
    "pattern",
    [
        "^[a-z]+$",
        "^([A-Z]{2})?$",
        "^a{1000}$",
        "^(a{10}){100}$",
        "^(a{2}b)$",
        "^a{0}$",
        "^[A-Za-z0-9+/]{1000}[A-Za-z0-9+/]{1000}$",
        "^-a-$",
    ],
)
def test_a_pattern_in_the_portable_subset_loads(pattern: str) -> None:
    load_descriptor({"type": "string", "pattern": pattern})


@pytest.mark.parametrize(
    "pattern",
    [
        "[a-z]+$",
        "^[a-z]+",
        "^",
        "^é$",
        "^a.b$",
        "^a|b$",
        "^\\d$",
        "^[^a]$",
        "^[]a]$",
        "^[a\\]]$",
        "^[[:alpha:]]$",
        "^[a\\d]$",
        "^[a[]$",
        "^[a-z$",
        "^(a$",
        "^a)$",
        "^a^b$",
        "^a$b$",
        "^*a$",
        "^a**$",
        "^a+?$",
        "^a{2}?$",
        "^(?i)a$",
        "^a{1,}$",
        "^a{,2}$",
        "^a{01}$",
        "^a{1,02}$",
        "^a{1001}$",
        "^a{10000}$",
        "^(a{2}){501}$",
        "^((a{10}){10}){11}$",
        "^a{3,1}$",
        "^()$",
        "^(a())$",
        "^a(()b)$",
        "^a*?$",
        "^a{2}+$",
        "^[0[:alpha:]$",
        "^[a]]$",
        "^[]a]$",
        "^a{2$",
        "^a}$",
    ],
)
def test_a_pattern_outside_the_portable_subset_is_refused(pattern: str) -> None:
    with pytest.raises(SchemaLoadError, match="outside the portable subset"):
        load_descriptor({"type": "string", "pattern": pattern})


def test_a_pattern_refusal_names_the_construct() -> None:
    with pytest.raises(SchemaLoadError, match="unclosed group"):
        load_descriptor({"type": "string", "pattern": "^(a$"})
    with pytest.raises(SchemaLoadError, match="unmatched"):
        load_descriptor({"type": "string", "pattern": "^a)$"})


def test_a_portable_pattern_that_does_not_compile_is_refused() -> None:
    with pytest.raises(SchemaLoadError, match="does not compile"):
        load_descriptor({"type": "string", "pattern": "^[z-a]$"})


def test_a_pattern_matches_the_whole_value_only() -> None:
    raw = copy.deepcopy(SCHEMA_RAW)
    schema = load_schema(raw)
    for value in ("dev-1\n", " dev-1", "dev-1 x"):
        document = _minimal()
        document["device"]["id"] = value
        outcome = validate_document(document, schema)
        assert isinstance(outcome, Refused), value


# ── Migration: what the corpus does not reach ────────────────────────────────


def test_migration_drops_and_reports_every_retired_path() -> None:
    legacy = {
        "device": {"id": "d", "name": "n", "location": "l", "rated_capacity_amps": 40},
        "evidence": {"checkpoint_interval_s": 60},
        "security": {"config_signature": {"trust_anchor_env": "X"}},
    }
    derived, notes = migrate_legacy_document(legacy, SCHEMA)
    assert "rated_capacity_amps" not in derived["device"]
    assert derived["evidence"] == {}
    assert derived["security"] == {"config_signature": {}}
    assert len(notes) == 3
    assert any(
        "device.rated_capacity_amps" in n and "commissioned-safety-binding/v2" in n
        for n in notes
    )
    assert isinstance(validate_document(derived, SCHEMA), Accepted)


def test_migration_sets_the_first_inventory_generation_and_keeps_the_id() -> None:
    legacy = {
        "device": {"id": "d", "name": "n", "location": "l", "inventory_generation": 7}
    }
    derived, _ = migrate_legacy_document(legacy, SCHEMA)
    assert derived["device"]["inventory_generation"] == 1
    assert derived["device"]["id"] == "d"
    assert legacy["device"]["inventory_generation"] == 7


def test_migration_rewrites_an_integer_socket_mode_as_quoted_octal() -> None:
    legacy = {
        "device": {"id": "d", "name": "n", "location": "l"},
        "health_socket": {"mode": 0o660},
        "firmware_mqtt_provisioning": {"socket_mode": 0o600},
    }
    derived, _ = migrate_legacy_document(legacy, SCHEMA)
    assert derived["health_socket"]["mode"] == "0o660"
    assert derived["firmware_mqtt_provisioning"]["socket_mode"] == "0o600"
    narrow, _ = migrate_legacy_document({"health_socket": {"mode": 0o066}}, SCHEMA)
    assert narrow["health_socket"]["mode"] == "0o066"
    kept, _ = migrate_legacy_document({"health_socket": {"mode": True}}, SCHEMA)
    assert kept["health_socket"]["mode"] is True


def test_migration_reports_a_config_that_is_not_a_mapping() -> None:
    _, notes = migrate_legacy_document(
        {"skills": [{"name": "a", "config": []}]}, SCHEMA
    )
    assert notes == (
        "skills[0].config dropped: no deployment setting reaches a skill or its triggers",
    )


def test_migration_reports_the_keys_a_config_carried_in_sorted_order() -> None:
    legacy = {"skills": [{"name": "a", "config": {"b": 1, "c": 1, "a": {"z": 1}}}]}
    _, notes = migrate_legacy_document(legacy, SCHEMA)
    assert notes == (
        "skills[0].config dropped with skills[0].config.a, skills[0].config.b, "
        "skills[0].config.c: no deployment setting reaches a skill or its triggers",
    )


def test_migration_refuses_a_v2_document() -> None:
    with pytest.raises(ValueError, match="legacy"):
        migrate_legacy_document(_minimal(), SCHEMA)
