# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-config/v2: the provisioning document's closed schema and its load.

`load_schema` loads the declaration (`runtime-config/vectors/schema.json`)
under schema-descriptor/v2 and the contract's extensions. `validate_document`
classifies a parsed document against it: accepted, a legacy document, or
refused with a verdict per defect. `load_provisioning_document` reads the file
under the contract's *document as read* limits first. Signature verification,
cross-field rules, production posture, environment expansion and the legacy
latch are not here, and neither is sensor-configuration/v2: the `sensors[]`
keys its delegation covers pass through unvalidated.
"""

from __future__ import annotations

import copy
import functools
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from ori.config._document import _read_config_text, parse_provisioning_text
from ori.hal.config_schema import (
    _NUMERIC,
    _TYPES,
    _bound_defect,
    _finite_number,
    _join,
    _show,
    _value_has_type,
)
from ori.utils.strict_json import unique_members

SCHEMA_MARKER = "ori.runtime-config.v2"

_CONTRACT = "runtime-config/v2"
_ADOPTS = "schema-descriptor/v2"
_SCHEMA_VERSION = 2
_CORE_PROPERTIES = frozenset(
    {"type", "required", "default", "minimum", "maximum", "enum", "properties", "items"}
)
_EXTENSIONS = frozenset(
    {"description", "pattern", "exclusive_minimum", "entries", "delegate"}
)
# Every delegate this version names passes the keys it owns through.
_DELEGATES = frozenset({"sensor-configuration/v2"})
_SCHEMA_MEMBERS = frozenset(
    {"contract", "version", "comment", "adopts", "extensions", "properties", "retired"}
)
_RETIRED_MEMBERS = frozenset({"verdict", "authority", "destination", "why"})
_PATTERN_META = frozenset("\\.|()[]{}?*+^$")
_PATTERN_MAX_COUNT = 1000
_PATTERN_COUNT_RE = re.compile(r"(0|[1-9][0-9]{0,3})(?:,(0|[1-9][0-9]{0,3}))?")
_SKILL_CONFIG_NOTE = "no deployment setting reaches a skill or its triggers"


class Verdict(StrEnum):
    """Who a refused document's defect belongs to."""

    MALFORMED = "malformed"
    FOREIGN_FIELD = "foreign_field"
    FORBIDDEN_CONTENT = "forbidden_content"


class SchemaLoadError(Exception):
    """The declaration is wrong: refused at schema load, before any document."""


@dataclass(frozen=True)
class RetiredPath:
    verdict: Verdict
    authority: str
    destination: str


@dataclass(frozen=True)
class Refusal:
    """One defect: its verdict, the full path it sits at ("" is the root)."""

    verdict: Verdict
    path: str
    detail: str

    def __str__(self) -> str:
        return f"{self.path or '<document>'}: {self.verdict.value}: {self.detail}"


@dataclass(frozen=True)
class Accepted:
    document: dict[str, Any]


@dataclass(frozen=True)
class LegacyDocument:
    """No schema marker: a pre-v2 document, for the migration rules."""

    document: dict[str, Any]


@dataclass(frozen=True)
class Refused:
    """Every defect found, in document order."""

    refusals: tuple[Refusal, ...]


Outcome = Accepted | LegacyDocument | Refused

# A retired path as (the keys above it, its own key), array indices omitted.
_RetiredKey = tuple[tuple[str, ...], str]


class ProvisioningSchema:
    """A declaration that has passed `load_schema`; nothing else validates."""

    __slots__ = ("_root", "_retired")

    def __init__(
        self, root: dict[str, Any], retired: dict[_RetiredKey, RetiredPath]
    ) -> None:
        self._root = root
        self._retired = retired

    def defaults_at(self, path: str) -> dict[str, Any]:
        """The declared default of each member of the object at dotted *path*."""
        node = self._root
        for segment in path.split("."):
            node = node["properties"][segment]
        return {
            key: copy.deepcopy(field["default"])
            for key, field in node["properties"].items()
            if "default" in field
        }


def _named(where: str) -> str:
    return where or "<root>"


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    return type(value).__name__


# ── Schema load ──────────────────────────────────────────────────────────────


def load_schema(raw: Any) -> ProvisioningSchema:
    """Load runtime-config/v2's declaration; raise `SchemaLoadError` if it is wrong."""
    if not isinstance(raw, dict):
        raise SchemaLoadError(f"the schema must be an object, got {_type_name(raw)}")
    unknown = sorted(str(key) for key in set(raw) - _SCHEMA_MEMBERS)
    if unknown:
        raise SchemaLoadError(f"the schema carries undeclared members {unknown}")
    version = raw.get("version")
    if (
        raw.get("contract") != _CONTRACT
        or type(version) is not int
        or version != _SCHEMA_VERSION
    ):
        raise SchemaLoadError(
            f"the schema is not {_CONTRACT} version {_SCHEMA_VERSION}"
        )
    if raw.get("adopts") != _ADOPTS:
        raise SchemaLoadError(f"the schema does not adopt {_ADOPTS}")
    extensions = raw.get("extensions")
    if (
        not isinstance(extensions, list)
        or not all(isinstance(name, str) for name in extensions)
        or len(set(extensions)) != len(extensions)
        or set(extensions) != _EXTENSIONS
    ):
        raise SchemaLoadError(f"the schema's extensions are not {sorted(_EXTENSIONS)}")
    if "comment" in raw and not isinstance(raw["comment"], str):
        raise SchemaLoadError("the schema's comment must be a string")
    root: dict[str, Any] = {
        "type": "object",
        "properties": copy.deepcopy(raw.get("properties")),
    }
    load_descriptor(root)
    marker = root["properties"].get("schema")
    if (
        not isinstance(marker, dict)
        or marker.get("required") is not True
        or marker.get("enum") != [SCHEMA_MARKER]
    ):
        raise SchemaLoadError(
            f"schema: the marker must be required and fixed to {SCHEMA_MARKER}"
        )
    return ProvisioningSchema(root, _load_retired(raw.get("retired"), root))


def _load_retired(raw: Any, root: dict[str, Any]) -> dict[_RetiredKey, RetiredPath]:
    if not isinstance(raw, dict) or not raw:
        raise SchemaLoadError("retired: must be a non-empty object")
    retired: dict[_RetiredKey, RetiredPath] = {}
    for path, entry in raw.items():
        if not isinstance(path, str) or not path:
            raise SchemaLoadError(f"retired: {_show(path)} is not a path")
        if (
            not isinstance(entry, dict)
            or set(entry) != _RETIRED_MEMBERS
            or not all(isinstance(entry[name], str) for name in _RETIRED_MEMBERS)
        ):
            raise SchemaLoadError(
                f"retired {path}: must carry exactly {sorted(_RETIRED_MEMBERS)}, as strings"
            )
        if entry["verdict"] not in {verdict.value for verdict in Verdict}:
            raise SchemaLoadError(
                f"retired {path}: verdict {_show(entry['verdict'])} is not in the vocabulary"
            )
        if _declared(root, path):
            raise SchemaLoadError(f"retired {path}: the path is also declared")
        *parents, leaf = path.split(".")
        retired[(tuple(parents), leaf)] = RetiredPath(
            Verdict(entry["verdict"]), entry["authority"], entry["destination"]
        )
    return retired


def _declared(root: dict[str, Any], path: str) -> bool:
    node = root
    for part in path.split("."):
        if node["type"] == "array":
            node = node["items"]
        if node["type"] != "object" or part not in node.get("properties", {}):
            return False
        node = node["properties"][part]
    return True


def load_descriptor(descriptor: Any, where: str = "") -> None:
    """Check one descriptor and everything inside it, with no document in hand."""
    if not isinstance(descriptor, dict):
        raise SchemaLoadError(f"{_named(where)}: a descriptor must be an object")
    if not all(isinstance(key, str) for key in descriptor):
        raise SchemaLoadError(f"{_named(where)}: descriptor properties must be strings")
    unknown = sorted(set(descriptor) - _CORE_PROPERTIES - _EXTENSIONS)
    if unknown:
        raise SchemaLoadError(
            f"{_named(where)}: unrecognised descriptor properties {unknown}"
        )
    kind = descriptor.get("type")
    if not isinstance(kind, str) or kind not in _TYPES:
        raise SchemaLoadError(
            f"{_named(where)}: type {_show(kind)} is not a descriptor type"
        )
    for prop, expected in (("required", bool), ("description", str)):
        if prop in descriptor and not isinstance(descriptor[prop], expected):
            raise SchemaLoadError(
                f"{_named(where)}: '{prop}' must be a {expected.__name__}"
            )
    if descriptor.get("required") and "default" in descriptor:
        raise SchemaLoadError(
            f"{_named(where)}: 'required' and 'default' are mutually exclusive"
        )
    _load_bounds(descriptor, kind, where)
    _load_pattern(descriptor, kind, where)
    _load_structure(descriptor, kind, where)
    _load_enum_and_default(descriptor, where)


def _load_bounds(descriptor: dict[str, Any], kind: str, where: str) -> None:
    for bound in ("minimum", "maximum", "exclusive_minimum"):
        if bound not in descriptor:
            continue
        defect = _bound_defect(kind, bound, descriptor[bound])
        if defect:
            raise SchemaLoadError(f"{_named(where)}: {defect}")
    if "minimum" in descriptor and "exclusive_minimum" in descriptor:
        raise SchemaLoadError(
            f"{_named(where)}: 'minimum' and 'exclusive_minimum' are mutually exclusive"
        )
    upper = descriptor.get("maximum")
    if upper is None:
        return
    if "minimum" in descriptor and descriptor["minimum"] > upper:
        raise SchemaLoadError(f"{_named(where)}: 'minimum' exceeds 'maximum'")
    if "exclusive_minimum" in descriptor and descriptor["exclusive_minimum"] >= upper:
        raise SchemaLoadError(
            f"{_named(where)}: 'exclusive_minimum' is not below 'maximum', so it admits nothing"
        )


def _load_pattern(descriptor: dict[str, Any], kind: str, where: str) -> None:
    if "pattern" not in descriptor:
        return
    pattern = descriptor["pattern"]
    if kind != "string":
        raise SchemaLoadError(
            f"{_named(where)}: 'pattern' is only valid on type string"
        )
    if not isinstance(pattern, str):
        raise SchemaLoadError(f"{_named(where)}: 'pattern' must be a string")
    defect = _pattern_defect(pattern)
    if defect:
        raise SchemaLoadError(
            f"{_named(where)}: 'pattern' is outside the portable subset: {defect}"
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        raise SchemaLoadError(
            f"{_named(where)}: 'pattern' does not compile: {exc}"
        ) from None


def _load_structure(descriptor: dict[str, Any], kind: str, where: str) -> None:
    if kind == "object":
        has_properties = "properties" in descriptor
        if has_properties == ("entries" in descriptor):
            raise SchemaLoadError(
                f"{_named(where)}: an object declares exactly one of 'properties' or 'entries'"
            )
        if has_properties:
            properties = descriptor["properties"]
            if not isinstance(properties, dict):
                raise SchemaLoadError(
                    f"{_named(where)}: 'properties' must be an object"
                )
            for key, child in properties.items():
                if not isinstance(key, str) or not key:
                    raise SchemaLoadError(
                        f"{_named(where)}: property names must be non-empty strings"
                    )
                load_descriptor(child, _join(where, key))
        else:
            load_descriptor(descriptor["entries"], _join(where, "<name>"))
        if "delegate" in descriptor:
            delegate = descriptor["delegate"]
            if not isinstance(delegate, str) or delegate not in _DELEGATES:
                raise SchemaLoadError(
                    f"{_named(where)}: delegate {_show(delegate)} is not a contract "
                    "this version delegates to"
                )
            if not has_properties:
                raise SchemaLoadError(
                    f"{_named(where)}: 'delegate' extends declared properties, never 'entries'"
                )
    else:
        for key in ("properties", "entries", "delegate"):
            if key in descriptor:
                raise SchemaLoadError(
                    f"{_named(where)}: '{key}' is only valid on type object"
                )
    if kind == "array":
        if "items" not in descriptor:
            raise SchemaLoadError(f"{_named(where)}: an array must declare 'items'")
        load_descriptor(descriptor["items"], f"{where}[]")
    elif "items" in descriptor:
        raise SchemaLoadError(f"{_named(where)}: 'items' is only valid on type array")


def _load_enum_and_default(descriptor: dict[str, Any], where: str) -> None:
    if "enum" in descriptor:
        members = descriptor["enum"]
        if not isinstance(members, list) or not members:
            raise SchemaLoadError(f"{_named(where)}: 'enum' must be a non-empty array")
        own = {k: v for k, v in descriptor.items() if k not in ("enum", "default")}
        for member in members:
            found: list[Refusal] = []
            _validate(member, own, where, (), {}, found)
            if found:
                raise SchemaLoadError(
                    f"{_named(where)}: 'enum' member {_show(member)} is refused by "
                    f"the descriptor's own type or bounds: {found[0].detail}"
                )
    if "default" in descriptor:
        found = []
        _validate(descriptor["default"], descriptor, where, (), {}, found)
        if found:
            raise SchemaLoadError(
                f"{_named(where)}: 'default' is refused by its own descriptor: "
                f"{found[0].detail}"
            )


# ── The portable pattern subset ──────────────────────────────────────────────


class _PatternError(Exception):
    pass


def _pattern_defect(pattern: str) -> str | None:
    """The first construct outside the contract's portable subset, or None."""
    if not pattern.isascii():
        return "a character outside ASCII"
    if len(pattern) < 2 or pattern[0] != "^" or pattern[-1] != "$":
        return "not anchored by ^ first and $ last"
    reader = _PatternReader(pattern[1:-1])
    try:
        reader.read()
    except _PatternError as exc:
        return str(exc)
    return None


class _PatternReader:
    """Walks a pattern body; each step returns its largest nested repeat count."""

    def __init__(self, body: str) -> None:
        self._body = body
        self._at = 0

    def read(self) -> None:
        self._sequence()
        if self._at != len(self._body):
            raise _PatternError(f"an unmatched ')' at {self._at + 1}")

    def _sequence(self) -> int:
        widest = 1
        while self._at < len(self._body) and self._body[self._at] != ")":
            widest = max(widest, self._quantified())
        return widest

    def _quantified(self) -> int:
        total = self._atom() * self._quantifier()
        if total > _PATTERN_MAX_COUNT:
            raise _PatternError(f"a repeat count above {_PATTERN_MAX_COUNT}")
        return total

    def _atom(self) -> int:
        char = self._body[self._at]
        if char == "(":
            self._at += 1
            opened = self._at
            inner = self._sequence()
            if self._at >= len(self._body):
                raise _PatternError("an unclosed group")
            if self._at == opened:
                raise _PatternError(f"an empty group at {opened}")
            self._at += 1
            return inner
        if char == "[":
            close = self._body.find("]", self._at + 1)
            inner_text = self._body[self._at + 1 : close] if close > 0 else ""
            if (
                not inner_text
                or inner_text[0] == "^"
                or "\\" in inner_text
                or "[" in inner_text
            ):
                raise _PatternError(f"a bracket class at {self._at + 1}")
            self._at = close + 1
            return 1
        if char in _PATTERN_META:
            raise _PatternError(f"{char!r} at {self._at + 1}")
        self._at += 1
        return 1

    def _quantifier(self) -> int:
        if self._at >= len(self._body):
            return 1
        char = self._body[self._at]
        if char in "?*+":
            self._at += 1
            return 1
        if char != "{":
            return 1
        close = self._body.find("}", self._at)
        counts = (
            _PATTERN_COUNT_RE.fullmatch(self._body[self._at + 1 : close])
            if close > 0
            else None
        )
        if counts is None:
            raise _PatternError(f"a repeat count at {self._at + 1}")
        low = int(counts[1])
        high = int(counts[2]) if counts[2] is not None else low
        if high < low:
            raise _PatternError(f"a repeat range at {self._at + 1} that admits nothing")
        self._at = close + 1
        return high


# ── Document validation ──────────────────────────────────────────────────────


def validate_document(document: Any, schema: ProvisioningSchema) -> Outcome:
    """Classify a parsed provisioning document, before environment expansion."""
    if not isinstance(document, dict):
        return Refused(
            (
                Refusal(
                    Verdict.MALFORMED,
                    "",
                    f"expected object, got {_type_name(document)}",
                ),
            )
        )
    if "schema" not in document:
        return LegacyDocument(document)
    found: list[Refusal] = []
    _validate(document, schema._root, "", (), schema._retired, found)
    return Refused(tuple(found)) if found else Accepted(document)


def _validate(
    value: Any,
    descriptor: dict[str, Any],
    path: str,
    keys: tuple[str, ...],
    retired: dict[_RetiredKey, RetiredPath],
    found: list[Refusal],
) -> None:
    """Append every defect under `path`; `keys` is that path's keys, unindexed."""
    kind = descriptor["type"]
    if not _value_has_type(kind, value):
        found.append(
            Refusal(
                Verdict.MALFORMED,
                path,
                f"expected {kind}, got {_type_name(value)}; values are not coerced",
            )
        )
        return
    if kind == "number" and not _finite_number(value):
        found.append(
            Refusal(Verdict.MALFORMED, path, "the number has no finite double value")
        )
        return
    if "enum" in descriptor and value not in descriptor["enum"]:
        found.append(
            Refusal(
                Verdict.MALFORMED,
                path,
                f"{_show(value)} is not one of {_show(descriptor['enum'])}",
            )
        )
        return
    if kind in _NUMERIC:
        _check_range(value, descriptor, path, found)
    elif kind == "string" and "pattern" in descriptor:
        if re.fullmatch(descriptor["pattern"], value) is None:
            found.append(
                Refusal(
                    Verdict.MALFORMED,
                    path,
                    f"the value does not match {descriptor['pattern']}",
                )
            )
    elif kind == "array":
        for index, item in enumerate(value):
            _validate(
                item, descriptor["items"], f"{path}[{index}]", keys, retired, found
            )
    elif kind == "object":
        _validate_object(value, descriptor, path, keys, retired, found)


def _check_range(
    value: int | float, descriptor: dict[str, Any], path: str, found: list[Refusal]
) -> None:
    if "minimum" in descriptor and value < descriptor["minimum"]:
        detail = f"{_show(value)} is below the minimum {_show(descriptor['minimum'])}"
    elif "exclusive_minimum" in descriptor and value <= descriptor["exclusive_minimum"]:
        detail = (
            f"{_show(value)} does not exceed {_show(descriptor['exclusive_minimum'])}"
        )
    elif "maximum" in descriptor and value > descriptor["maximum"]:
        detail = f"{_show(value)} is above the maximum {_show(descriptor['maximum'])}"
    else:
        return
    found.append(Refusal(Verdict.MALFORMED, path, detail))


def _validate_object(
    value: dict[Any, Any],
    descriptor: dict[str, Any],
    path: str,
    keys: tuple[str, ...],
    retired: dict[_RetiredKey, RetiredPath],
    found: list[Refusal],
) -> None:
    entries = descriptor.get("entries")
    properties: dict[str, Any] = descriptor.get("properties", {})
    for key, item in value.items():
        if not isinstance(key, str):
            found.append(
                Refusal(
                    Verdict.MALFORMED,
                    path,
                    f"a key that is not a string ({_type_name(key)})",
                )
            )
            continue
        child = _join(path, key)
        if entries is not None:
            _validate(item, entries, child, (*keys, key), retired, found)
        elif key in properties:
            _validate(item, properties[key], child, (*keys, key), retired, found)
        elif (entry := retired.get((keys, key))) is not None:
            found.append(
                Refusal(
                    entry.verdict,
                    child,
                    f"retired by {_CONTRACT}; it belongs to {entry.destination} "
                    f"({entry.authority} authority)",
                )
            )
        elif "delegate" not in descriptor:
            found.append(
                Refusal(Verdict.MALFORMED, child, f"not declared by {_CONTRACT}")
            )
    for key, child_descriptor in properties.items():
        if key not in value and child_descriptor.get("required"):
            found.append(
                Refusal(Verdict.MALFORMED, _join(path, key), "required and missing")
            )


# ── Reading the file ─────────────────────────────────────────────────────────


def read_provisioning_document(path: str) -> Any:
    """Admit and parse the file, unexpanded; raise `ConfigValidationError` if refused."""
    return parse_provisioning_text(_read_config_text(path), path)


#: The declaration this release validates against, vendored byte for byte.
SHIPPED_SCHEMA_PATH = Path(__file__).with_name("runtime-config-v2.schema.json")


@functools.cache
def shipped_schema() -> ProvisioningSchema:
    """The release's declaration, loaded once; `SchemaLoadError` if it is wrong."""
    return load_schema(
        json.loads(SHIPPED_SCHEMA_PATH.read_bytes(), object_pairs_hook=unique_members())
    )


def load_provisioning_document(path: str, schema: ProvisioningSchema) -> Outcome:
    """Read the file under the document-as-read rules, then classify it."""
    return validate_document(read_provisioning_document(path), schema)


# ── Migration ────────────────────────────────────────────────────────────────


def migrate_legacy_document(
    document: dict[str, Any], schema: ProvisioningSchema
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Derive a v2 document from a legacy one by migration steps 2 to 5.

    Step 1, loading the legacy document under v1's rules, is the caller's. The
    notes report each retired path and each skill configuration dropped.
    """
    if "schema" in document:
        raise ValueError("only a legacy document, one with no schema marker, migrates")
    derived: dict[str, Any] = {"schema": SCHEMA_MARKER, **copy.deepcopy(document)}
    device = derived.setdefault("device", {})
    if isinstance(device, dict):
        device["inventory_generation"] = 1
    notes: list[str] = []
    for (parents, leaf), entry in schema._retired.items():
        path = ".".join((*parents, leaf))
        node: Any = derived
        for part in parents:
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, dict) and leaf in node:
            del node[leaf]
            notes.append(
                f"{path} dropped ({entry.verdict.value}): belongs to {entry.destination}"
            )
    skills = derived.get("skills")
    for index, skill in enumerate(skills if isinstance(skills, list) else []):
        if not isinstance(skill, dict) or "config" not in skill:
            continue
        config = skill.pop("config")
        carried = sorted(str(key) for key in config) if isinstance(config, dict) else []
        named = ", ".join(f"skills[{index}].config.{key}" for key in carried)
        notes.append(
            f"skills[{index}].config dropped"
            + (f" with {named}" if named else "")
            + f": {_SKILL_CONFIG_NOTE}"
        )
    for section, key in (
        ("health_socket", "mode"),
        ("firmware_mqtt_provisioning", "socket_mode"),
    ):
        block = derived.get(section)
        if isinstance(block, dict) and _value_has_type("integer", block.get(key)):
            block[key] = f"0o{block[key]:03o}"
    return derived, tuple(notes)
