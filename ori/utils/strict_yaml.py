# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Merge-key flattening and integer reading for the strict YAML loaders."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import yaml

_MERGE_TAG = "tag:yaml.org,2002:merge"
_VALUE_TAG = "tag:yaml.org,2002:value"
_STR_TAG = "tag:yaml.org,2002:str"


def flatten_merge_keys(node: yaml.MappingNode, context: str) -> None:
    """Put a mapping's `<<` sources ahead of its own pairs, dropping none.

    PyYAML's `flatten_mapping` skips a merged key whose string object it has
    already seen, so a repeated short (interned) key inside a merge loaded with
    its first value. Keeping every pair lets the caller's mapping constructor
    refuse the repeat. A second `<<` in one mapping is itself a repeated key.
    `context` names the mapping in refusals, as "configuration mapping" does.
    """
    merged: list[tuple[Any, Any]] = []
    own: list[tuple[Any, Any]] = []
    seen_merge = False
    for key_node, value_node in node.value:
        if key_node.tag == _VALUE_TAG:
            key_node.tag = _STR_TAG
        if key_node.tag != _MERGE_TAG:
            own.append((key_node, value_node))
            continue
        if seen_merge:
            raise yaml.constructor.ConstructorError(
                f"while constructing a {context}",
                node.start_mark,
                f"duplicate {context} key '<<'",
                key_node.start_mark,
            )
        seen_merge = True
        sources = (
            value_node.value
            if isinstance(value_node, yaml.SequenceNode)
            else [value_node]
        )
        for source in sources:
            if not isinstance(source, yaml.MappingNode):
                raise yaml.constructor.ConstructorError(
                    f"while constructing a {context}",
                    node.start_mark,
                    "a merge must name mappings",
                    source.start_mark,
                )
            flatten_merge_keys(source, context)
            merged.extend(source.value)
    node.value = merged + own


def _whole_number(text: str, node: Any, max_digits: int) -> int:
    """A run of ASCII digits, read without the interpreter's
    `PYTHONINTMAXSTRDIGITS` limit up to *max_digits*, so a document reads
    alike in every process; anything else is refused."""
    if text.isascii() and text.isdigit():
        if len(text) > max_digits:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"an integer may have at most {max_digits} digits",
                node.start_mark,
            )
        return int(Decimal(text))
    # What remains reaches here only through an explicit `!!int` tag: Unicode
    # digits, spaces or a misplaced sign, each a Python reading, not YAML's.
    # The text is not quoted: after expansion it can be a secret.
    raise yaml.constructor.ConstructorError(
        None, None, "not an integer", node.start_mark
    )


def construct_yaml_int(loader: yaml.SafeLoader, node: Any, max_digits: int) -> int:
    """PyYAML's YAML 1.1 integer reading, decimal digits read by `_whole_number`."""
    text = str(loader.construct_scalar(node)).replace("_", "")
    sign = -1 if text[:1] == "-" else 1
    if text[:1] in ("+", "-"):
        text = text[1:]
    if text == "0":
        return 0
    if text.startswith("0b"):
        return sign * int(text[2:], 2)
    if text.startswith("0x"):
        return sign * int(text[2:], 16)
    if text[:1] == "0":
        return sign * int(text, 8)
    if ":" in text:
        total = 0
        for part in text.split(":"):
            total = total * 60 + _whole_number(part, node, max_digits)
        return sign * total
    return sign * _whole_number(text, node, max_digits)
