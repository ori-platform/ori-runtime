# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Environment variable names, ``${VAR}`` expansion, and keeping values out of output.

Every value an expansion supplies during `Config.load` is recorded as it is
substituted. Whatever leaves the load, a refusal or an ``ori.config`` log
record, is withheld whole when it may quote one of those values.
"""

import functools
import logging
import os
import re
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

import yaml

from ori.utils.strict_yaml import construct_yaml_int

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
# A supplied value's word this long is withheld wherever it appears, even
# inside a longer word; a shorter one only where it stands as a word.
_MIN_FRAGMENT = 4
_WORD = re.compile(r"[^\W_]+")


@dataclass(frozen=True)
class SuppliedValue:
    """One substitution: the variable named and the value it supplied.

    *completed* marks the whole scalar the value was substituted into, which is
    matched only by its interpreted forms, not by the operator's literal words.
    """

    name: str
    value: str
    completed: bool = False


_SUPPLIED: ContextVar[list[SuppliedValue] | None] = ContextVar(
    "ori_config_supplied_values", default=None
)


def expand_env_vars(text: str) -> str:
    """Replace ${VAR_NAME} with the environment variable value, or leave as-is."""
    supplied = _SUPPLIED.get()
    used: list[SuppliedValue] = []

    def _replace(match: re.Match[str]) -> str:
        var = match.group(1)
        value = os.environ.get(var)
        if value is None:
            return match.group(0)
        used.append(SuppliedValue(var, value))
        return value

    expanded = _ENV_VAR_RE.sub(_replace, text)
    if supplied is not None and used:
        supplied.extend(used)
        # The scalar a parser reads is the completed text, literal parts and
        # all (`0x${N}`): each variable in it is held to that text too.
        supplied.extend(
            SuppliedValue(item.name, expanded, completed=True) for item in used
        )
    return expanded


@contextmanager
def recording_supplied_values() -> Generator[list[SuppliedValue], None, None]:
    """Record every substitution made inside the block, for `withheld_if_quoting`."""
    supplied: list[SuppliedValue] = []
    token = _SUPPLIED.set(supplied)
    try:
        yield supplied
    finally:
        _SUPPLIED.reset(token)


def unresolved_value_message(field: str, value: object) -> str:
    """Name *field* and the variables left unresolved in it, never the value.

    An expanded value may be partly resolved: ``${USER}:${PASSWORD}`` with only
    the first set still carries a real value, so only names are reported.
    """
    names = sorted(set(_ENV_VAR_RE.findall(str(value))))
    if names:
        return (
            f"{field} names an environment variable that is not set: "
            f"{', '.join(names)}. Set it in the environment the runtime starts "
            "with; an installed service reads its environment file."
        )
    if "${" in str(value):
        return f"{field} contains a malformed ${{...}} reference."
    return f"{field} is required and is empty."


def withheld_if_quoting(
    message: str, supplied: Sequence[SuppliedValue], *, exempt: str = ""
) -> str:
    """*message*, or a refusal naming only the variables it may quote.

    The message is withheld whole rather than patched, so a value it renders
    in a transformed form (a URI's hostname, another case, a number re-printed)
    is withheld too. *exempt* is text the caller chose, such as the config
    path, that is not matched.
    """
    names = _quoted_names(message.replace(exempt, " ") if exempt else message, supplied)
    if not names:
        return message
    return (
        "A configuration value supplied by "
        + ", ".join(f"${{{name}}}" for name in names)
        + " was refused. The refusal is withheld because it may quote that "
        "value; check the variable in the environment the runtime starts with."
    )


def _quoted_names(message: str, supplied: Sequence[SuppliedValue]) -> list[str]:
    folded = message.casefold()
    words = set(_WORD.findall(folded))
    names: set[str] = set()
    for item in supplied:
        forms = _renderings(item.value)
        fragments = (
            set()
            if item.completed
            else {word for form in forms for word in _WORD.findall(form)}
        )
        if any(form in folded for form in forms) or any(
            word in words or (len(word) >= _MIN_FRAGMENT and word in folded)
            for word in fragments
        ):
            names.add(item.name)
    return sorted(names)


# One scalar at a time, from a node built here: no stream is read, so no
# anchor, alias or structure a supplied value carries is ever expanded.
_YAML = yaml.SafeLoader("")
_RESOLVER = yaml.resolver.Resolver()
_SCALAR_TAGS = {
    "tag:yaml.org,2002:int": lambda node: construct_yaml_int(
        _YAML, node, len(node.value) + 1
    ),
    "tag:yaml.org,2002:float": _YAML.construct_yaml_float,
    "tag:yaml.org,2002:bool": _YAML.construct_yaml_bool,
    "tag:yaml.org,2002:timestamp": _YAML.construct_yaml_timestamp,
}


@functools.lru_cache(maxsize=256)
def _renderings(value: str) -> frozenset[str]:
    """The casefolded forms in which a message can render *value*, at any length.

    Its YAML reading as a plain scalar, and Python's own int() and float(),
    which section parsers apply to strings, each re-print it differently.
    """
    text = value.strip()
    forms = {text, repr(text)[1:-1]}
    construct = _SCALAR_TAGS.get(
        _RESOLVER.resolve(yaml.ScalarNode, text, (True, False))
    )
    if construct is not None:
        try:
            parsed = construct(yaml.ScalarNode("", text))
            forms |= {str(parsed), repr(parsed)}
        except Exception:
            pass  # not a value the loader could construct either
    for convert in (int, float):
        try:
            number = convert(text)
        except (ValueError, OverflowError):
            continue
        forms |= {str(number), repr(number)}
        if isinstance(number, float) and number.is_integer():
            forms.add(str(int(number)))
    return frozenset(form.casefold() for form in forms if form)


class _WithholdSuppliedValues(logging.Filter):
    """Withholds an ``ori.config`` record, inside a load, that may quote a value."""

    def filter(self, record: logging.LogRecord) -> bool:
        supplied = _SUPPLIED.get()
        if not supplied:
            return True
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        if record.exc_info and record.exc_info[1] is not None:
            message += f" {record.exc_info[1]!r}"
        names = _quoted_names(message + f" {record.exc_text or ''}", supplied)
        if names:
            record.exc_info = record.exc_text = record.stack_info = None
            record.msg = (
                "[config] a message about a value supplied by %s is withheld "
                "because it may quote that value"
            )
            record.args = (", ".join(f"${{{name}}}" for name in names),)
        return True


logging.getLogger("ori.config").addFilter(_WithholdSuppliedValues())
