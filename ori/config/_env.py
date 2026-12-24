# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Environment variable names, ``${VAR}`` expansion, and keeping values out of output.

Every value an expansion supplies during `Config.load` is recorded as it is
substituted. Whatever leaves the load, a refusal or an ``ori.config`` log
record, is withheld whole when it may quote one of those values. The variables
the document names that are not set are recorded too, so a withheld refusal can
still name the ones it is about.
"""

import functools
import logging
import os
import re
from collections.abc import Collection, Generator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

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


@dataclass(frozen=True)
class Substitutions:
    """What expansion did during one load: the values it supplied, and the
    names the document references that are not set."""

    supplied: list[SuppliedValue] = field(default_factory=list)
    unset: set[str] = field(default_factory=set)


_SUBSTITUTIONS: ContextVar[Substitutions | None] = ContextVar(
    "ori_config_substitutions", default=None
)


def expand_env_vars(text: str) -> str:
    """Replace ${VAR_NAME} with the environment variable value, or leave as-is."""
    recorded = _SUBSTITUTIONS.get()
    used: list[SuppliedValue] = []

    def _replace(match: re.Match[str]) -> str:
        var = match.group(1)
        value = os.environ.get(var)
        if value is None:
            if recorded is not None:
                recorded.unset.add(var)
            return match.group(0)
        used.append(SuppliedValue(var, value))
        return value

    expanded = _ENV_VAR_RE.sub(_replace, text)
    if recorded is not None and used:
        recorded.supplied.extend(used)
        # The scalar a parser reads is the completed text, literal parts and
        # all (`0x${N}`): each variable in it is held to that text too.
        recorded.supplied.extend(
            SuppliedValue(item.name, expanded, completed=True) for item in used
        )
    return expanded


@contextmanager
def recording_substitutions() -> Generator[Substitutions, None, None]:
    """Record every substitution made inside the block, for `withheld_if_quoting`."""
    recorded = Substitutions()
    token = _SUBSTITUTIONS.set(recorded)
    try:
        yield recorded
    finally:
        _SUBSTITUTIONS.reset(token)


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
    message: str,
    supplied: Sequence[SuppliedValue],
    *,
    unset: Collection[str] = (),
    exempt: str = "",
) -> str:
    """*message*, or a refusal naming only the variables it may quote.

    The message is withheld whole rather than patched, so a value it renders
    in a transformed form (a URI's hostname, another case, a number re-printed)
    is withheld too. *exempt* is text the caller chose, such as the config
    path, that is not matched.

    A message about variables that are not set can share a word with an
    unrelated value. Of *unset*, the names the document references and the
    environment lacks, those the message names are its cause, so they are named
    in place of that value's variable. They are the document's own text.
    """
    names = _quoted_names(message.replace(exempt, " ") if exempt else message, supplied)
    if not names:
        return message
    missing = sorted(set(re.findall(r"\w+", message)) & set(unset))
    if missing:
        return (
            "The configuration names an environment variable that is not set: "
            + ", ".join(f"${{{name}}}" for name in missing)
            + ". Set it in the environment the runtime starts with; an installed "
            "service reads its environment file. The rest of the refusal is "
            "withheld because it may quote a configured value."
        )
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
        recorded = _SUBSTITUTIONS.get()
        if recorded is None or not recorded.supplied:
            return True
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        if record.exc_info and record.exc_info[1] is not None:
            message += f" {record.exc_info[1]!r}"
        names = _quoted_names(message + f" {record.exc_text or ''}", recorded.supplied)
        if names:
            record.exc_info = record.exc_text = record.stack_info = None
            record.msg = (
                "[config] a message about a value supplied by %s is withheld "
                "because it may quote that value"
            )
            record.args = (", ".join(f"${{{name}}}" for name in names),)
        return True


logging.getLogger("ori.config").addFilter(_WithholdSuppliedValues())
