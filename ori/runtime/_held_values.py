# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The secrets and numbers this runtime was configured with, as text.

app-notice/v1 lets a notice carry none of them. A skill's or a device's text
can hold one, so a notice's text is searched for each.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING
from urllib.parse import unquote, unquote_plus, urlsplit

if TYPE_CHECKING:
    from ori.config import Config

#: A shorter secret is not searched for: replacing it would damage ordinary text.
SECRET_MIN_CHARS = 8
_SECRET_VARIABLE = re.compile(
    r"(?:^|_)(?:KEY|SECRET|TOKEN|SEED|PASSWORD|PASSWD|PASS|SID|CREDENTIALS?)(?:_|$)",
    re.IGNORECASE,
)
# A bare `key` is left out: configuration uses it to name a payload's member.
_SECRET_MEMBER = re.compile(
    r"(?:^|_)(?:api_?key|private_?key|secret|token|seed|password|passwd"
    r"|authorization|credentials?|sim_pin)$",
    re.IGNORECASE,
)
# In a URL's query those two names mean a credential.
_SECRET_PARAMETER = re.compile(r"key|appid", re.IGNORECASE)
_NUMBER = re.compile(r"(?:whatsapp:)?\+?[\d\s().-]{7,}")


def _members(node: object, name: str = "") -> Iterator[tuple[str, str]]:
    """Every scalar under *node*, with the name of the member that holds it."""
    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        for field in dataclasses.fields(node):
            yield from _members(getattr(node, field.name), field.name)
    elif isinstance(node, Mapping):
        for key, value in node.items():
            yield from _members(value, str(key))
    elif isinstance(node, (list, tuple, set, frozenset)):
        for value in node:
            yield from _members(value, name)
    elif isinstance(node, (str, int, float)) and not isinstance(node, bool):
        yield name, str(node)


def _url_secrets(value: str) -> Iterator[str]:
    """A URL's password, an HTTP user name sent without one, and its keys."""
    if "://" not in value:
        return
    try:
        url = urlsplit(value)
    except ValueError:
        return
    secrets = [url.password or ""]
    if not url.password and url.scheme in ("http", "https"):
        secrets.append(url.username or "")
    for parameter in url.query.split("&"):
        name, _, text = parameter.partition("=")
        name = unquote(name)
        if _SECRET_MEMBER.search(name) or _SECRET_PARAMETER.fullmatch(name):
            secrets.append(text)
    for secret in secrets:
        yield secret
        yield unquote(secret)
        yield unquote_plus(secret)


def held_secrets(config: object, environ: Mapping[str, str]) -> tuple[str, ...]:
    """Each configured secret's text, longest first, so that one containing
    another is replaced whole.

    From the environment: a variable a `*_env` member names, or one named as a
    secret. From the configuration: a member named as one, or a URL's.
    """
    found = {value for name, value in environ.items() if _SECRET_VARIABLE.search(name)}
    for name, value in _members(config):
        if name.endswith("_env"):
            found.add(environ.get(value, ""))
        elif _SECRET_MEMBER.search(name):
            found.add(value)
        found.update(_url_secrets(value))
    found |= {value.strip() for value in found}
    return tuple(
        sorted(
            (value for value in found if len(value) >= SECRET_MIN_CHARS),
            key=lambda value: (-len(value), value),
        )
    )


def configured_numbers(config: Config, environ: Mapping[str, str]) -> tuple[str, ...]:
    """The numbers this runtime sends from, and those it takes commands from.

    A sender name is not a number.
    """
    sms = config.actions.sms if isinstance(config.actions.sms, dict) else {}
    senders = (
        environ.get("TWILIO_WHATSAPP_FROM", ""),
        str(sms.get("AT_SENDER_ID") or environ.get("AT_SENDER_ID", "")),
    )
    commands = config.security.get("remote_commands") or {}
    allowed = commands.get("allowed_senders") or {}
    return (
        *(sender for sender in senders if _NUMBER.fullmatch(sender)),
        *(number for numbers in allowed.values() for number in numbers),
    )
