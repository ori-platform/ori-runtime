# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Every MQTT TLS context the runtime builds has TLS 1.2 as its floor.

`ssl.create_default_context` leaves the floor to the interpreter and the
system OpenSSL configuration: TLS 1.2 on one supported host and
`MINIMUM_SUPPORTED` on another. The runtime states its own.
"""

from __future__ import annotations

import ast
import pathlib
import ssl
from typing import Any

import pytest

from ori.gateway.mqtt_security import parse_gateway_broker_url
from ori.utils.net_utils import tls_client_context
from tests.test_mqtt_tls_config import _kwargs

ORI = pathlib.Path(__file__).resolve().parent.parent / "ori"


@pytest.fixture(autouse=True)
def interpreter_without_a_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    """The stdlib default as the bench Pi's Python 3.13 builds it, on any host."""
    real = ssl.create_default_context

    def floorless(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        context = real(*args, **kwargs)
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        return context

    monkeypatch.setattr(ssl, "create_default_context", floorless)


def test_the_shared_context_floors_at_tls_1_2_and_verifies() -> None:
    context = tls_client_context()
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_the_gateway_broker_context_floors_at_tls_1_2() -> None:
    broker = parse_gateway_broker_url("mqtts://broker.example:8883")
    assert broker.tls_context is not None
    assert broker.tls_context.minimum_version is ssl.TLSVersion.TLSv1_2


def test_the_mqtt_sensor_context_floors_at_tls_1_2() -> None:
    context = _kwargs({"mqtt": {"tls": {"enabled": True}}})["tls_context"]
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2


_BUILDERS = frozenset(
    {
        "create_default_context",
        "SSLContext",
        "_create_default_https_context",
        "wrap_socket",
    }
)


def _builder_uses(tree: ast.AST) -> list[str]:
    """Every stdlib TLS-context builder a module calls or imports, however spelled.

    A type annotation names `ssl.SSLContext` without building one, so only a
    call, a `from ssl import` and a string (`getattr`) count.
    """
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else getattr(func, "id", "")
            )
            if name in _BUILDERS:
                found.append(name)
        elif isinstance(node, ast.ImportFrom) and node.module == "ssl":
            found.extend(a.name for a in node.names if a.name in _BUILDERS)
        elif isinstance(node, ast.Constant) and node.value in _BUILDERS:
            found.append(str(node.value))
    return found


def test_no_runtime_code_builds_a_tls_context_but_the_shared_helper() -> None:
    """A context built anywhere else would take the interpreter's floor.

    Catches a call by attribute or bare name, `from ssl import` and a string
    (`getattr`); a builder bound to a variable first, or a context handed in
    as a parameter, is not seen.
    """
    helper = pathlib.Path("utils/net_utils.py")
    offenders = {
        str(path.relative_to(ORI)): uses
        for path in ORI.rglob("*.py")
        if path.relative_to(ORI) != helper
        and (uses := _builder_uses(ast.parse(path.read_text(encoding="utf-8"))))
    }
    assert offenders == {}


def test_the_guard_sees_every_spelling_of_a_builder() -> None:
    for source in (
        "import ssl\nssl.create_default_context()",
        "import ssl\nssl.create_default_context ()",
        "import ssl as s\ns.SSLContext(s.PROTOCOL_TLS_CLIENT)",
        "from ssl import create_default_context as c\nc()",
        "import ssl\nssl._create_default_https_context()",
        "import ssl\ngetattr(ssl, 'SSLContext')",
    ):
        assert _builder_uses(ast.parse(source)), source


def test_the_insecure_sensor_option_keeps_the_floor() -> None:
    context = _kwargs({"mqtt": {"tls": {"enabled": True, "insecure": True}}})[
        "tls_context"
    ]
    assert context.verify_mode is ssl.CERT_NONE
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2
