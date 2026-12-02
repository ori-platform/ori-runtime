# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""ori-specs#539's loopback definition, held on the real helper.

Loopback is `localhost` (case-insensitive, after trimming), a dotted-quad IPv4
literal in 127.0.0.0/8, or `::1` in any valid spelling; nothing is resolved,
and an IPv4-mapped address is not loopback, whatever the interpreter says.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from ori.utils.net_utils import is_loopback_host


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("LOCALHOST", True),
        (" localhost ", True),
        ("localhost.", False),
        ("localhost.attacker.example", False),
        ("127.0.0.1", True),
        ("127.255.255.254", True),
        ("127.1", False),
        ("127.0.0.01", False),
        ("127.attacker.example", False),
        ("::1", True),
        ("[::1]", True),
        ("0:0:0:0:0:0:0:1", True),
        ("::ffff:127.0.0.1", False),
        ("[::ffff:127.0.0.1]", False),
        ("::ffff:7f00:1", False),
        ("::FFFF:7F00:1", False),
        ("::ffff:0:127.0.0.1", False),
        ("::127.0.0.1", False),
        ("0::1", True),
        ("::0:1", True),
        ("::1%lo0", False),
        ("::1%25lo", False),
        ("[127.0.0.1]", False),
        ("[::1]:1883", False),
        ("192.168.0.104", False),
        ("", False),
        (None, False),
        (1, False),
    ],
)
def test_loopback_is_exactly_the_contract_set(host: object, loopback: bool) -> None:
    assert is_loopback_host(host) is loopback  # type: ignore[arg-type]


ORI = pathlib.Path(__file__).resolve().parent.parent / "ori"
#: A collection naming a loopback address is a loopback definition; one naming
#: only `localhost` may be a list of hostnames, as the installer's generic set is.
_LOOPBACK_ADDRESSES = frozenset({"127.0.0.1", "::1"})


def test_no_module_keeps_its_own_set_of_loopback_hosts() -> None:
    """A literal collection naming a loopback address is a second definition.

    Catches literal sets, tuples, lists and dict keys only; a comparison or a
    collection built at run time is the next test's to catch, by its stdlib use.
    """
    offenders = []
    for path in ORI.rglob("*.py"):
        if path.relative_to(ORI) == pathlib.Path("utils/net_utils.py"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.Set, ast.Tuple, ast.List, ast.Dict)):
                members = node.keys if isinstance(node, ast.Dict) else node.elts
                named = {
                    m.value
                    for m in members
                    if isinstance(m, ast.Constant) and isinstance(m.value, str)
                }
                if named & _LOOPBACK_ADDRESSES:
                    offenders.append(f"{path.relative_to(ORI)}:{node.lineno}")
    assert offenders == []


def test_no_module_but_the_helper_asks_the_stdlib_whether_an_address_is_loopback() -> (
    None
):
    offenders = [
        f"{path.relative_to(ORI)}:{node.lineno}"
        for path in ORI.rglob("*.py")
        if path.relative_to(ORI) != pathlib.Path("utils/net_utils.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Attribute) and node.attr == "is_loopback"
    ]
    assert offenders == []


def test_an_ipv4_mapped_address_is_refused_even_where_the_stdlib_calls_it_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Older patch releases answer the other way; the helper does not ask them."""
    import ipaddress

    monkeypatch.setattr(
        ipaddress.IPv6Address, "is_loopback", property(lambda self: True)
    )
    assert is_loopback_host("::ffff:127.0.0.1") is False
    assert is_loopback_host("::1") is True


@pytest.mark.parametrize(
    ("host", "loopback"),
    [("LOCALHOST", True), ("127.0.0.2", True), ("::ffff:127.0.0.1", False)],
)
def test_the_cli_posture_reports_loopback_by_the_same_rule(
    host: str, loopback: bool
) -> None:
    from types import SimpleNamespace

    from ori.cli_bridge import _gateway_posture

    url_host = f"[{host}]" if ":" in host else host
    config = SimpleNamespace(
        gateway=SimpleNamespace(
            enabled=True,
            broker_url=f"mqtt://{url_host}:1883",
            auth={},
            encryption={},
            tls={},
        )
    )
    assert _gateway_posture(config)["broker_is_loopback"] is loopback  # type: ignore[arg-type]
