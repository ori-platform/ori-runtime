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
        ("localhost\x1f", False),
        ("\x1c127.0.0.1", False),
        ("localhost\x1d", False),
        ("\x1e::1", False),
        ("localhost\xa0", True),
        ("\xa0localhost\x1f", False),
        ("\x1f\u3000localhost\u3000", False),
        ("\u2003\x1c::1\u2003", False),
        ("\u3000localhost", True),
        ("\u2028::1\x85", True),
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


def test_the_trim_is_exactly_unicode_white_space() -> None:
    """Python's own whitespace, less the four separators White_Space excludes."""
    from ori.utils.net_utils import WHITE_SPACE

    python_space = {chr(c) for c in range(0x110000) if chr(c).isspace()}
    assert set(WHITE_SPACE) == python_space - {"\x1c", "\x1d", "\x1e", "\x1f"}
    assert len(WHITE_SPACE) == len(set(WHITE_SPACE)) == 25


def _posture_error(
    *, broker_url: str | None = None, webhook_host: str | None = None
) -> str:
    from types import SimpleNamespace

    from ori.config import ActionChannelConfig, ConfigValidationError
    from ori.config._posture import validate_production_security_posture

    gateway = SimpleNamespace(enabled=False)
    if broker_url is not None:
        gateway = SimpleNamespace(
            enabled=True,
            broker_url=broker_url,
            auth={"enabled": True},
            encryption={"enabled": True},
            tls={},
            broker_posture={},
        )
    sms: dict[str, object] = {}
    if webhook_host is not None:
        sms = {
            "enabled": True,
            "incoming_webhook": {"enabled": True, "host": webhook_host},
        }
    try:
        validate_production_security_posture(
            device=SimpleNamespace(deployment_profile="production"),  # type: ignore[arg-type]
            gateway=gateway,  # type: ignore[arg-type]
            actions=ActionChannelConfig(
                primary_alert_channel="sms", sms=sms, operator_contact="+2348000000000"
            ),
            security={"skills": {"require_signed": True}},
            state=SimpleNamespace(),  # type: ignore[arg-type]
            database_path="ori_state.db",
            config_signature_verified=True,
        )
    except (ConfigValidationError, AttributeError) as exc:
        return str(exc)
    return ""


@pytest.mark.parametrize(
    ("broker_url", "remote"),
    [("tcp://localhost\x1f", True), ("tcp://localhost\xa0", False)],
)
def test_production_posture_trims_the_broker_url_by_white_space(
    broker_url: str, remote: bool
) -> None:
    assert (
        "gateway TLS for non-loopback brokers" in _posture_error(broker_url=broker_url)
    ) is remote


@pytest.mark.parametrize(
    ("host", "remote"), [("127.0.0.1\x1f", True), ("\u3000127.0.0.1", False)]
)
def test_production_posture_trims_the_webhook_host_by_white_space(
    host: str, remote: bool
) -> None:
    assert ("allowed_source_cidrs" in _posture_error(webhook_host=host)) is remote


@pytest.mark.parametrize(
    ("broker_url", "remote"),
    [("tcp://localhost\x1f", True), ("tcp://localhost\xa0", False)],
)
def test_gateway_network_warning_trims_the_broker_url_by_white_space(
    broker_url: str, remote: bool, caplog: pytest.LogCaptureFixture
) -> None:
    from types import SimpleNamespace

    from ori.config._gateway import warn_gateway_network_posture

    gateway = SimpleNamespace(
        enabled=True,
        broker_url=broker_url,
        auth={"enabled": True},
        encryption={"enabled": True},
        tls={},
        broker_posture={},
    )
    with caplog.at_level("WARNING"):
        warn_gateway_network_posture(gateway)  # type: ignore[arg-type]
    assert bool(caplog.records) is remote


@pytest.mark.parametrize(
    ("endpoint", "remote"),
    [("http://localhost\x1f", True), ("http://localhost\x85", False)],
)
def test_telemetry_export_trims_the_endpoint_by_white_space(
    endpoint: str, remote: bool
) -> None:
    from ori.config import ConfigValidationError
    from ori.config._telemetry_export import parse_telemetry_export

    data = {"enabled": True, "endpoint": endpoint, "api_key_env": "ORI_API_KEY"}
    if remote:
        with pytest.raises(ConfigValidationError, match="must use https://"):
            parse_telemetry_export(data)
    else:
        parse_telemetry_export(data)


@pytest.mark.parametrize(
    ("host", "remote"), [("127.0.0.1\x1f", True), ("127.0.0.1\u2029", False)]
)
def test_sms_webhook_warning_trims_the_host_by_white_space(
    host: str, remote: bool, caplog: pytest.LogCaptureFixture
) -> None:
    from types import SimpleNamespace

    from ori.runtime._remote_command_wiring import warn_sms_webhook_security_posture

    config = SimpleNamespace(
        actions=SimpleNamespace(
            sms={"incoming_webhook": {"enabled": True, "host": host}}
        )
    )
    with caplog.at_level("WARNING"):
        warn_sms_webhook_security_posture(config)  # type: ignore[arg-type]
    assert ("SMS_WEBHOOK" in caplog.text) is remote


@pytest.mark.parametrize(
    ("url", "loopback"), [("localhost\x1f", False), ("localhost\xa0", True)]
)
def test_the_cli_posture_trims_by_white_space(url: str, loopback: bool) -> None:
    from types import SimpleNamespace

    from ori.cli_bridge import _gateway_posture, _telemetry_export_posture

    config = SimpleNamespace(
        gateway=SimpleNamespace(
            enabled=True,
            broker_url=f"mqtt://{url}",
            auth={},
            encryption={},
            tls={},
        ),
        telemetry_export=SimpleNamespace(
            enabled=True,
            endpoint=f"http://{url}",
            api_key_env="",
            flush_interval_s=30.0,
            batch_size=50,
            timeout_ms=3000,
            max_queue_size=1000,
        ),
    )
    assert _gateway_posture(config)["broker_is_loopback"] is loopback  # type: ignore[arg-type]
    assert (
        _telemetry_export_posture(config)["endpoint_is_loopback_http"] is loopback  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    ("broker_url", "remote"),
    [
        ("tcp://localhost\x1f", True),
        ("\u3000tcp://localhost:1883", False),
        ("tcp://localhost\xa0", False),
    ],
)
def test_the_runtime_gateway_warning_trims_the_broker_url_by_white_space(
    broker_url: str, remote: bool, caplog: pytest.LogCaptureFixture
) -> None:
    from types import SimpleNamespace

    from ori.runtime._gateway_wiring import warn_gateway_security_posture

    config = SimpleNamespace(
        gateway=SimpleNamespace(
            enabled=True,
            broker_url=broker_url,
            auth={"enabled": True},
            tls={},
            encryption={"enabled": True},
            broker_posture={},
        )
    )
    with caplog.at_level("WARNING"):
        warn_gateway_security_posture(config)  # type: ignore[arg-type]
    assert (
        "broker is not loopback" in caplog.text or "TLS is not" in caplog.text
    ) is remote
