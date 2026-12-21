# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A configured URL's userinfo is never handed to a library, so nothing can repeat it.

The HTTP sensor sends it as Basic auth, apart from the URL. Every other
URL-valued key refuses it, naming where its credentials belong. A refusal
that withholds a parser's message does not chain it either: startup prints
the chain.
"""

from __future__ import annotations

import asyncio
import base64
import http.server
import json
import logging
import threading
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from ori.config import Config, ConfigValidationError
from ori.hal.base import AdapterConnectionError, AdapterReadError
from ori.policy.device_policy_v4 import Recipient
from ori.utils.net_utils import split_userinfo

SECRET = "hunter2"

#: Passwords a library re-encodes or splits on: none may survive anywhere.
PASSWORDS = [
    "hunter2",
    "hunter2;=x",
    "p:hunter2",
    "hunter2\u00e4",
    "hun%40ter2",
    "hunter2 x",
]

_RECIPIENT = Recipient(site_id="site-1", device_id="dev-1")


# "http://u:hunter2@h/x" as YAML !!binary, which decodes to bytes.
_BINARY = "!!binary aHR0cDovL3U6aHVudGVyMkBoL3g="


def _everything(exc: BaseException) -> str:
    """Every message the interpreter prints for *exc*'s chain, frames aside."""
    lines: list[str] = []
    current: BaseException | None = exc
    while current is not None:
        lines += traceback.format_exception_only(current)
        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__
    return "".join(lines)


def _secret_free(text: str) -> bool:
    return "hunter2" not in text and "hun%40ter2" not in text and "hun@ter2" not in text


@pytest.mark.parametrize(
    ("url", "bare", "userinfo"),
    [
        ("http://u:hunter2@h/x", "http://h/x", "u:hunter2"),
        ("http://tok@h/", "http://h/", "tok"),
        ("//u:hunter2@h/x", "//h/x", "u:hunter2"),
        ("opc.tcp:\t//u:hunter2@h:4840", "opc.tcp://h:4840", "u:hunter2"),
        ("http://u:p@ss@h/x", "http://h/x", "u:p@ss"),
        ("http://h/a@b", "http://h/a@b", None),
        (
            "http://u:example@example.local/example",
            "http://example.local/example",
            "u:example",
        ),
    ],
)
def test_split_userinfo_splits_where_urllib_does(
    url: str, bare: str, userinfo: str | None
) -> None:
    assert split_userinfo(url) == (bare, userinfo)


def test_split_userinfo_refuses_what_urllib_refuses() -> None:
    with pytest.raises(ValueError):
        split_userinfo("http://u:hunter2@[::1")


# --- the HTTP sensor: real httpx, a real local server, every logger ----------


class _Handler(http.server.BaseHTTPRequestHandler):
    status = 500
    seen: list[str | None] = []

    def do_GET(self) -> None:  # noqa: N802
        type(self).seen.append(self.headers.get("Authorization"))
        body = json.dumps({"t": 1.5}).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None


@pytest.fixture
def server() -> Iterator[int]:
    _Handler.seen = []
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def _http_config(url: str) -> dict[str, Any]:
    return {
        "sensor_id": "s1",
        "sensor_type": "temperature",
        "url": url,
        "json_path": "t",
        "poll_interval_ms": 1000,
        "timeout_s": 2.0,
    }


async def _idle(*_args: object, **_kwargs: object) -> None:
    await asyncio.sleep(60)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "userinfo",
    [f"tok:{password}" for password in PASSWORDS]
    + ["hunter2tok", "hunter2tok:", "hun%40ter2:x", "u:pa%5Bss%5D"],
)
async def test_http_sensor_sends_basic_auth_and_logs_no_userinfo(
    server: int, userinfo: str, caplog: pytest.LogCaptureFixture
) -> None:
    from urllib.parse import unquote

    from ori.hal.http_adapter import HttpAdapter

    url = f"http://{userinfo}@127.0.0.1:{server}/m"
    adapter = HttpAdapter()
    caplog.set_level(logging.DEBUG)
    with patch.object(HttpAdapter, "_poll_loop", new=_idle):
        await adapter.connect(_http_config(url))
        _Handler.status = 500
        with pytest.raises(AdapterReadError) as failed:
            await adapter._poll_once()
        _Handler.status = 200
        await adapter._poll_once()
        reading = await adapter.read("s1")
        with pytest.raises(AdapterConnectionError, match="already connected") as again:
            await adapter.connect(_http_config(url))
        await adapter.close()

    username, _, password = userinfo.partition(":")
    pair = f"{unquote(username)}:{unquote(password)}"
    expected = "Basic " + base64.b64encode(pair.encode()).decode("ascii")
    assert _Handler.seen == [expected, expected]
    assert "HTTP Request: GET" in caplog.text  # httpx's own record was captured
    assert f"127.0.0.1:{server}/m" in str(failed.value)
    for text in (caplog.text, _everything(failed.value), _everything(again.value)):
        assert _secret_free(text)
    assert reading.metadata["url"] == f"http://127.0.0.1:{server}/m"


@pytest.mark.asyncio
async def test_http_sensor_without_userinfo_sends_no_auth(server: int) -> None:
    from ori.hal.http_adapter import HttpAdapter

    adapter = HttpAdapter()
    with patch.object(HttpAdapter, "_poll_loop", new=_idle):
        await adapter.connect(_http_config(f"http://127.0.0.1:{server}/m"))
        _Handler.status = 200
        await adapter._poll_once()
        await adapter.close()
    assert _Handler.seen == [None]


@pytest.mark.parametrize(
    "url", ["http://u:hunter2[x@h/x", "http://u:hunter2\uff20x@h/x"]
)
def test_http_sensor_refuses_a_credential_urllib_refuses_with_a_remedy(
    url: str,
) -> None:
    from ori.hal.http_adapter import refuse_unusable_config

    with pytest.raises(AdapterConnectionError, match="percent-encode any") as excinfo:
        refuse_unusable_config(_http_config(url))
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.parametrize("output", [["--json"], []])
@pytest.mark.parametrize(
    "sensor",
    [
        (
            "type: usb_voltage\n    protocol: usb_serial\n"
            "    device_path: socket://u:hunter2@127.0.0.1:7000"
        ),
        "type: usb_voltage\n    protocol: usb_serial\n    device_path: " + _BINARY,
        (
            "type: usb_voltage\n    protocol: usb_serial\n"
            "    device_path: ['socket://u:hunter2@h:1']"
        ),
        (
            "type: usb_voltage\n    protocol: usb_serial\n"
            "    device_path: {k: 'socket://u:hunter2@h:1'}"
        ),
        "type: growatt_power\n    protocol: growatt\n    host: u:hunter2@h",
        "type: victron_power\n    protocol: victron\n    broker_host: u:hunter2@h",
    ],
)
def test_doctor_shows_no_endpoint_from_a_refused_document(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sensor: str, output: list[str]
) -> None:
    from ori import phone_doctor

    path = tmp_path / "ori.yaml"
    path.write_text(f"sensors:\n  - id: s\n    {sensor}\n", encoding="utf-8")
    assert phone_doctor.main(["--config", str(path), *output]) == 1
    printed = capsys.readouterr().out
    assert "not shown from a refused document" in printed
    assert _secret_free(printed)


def test_http_sensor_refuses_a_malformed_url_without_echoing_it() -> None:
    from ori.hal.http_adapter import refuse_unusable_config

    with pytest.raises(AdapterConnectionError, match="not a valid URL") as excinfo:
        refuse_unusable_config(_http_config("http://u:hunter2@[::1"))
    assert _secret_free(_everything(excinfo.value))


# --- keys whose credentials belong elsewhere refuse userinfo -----------------

_BASE = """\
device:
  id: dev-01
  name: Test
  location: Lagos
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
"""


def _refusal(tmp_path: Path, extra: str, actions: str = "") -> ConfigValidationError:
    path = tmp_path / "ori.yaml"
    path.write_text(
        _BASE + extra + "actions:\n  primary_alert_channel: sms\n" + actions,
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError) as excinfo:
        Config.load(str(path))
    return excinfo.value


@pytest.mark.parametrize("userinfo", ["u:hunter2", "hunter2", "u:p:hunter2"])
@pytest.mark.parametrize(
    ("template", "refusal"),
    [
        (
            "telemetry_export:\n  enabled: true\n"
            "  endpoint: 'https://{ui}@api.example.test/t'\n  api_key_env: K\n",
            "telemetry_export.endpoint must not carry a username or password; "
            "the device authenticates with api_key_env",
        ),
        (
            "device_policy:\n  enabled: true\n  url: 'https://{ui}@p.example/x'\n"
            "  auth_token: t\n  public_key_b64: k\n",
            "device_policy.url must not carry a username or password; "
            "set device_policy.auth_token",
        ),
        (
            "sensors:\n  - id: plc-01\n    type: temperature\n    protocol: opcua\n"
            "    poll_interval_ms: 1000\n    url: 'opc.tcp://{ui}@192.168.1.100:4840'\n"
            "    node_id: ns=2;i=1\n",
            "OpcUaAdapter: url must not carry a username or password",
        ),
    ],
)
def test_keys_with_their_own_credentials_refuse_userinfo(
    tmp_path: Path, template: str, refusal: str, userinfo: str
) -> None:
    refused = _refusal(tmp_path, template.format(ui=userinfo))
    assert refusal in str(refused)
    assert _secret_free(_everything(refused))


@pytest.mark.parametrize("userinfo", ["u:hunter2", "hunter2"])
def test_coap_uris_refuse_userinfo_at_load(tmp_path: Path, userinfo: str) -> None:
    allow = '  coap:\n    enabled: true\n    allowed_hosts: ["192.168.1.70"]\n'
    sensor = _refusal(
        tmp_path,
        "sensors:\n  - id: coap-01\n    type: temperature\n    protocol: coap\n"
        f"    poll_interval_ms: 1000\n    uri: 'coap://{userinfo}@192.168.1.70/t'\n"
        "    method: GET\n    json_path: t\n",
        allow,
    )
    command = _refusal(
        tmp_path,
        "",
        allow
        + "    commands:\n      open_valve:\n"
        + f"        uri: 'coap://{userinfo}@192.168.1.70/v'\n",
    )
    assert "must not carry a username or password" in str(sensor)
    assert (
        "actions.coap.commands.open_valve.uri must not carry a username or password"
        in str(command)
    )
    for refused in (sensor, command):
        assert _secret_free(_everything(refused))


@pytest.mark.parametrize("userinfo", ["u:hunter2", "hunter2"])
def test_each_coap_sensor_check_refuses_userinfo_on_its_own(userinfo: str) -> None:
    """At load both run, and whichever runs first hides the other."""
    from types import SimpleNamespace

    from ori.config._sensors import validate_coap_sensor_allowlist
    from ori.hal.coap_adapter import refuse_unusable_config

    uri = f"coap://{userinfo}@192.168.1.70/t"
    with pytest.raises(AdapterConnectionError, match="must not carry") as adapter:
        refuse_unusable_config(
            {
                "sensor_type": "t",
                "uri": uri,
                "json_path": "t",
                "allowed_hosts": ["192.168.1.70"],
            }
        )
    sensor = SimpleNamespace(id="coap-01", protocol="coap", metadata={"uri": uri})
    with pytest.raises(ConfigValidationError, match="must not carry") as allowlist:
        validate_coap_sensor_allowlist(
            [sensor],  # type: ignore[list-item]
            {"allowed_hosts": ["192.168.1.70"]},
        )
    for refused in (adapter.value, allowlist.value):
        assert _secret_free(_everything(refused))


def test_opcua_url_with_userinfo_never_reaches_asyncua() -> None:
    from ori.hal.opcua_adapter import OpcUaAdapter

    built: list[object] = []
    config = {
        "sensor_id": "p1",
        "sensor_type": "t",
        "url": "opc.tcp:\t//TOKEN:hunter2@localhost:4840",
        "node_id": "ns=2;i=1",
    }
    with (
        patch("ori.hal.opcua_adapter._ASYNCUA_AVAILABLE", True),
        patch("ori.hal.opcua_adapter._AsyncUaClient", lambda *a, **k: built.append(a)),
        pytest.raises(AdapterConnectionError, match="must not carry") as excinfo,
    ):
        asyncio.run(OpcUaAdapter().connect(config))
    assert built == []
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.asyncio
async def test_coap_action_refuses_userinfo_before_sending(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from ori.actions.coap import CoAPAction

    action = CoAPAction(
        {
            "enabled": True,
            "allowed_hosts": ["192.168.1.70"],
            "commands": {
                "open_valve": {
                    "uri": "coap://u:hunter2@192.168.1.70/v",
                    "method": "POST",
                }
            },
        }
    )
    caplog.set_level(logging.DEBUG)
    with (
        patch("ori.actions.coap._AIOCOAP_AVAILABLE", True),
        patch("ori.actions.coap._aiocoap", object()),
    ):
        assert await action.execute_command("open_valve") is False
    assert "must not carry a username or password" in caplog.text
    assert _secret_free(caplog.text)


def test_coap_action_names_a_wrong_scheme_not_the_uri(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from ori.actions.coap import CoAPAction

    action = CoAPAction({"enabled": True, "allowed_hosts": ["h"], "commands": {}})
    caplog.set_level(logging.DEBUG)
    assert action._validate_target(uri="http://h/hunter2", method="POST") is False
    assert "got 'http'" in caplog.text
    assert _secret_free(caplog.text)


@pytest.mark.asyncio
@pytest.mark.parametrize("by_reference", [False, True])
async def test_policy_fetch_refuses_userinfo_itself(by_reference: bool) -> None:
    """A reference supplies its URL apart from configuration loading."""
    from ori.policy import remote_fetch

    config = {
        "enabled": True,
        "url": "https://u:hunter2@p.example/x",
        "auth_token": "t",
        "public_key_b64": "k",
    }
    with pytest.raises(remote_fetch.RemotePolicyFetchError) as excinfo:
        if by_reference:
            await remote_fetch.fetch_remote_device_policy_bundle_by_reference(
                {**config, "url": "https://p.example/x"},
                url="https://u:hunter2@p.example/x",
                expected_sha256="0" * 64,
                recipient=_RECIPIENT,
                floor=None,
            )
        else:
            await remote_fetch.fetch_remote_device_policy_bundle(
                config, recipient=_RECIPIENT, floor=None
            )
    assert excinfo.value.code == "invalid_config"
    assert "must not carry a username or password" in str(excinfo.value)
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.parametrize("password", ["hunter2", "p:hunter2", "hun%40ter2"])
def test_installer_refuses_a_source_with_userinfo(
    tmp_path: Path, password: str, capsys: pytest.CaptureFixture[str]
) -> None:
    from ori.config.installer import main

    source = f"https://u:{password}@example.invalid/c.yaml"
    rc = main(["--source", source, "--destination", str(tmp_path / "o"), "--json"])
    out = capsys.readouterr().out
    assert rc == 2
    assert "must not carry a username or password" in out
    assert _secret_free(out)


# --- refusals that withhold a message do not chain it ------------------------


@pytest.mark.parametrize(
    "document",
    [
        "telemetry_export:\n  enabled: true\n  endpoint: !unknown https://u:hunter2@h/x\n",
        "telemetry_export:\n  endpoint: 'https://u:hunter2@h/x\n",
        "telemetry_export:\n  endpoint: https://u:hunter2@h/x\n    bad: indent\n",
        'telemetry_export:\n  endpoint: "https://u:hunter2\\q@h/x"\n',
        "telemetry_export:\n  endpoint: https://u:hunter2@h/x\n  endpoint: again\n",
        "telemetry_export:\n  endpoint: !!timestamp 2026-13-45 hunter2\n",
    ],
)
def test_a_yaml_refusal_names_position_not_text(tmp_path: Path, document: str) -> None:
    from ori.config.installer import ConfigInstallError, install_signed_config

    path = tmp_path / "ori.yaml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ConfigValidationError) as loaded:
        Config.load(str(path))
    with pytest.raises(ConfigInstallError) as installed:
        install_signed_config(source=str(path), destination=str(tmp_path / "out"))
    for refused in (loaded.value, installed.value):
        assert "line " in str(refused)
        assert _secret_free(_everything(refused))


def test_config_load_catch_all_neither_echoes_nor_chains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ori.yaml"
    path.write_text("device: {id: d}\n", encoding="utf-8")

    def _explode(_cls: object, _path: str, _decided: object) -> None:
        raise ValueError("cannot read value 'mqtt://u:hunter2@h'")

    monkeypatch.setattr(Config, "_interpret", classmethod(_explode))
    with pytest.raises(ConfigValidationError) as excinfo:
        Config.load(str(path))
    assert str(excinfo.value).endswith("could not be interpreted: ValueError")
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.parametrize(
    ("section", "refusal"),
    [
        (
            "telemetry_export:\n  enabled: true\n"
            "  endpoint: 'http://u:hunter2@host\uff0fx'\n  api_key_env: K\n",
            "telemetry_export.endpoint is not a valid URL",
        ),
        (
            "gateway:\n  enabled: true\n  broker_url: 'mqtt://user:hunter2'\n",
            "gateway.broker_url has an invalid port",
        ),
    ],
)
def test_a_malformed_url_refusal_does_not_chain_the_parser_error(
    tmp_path: Path, section: str, refusal: str
) -> None:
    refused = _refusal(tmp_path, section)
    assert refusal in str(refused)
    assert _secret_free(_everything(refused))


@pytest.mark.parametrize("url", ["mqtt://u:hunter2@host\uff0fx", "mqtt://user:hunter2"])
def test_broker_endpoint_refusals_do_not_chain(url: str) -> None:
    from ori.gateway.mqtt_security import parse_gateway_broker_endpoint

    with pytest.raises(ValueError, match="valid URL|invalid port") as excinfo:
        parse_gateway_broker_endpoint(url)
    assert _secret_free(_everything(excinfo.value))


def test_malformed_source_and_coap_uri_refusals_do_not_chain() -> None:
    from ori.config.installer import ConfigInstallError, install_signed_config
    from ori.hal.coap_adapter import refuse_unusable_config

    with pytest.raises(ConfigInstallError, match="not a valid URL") as source:
        install_signed_config(source="https://u:hunter2@host\uff0fx/a", destination="x")
    with pytest.raises(AdapterConnectionError, match="not a valid URL") as coap:
        refuse_unusable_config(
            {
                "sensor_type": "t",
                "uri": "coap://u:hunter2@host\uff0fx",
                "json_path": "t",
            }
        )
    for refused in (source.value, coap.value):
        assert _secret_free(_everything(refused))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url", ["https://u:hunter2@host\uff0fx/p", "https://u:hunter2@ho st/p"]
)
async def test_malformed_policy_url_refusals_do_not_chain(url: str) -> None:
    from ori.policy.remote_fetch import (
        RemotePolicyFetchError,
        fetch_remote_device_policy_bundle,
    )

    config = {"enabled": True, "url": url, "auth_token": "t", "public_key_b64": "k"}
    with pytest.raises(
        RemotePolicyFetchError, match="not a valid URL|must not carry"
    ) as excinfo:
        await fetch_remote_device_policy_bundle(
            config, recipient=_RECIPIENT, floor=None
        )
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.parametrize(
    "document",
    [
        # A value of the wrong type, rendered by the sensor schema.
        (
            "sensors:\n  - id: s\n    type: temperature\n    protocol: http\n"
            "    url: ['http://u:hunter2@h/x']\n    json_path: t\n"
        ),
        (
            "sensors:\n  - id: s\n    type: temperature\n    protocol: http\n"
            "    url: http://h/x\n    json_path: t\n    poll_interval_ms: http://u:hunter2@h\n"
        ),
        (
            "sensors:\n  - id: s\n    type: temperature\n    protocol: http\n"
            "    url: http://h/x\n    json_path: t\n    poll_interval_ms: 'http://u:hunter2@[::1'\n"
        ),
        # Device paths, which a refusal used to quote.
        (
            "sensors:\n  - id: s\n    type: voltage\n    protocol: serial\n"
            "    port: socket://u:hunter2@h:1\n"
        ),
        (
            "sensors:\n  - id: s\n    type: voltage\n    protocol: usb_serial\n"
            "    device_path: u:hunter2@h\n"
        ),
    ],
)
def test_a_refused_value_is_not_quoted_with_its_userinfo(
    tmp_path: Path, document: str
) -> None:
    refused = _refusal(tmp_path, document)
    assert str(refused).startswith("sensors[0] (id='s'")
    assert _secret_free(_everything(refused))


@pytest.mark.parametrize(
    "url",
    [_BINARY, f"[{_BINARY}]", "{k: " + _BINARY + "}"],
)
def test_a_binary_value_under_a_url_key_is_shown_by_length(
    tmp_path: Path, url: str
) -> None:
    refused = _refusal(
        tmp_path,
        "sensors:\n  - id: s\n    type: temperature\n    protocol: http\n"
        f"    json_path: t\n    url: {url}\n",
    )
    assert str(refused).startswith("sensors[0] (id='s', protocol='http').url")
    assert "<20 bytes>" in str(refused)
    assert _secret_free(_everything(refused))


@pytest.mark.parametrize(
    "path", ["socket://u:hunter2@127.0.0.1:7000", "rfc2217://hunter2@h:1"]
)
def test_a_usb_serial_url_with_userinfo_is_refused_at_load(
    tmp_path: Path, path: str
) -> None:
    refused = _refusal(
        tmp_path,
        "sensors:\n  - id: s\n    type: usb_voltage\n    protocol: usb_serial\n"
        f"    device_path: {path}\n",
    )
    assert "must not contain '@'" in str(refused)
    assert _secret_free(_everything(refused))


@pytest.mark.asyncio
async def test_a_usb_serial_url_with_userinfo_never_reaches_pyserial() -> None:
    from ori.hal import usb_serial_adapter

    opened = MagicMock()
    adapter = usb_serial_adapter.UsbSerialAdapter()
    with (
        patch.object(usb_serial_adapter, "_PYSERIAL_AVAILABLE", True),
        patch.object(usb_serial_adapter, "_serial_module", opened),
        pytest.raises(AdapterConnectionError, match="must not contain '@'") as excinfo,
    ):
        await adapter.connect(
            {
                "sensor_id": "s",
                "sensor_type": "usb_voltage",
                "device_path": "socket://u:hunter2@127.0.0.1:7000",
            }
        )
    assert not opened.serial_for_url.called and not opened.Serial.called
    assert _secret_free(_everything(excinfo.value))


def test_a_non_string_field_names_its_type_not_its_value(tmp_path: Path) -> None:
    path = tmp_path / "ori.yaml"
    path.write_text(
        _BASE.replace("name: Test", "name: ['http://u:hunter2@h/x']")
        + "actions:\n  primary_alert_channel: sms\n",
        encoding="utf-8",
    )
    with pytest.raises(
        ConfigValidationError, match="device.name must be a string, got list"
    ):
        Config.load(str(path))
    with pytest.raises(ConfigValidationError) as excinfo:
        Config.load(str(path))
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.parametrize(
    "document",
    [
        "a: &anchor_hunter2 1\nb: *anchor_hunter2\n",
        "'http://u:hunter2@h': 1\n'http://u:hunter2@h': 2\n",
    ],
)
def test_document_limits_and_duplicates_quote_no_secret(
    tmp_path: Path, document: str
) -> None:
    path = tmp_path / "ori.yaml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ConfigValidationError) as excinfo:
        Config.load(str(path))
    assert "aliases are not permitted" in str(excinfo.value) or "duplicate" in str(
        excinfo.value
    )
    assert _secret_free(_everything(excinfo.value))


@pytest.mark.asyncio
@pytest.mark.parametrize("prefix", ["@", ":@"])
async def test_an_empty_userinfo_sends_no_auth(server: int, prefix: str) -> None:
    """httpx reads `http://@h/` as carrying no credentials, and so does the sensor."""
    from ori.hal.http_adapter import HttpAdapter

    adapter = HttpAdapter()
    with patch.object(HttpAdapter, "_poll_loop", new=_idle):
        await adapter.connect(_http_config(f"http://{prefix}127.0.0.1:{server}/m"))
        _Handler.status = 200
        await adapter._poll_once()
        await adapter.close()
    assert _Handler.seen == [None]
