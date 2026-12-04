# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A malformed URL in configuration is refused under the name of its key.

`urllib.parse` raises `ValueError` for a malformed bracketed host; each
URL-valued input turns that into a refusal naming the input, never echoing a
value that may carry a password.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ori.config import Config, ConfigValidationError

MALFORMED = ["http://[::1", "http://[::1]x", "http://[::1]\x1c"]
#: urllib quotes the whole netloc, userinfo included, in this refusal.
NFKC_SECRET = "http://u:hunter2@host\uff0fx"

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


def _load(tmp_path: Path, extra: str, actions: str = "") -> str:
    path = tmp_path / "ori.yaml"
    document = _BASE + extra + "actions:\n  primary_alert_channel: sms\n" + actions
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ConfigValidationError) as excinfo:
        Config.load(str(path))
    return str(excinfo.value)


@pytest.mark.parametrize("url", [*MALFORMED, NFKC_SECRET])
def test_a_malformed_telemetry_endpoint_names_its_key(tmp_path: Path, url: str) -> None:
    message = _load(
        tmp_path,
        "telemetry_export:\n"
        "  enabled: true\n"
        f"  endpoint: {url!r}\n"
        "  api_key_env: ORI_KEY\n",
    )
    assert "telemetry_export.endpoint is not a valid URL" in message
    assert "hunter2" not in message


@pytest.mark.parametrize("host", ["[::1", "[::1]x", "[::1]\x1c", "host\uff0fx"])
def test_a_malformed_broker_url_names_its_key_and_not_its_password(
    tmp_path: Path, host: str
) -> None:
    message = _load(
        tmp_path,
        f"gateway:\n  enabled: true\n  broker_url: {f'mqtt://u:hunter2@{host}'!r}\n",
    )
    assert "gateway.broker_url is not a valid URL" in message
    assert "hunter2" not in message


@pytest.mark.parametrize(
    "url", ["coap://[::1", "coap://[::1]x", "coap://u:hunter2@host\uff0fx"]
)
def test_a_malformed_coap_sensor_uri_names_the_sensor(tmp_path: Path, url: str) -> None:
    message = _load(
        tmp_path,
        "sensors:\n"
        "  - id: coap-temp-01\n"
        "    type: temperature\n"
        "    protocol: coap\n"
        "    poll_interval_ms: 1000\n"
        f"    uri: {url!r}\n"
        "    method: GET\n"
        "    json_path: metrics.temp_c\n",
        '  coap:\n    enabled: false\n    allowed_hosts: ["192.168.1.70"]\n',
    )
    assert "id='coap-temp-01'" in message
    assert "uri is not a valid URL" in message
    assert "hunter2" not in message


def test_a_malformed_installer_source_is_refused_not_raised(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from ori.config.installer import main

    for source in ("http://[::1", "https://u:hunter2@host\uff0fx/a"):
        rc = main(
            ["--source", source, "--destination", str(tmp_path / "o.yaml"), "--json"]
        )
        assert rc == 2
        out = capsys.readouterr().out
        assert "source is not a valid URL" in out
        assert "hunter2" not in out


@pytest.mark.parametrize(
    "uri", ["coap://[::1", "coap://[::1]x", "coap://u:hunter2@host\uff0fx"]
)
def test_a_malformed_coap_command_uri_is_refused_at_load(
    tmp_path: Path, uri: str
) -> None:
    message = _load(
        tmp_path,
        "",
        "  coap:\n"
        "    enabled: true\n"
        '    allowed_hosts: ["192.168.1.70"]\n'
        "    commands:\n"
        "      open_valve:\n"
        f"        uri: {uri!r}\n",
    )
    assert "actions.coap.commands.open_valve.uri is not a valid URL" in message
    assert "hunter2" not in message


@pytest.mark.asyncio
async def test_the_coap_action_refuses_a_malformed_uri_rather_than_raising(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from unittest.mock import patch

    from ori.actions.coap import CoAPAction

    action = CoAPAction(
        {
            "enabled": True,
            "allowed_hosts": ["192.168.1.70"],
            "commands": {
                "open_valve": {"uri": "coap://u:hunter2@[::1", "method": "POST"}
            },
        }
    )
    with (
        patch("ori.actions.coap._AIOCOAP_AVAILABLE", True),
        patch("ori.actions.coap._aiocoap", object()),
    ):
        assert await action.execute_command("open_valve") is False
    assert "uri is not a valid URL" in caplog.text
    assert "hunter2" not in caplog.text


def test_the_coap_allowlist_check_refuses_a_malformed_uri_on_its_own() -> None:
    """Reached directly: at load the adapter's own check refuses it first."""
    from types import SimpleNamespace

    from ori.config._sensors import validate_coap_sensor_allowlist

    sensor = SimpleNamespace(
        id="coap-temp-01", protocol="coap", metadata={"uri": "coap://[::1"}
    )
    with pytest.raises(ConfigValidationError, match="coap uri is not a valid URL"):
        validate_coap_sensor_allowlist(
            [sensor],  # type: ignore[list-item]
            {"allowed_hosts": ["192.168.1.70"]},
        )


@pytest.mark.parametrize("url", ["https://[::1", "https://u:hunter2@host\uff0fx"])
def test_a_malformed_device_policy_url_is_refused_at_load(
    tmp_path: Path, url: str
) -> None:
    message = _load(
        tmp_path,
        "device_policy:\n"
        "  enabled: true\n"
        f"  url: {url!r}\n"
        "  auth_token: t\n"
        "  public_key_b64: k\n",
    )
    assert "device_policy.url is not a valid URL" in message
    assert "hunter2" not in message


@pytest.mark.parametrize(
    ("section", "key"),
    [
        (
            "telemetry_export:\n  enabled: false\n  endpoint: {url!r}\n",
            "telemetry_export.endpoint",
        ),
        ("device_policy:\n  enabled: false\n  url: {url!r}\n", "device_policy.url"),
    ],
)
def test_the_cli_names_a_malformed_url_in_a_disabled_section(
    tmp_path: Path, section: str, key: str, capfd: pytest.CaptureFixture[str]
) -> None:
    """Load leaves a disabled section's URL unparsed; the posture report does not."""
    import json

    from ori.cli_bridge import main

    path = tmp_path / "ori.yaml"
    url = "http://u:hunter2@[::1"
    path.write_text(
        _BASE + section.format(url=url) + "actions:\n  primary_alert_channel: sms\n",
        encoding="utf-8",
    )
    rc = main(["config", "show", "--path", str(path)])
    out = capfd.readouterr().out
    assert rc == 2
    assert f"{key} is not a valid URL" in json.loads(out)["error"]["detail"]
    assert "hunter2" not in out


@pytest.mark.parametrize(
    ("broker_url", "credentials"),
    [("mqtt://u:hunter2@[::1", False), ("mqtt://u:p@[::1]:1883", True)],
)
def test_the_health_snapshot_survives_a_disabled_gateway_malformed_broker_url(
    broker_url: str, credentials: bool
) -> None:
    """Load does not parse a disabled gateway's URL; the snapshot must not raise."""
    from types import SimpleNamespace

    from ori.runtime._health import HealthSnapshot

    holder = SimpleNamespace(
        _config=SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=False, broker_url=broker_url, broker_posture={}
            )
        )
    )
    posture = HealthSnapshot._gateway_broker_posture_health(holder)  # type: ignore[arg-type]
    assert posture["credentials_configured"] is credentials
    assert "hunter2" not in repr(posture)


def test_an_invalid_broker_port_is_refused_without_echoing_it(tmp_path: Path) -> None:
    """With no `@`, urllib reads `user:pw` as host and port."""
    message = _load(
        tmp_path, "gateway:\n  enabled: true\n  broker_url: 'mqtt://user:hunter2'\n"
    )
    assert "gateway.broker_url has an invalid port" in message
    assert "hunter2" not in message
