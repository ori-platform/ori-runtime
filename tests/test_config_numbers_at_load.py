# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Numbers a runtime reader casts are checked at load, the way it casts them.

A value that loads must not fail where the runtime reads it: the CoAP action
is built at start whether or not CoAP is on, and the SMS webhook binds its
port when it starts.
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

from ori.actions.coap import CoAPAction
from ori.config import Config, ConfigValidationError

_BASE: dict[str, Any] = {
    "device": {
        "id": "bench-01",
        "name": "Bench",
        "location": "Lagos",
        "timezone": "UTC",
    },
    "sensors": [],
    "skills": [],
    "reasoning": {"default_tier": "rule"},
    "gateway": {"enabled": False, "broker_url": "mqtt://localhost"},
    "actions": {"primary_alert_channel": "sms", "operator_contact": "+2348000000000"},
}

_COAP_VALUES = [
    "abc",
    None,
    [1],
    {},
    "",
    "1.5",
    1.5,
    "3",
    3,
    float("inf"),
    float("nan"),
    True,
    False,
    10**400,
    "nan",
    "inf",
    "1e400",
]


def _load(tmp_path: Path, actions: dict[str, Any]) -> Config:
    doc = {**_BASE, "actions": {**_BASE["actions"], **actions}}
    path = tmp_path / "ori.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    return Config.load(str(path))


@pytest.mark.parametrize("value", _COAP_VALUES)
@pytest.mark.parametrize("enabled", [False, True])
def test_a_coap_timeout_loads_only_if_the_action_can_be_built_with_it(
    tmp_path: Path, value: Any, enabled: bool
) -> None:
    coap: dict[str, Any] = {"timeout_s": value}
    if enabled:
        coap.update(enabled=True, commands={}, allowed_hosts=["127.0.0.1"])
    try:
        CoAPAction(config=coap)
    except (TypeError, ValueError, OverflowError):
        with pytest.raises(ConfigValidationError, match="actions.coap.timeout_s"):
            _load(tmp_path, {"coap": coap})
        return
    CoAPAction(config=_load(tmp_path, {"coap": coap}).actions.coap)


@pytest.mark.parametrize(
    "value", [v for v in _COAP_VALUES if v != 3] + [-1, 11, 100_000, 1.0, 0.0, "0"]
)
@pytest.mark.parametrize("enabled", [False, True])
def test_a_malformed_or_unbounded_coap_retry_count_is_refused(
    tmp_path: Path, value: object, enabled: bool
) -> None:
    coap: dict[str, Any] = {"retries": value}
    if enabled:
        coap.update(enabled=True, commands={}, allowed_hosts=["127.0.0.1"])
    with pytest.raises(ConfigValidationError, match="retries must be an integer from"):
        _load(tmp_path, {"coap": coap})


@pytest.mark.parametrize("value", [0, 1, 10])
def test_a_coap_retry_count_in_bounds_loads_unchanged(
    tmp_path: Path, value: int
) -> None:
    assert _load(tmp_path, {"coap": {"retries": value}}).actions.coap == {
        "timeout_s": 2.0,
        "retries": value,
    }


@pytest.mark.parametrize("hosts", [5, True, 1.5, "abc", ["127.0.0.1"], {}, None, 0])
def test_coap_hosts_load_only_if_the_action_can_be_built_with_them(
    tmp_path: Path, hosts: Any
) -> None:
    coap = {"allowed_hosts": hosts}
    try:
        CoAPAction(config=coap)
    except TypeError:
        with pytest.raises(ConfigValidationError, match="actions.coap.allowed_hosts"):
            _load(tmp_path, {"coap": coap})
        return
    CoAPAction(config=_load(tmp_path, {"coap": coap}).actions.coap)


def test_the_coap_timeout_defaults_at_load(tmp_path: Path) -> None:
    assert _load(tmp_path, {"coap": {}}).actions.coap["timeout_s"] == 2.0


@pytest.mark.parametrize(
    ("port", "loads"),
    [
        ("abc", False),
        (None, False),
        ([1], False),
        (0, True),
        (65536, False),
        (-1, False),
        (1, True),
        (8080, True),
        ("8081", True),
        (65535, True),
        (float("inf"), False),
        (10**400, False),
    ],
)
def test_the_webhook_port_is_checked_whenever_the_webhook_would_start(
    tmp_path: Path, port: Any, loads: bool
) -> None:
    sms = {"incoming_webhook": {"enabled": True, "token": "tok", "port": port}}
    if loads:
        _load(tmp_path, {"sms": sms})
    else:
        with pytest.raises(ConfigValidationError, match="incoming_webhook.port"):
            _load(tmp_path, {"sms": sms})


def test_an_absent_port_takes_the_runtime_s_default(tmp_path: Path) -> None:
    _load(tmp_path, {"sms": {"incoming_webhook": {"enabled": True, "token": "tok"}}})


def test_a_port_is_not_read_while_the_webhook_is_off(tmp_path: Path) -> None:
    _load(tmp_path, {"sms": {"incoming_webhook": {"enabled": False, "port": "abc"}}})
