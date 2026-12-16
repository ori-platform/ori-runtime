# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""One reading of every enabled-style flag, in validation and at runtime.

Each flag is parsed once with `is_truthy` and stored as a bool, so the
runtime's readers see the value validation decided on. A value that would
start a feature is one that validation checked the feature's settings for.
"""

import copy
import os
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from ori.config import Config, ConfigValidationError
from ori.config._posture import hardened_posture_declared
from ori.utils.bool_utils import is_truthy

_VALUES = ["on", "yes", "1", "true", "TRUE", "false", "no", "0", "off", ""]

_BASE: dict[str, Any] = {
    "device": {
        "id": "bench-01",
        "name": "Bench",
        "location": "Lagos",
        "rated_capacity_amps": 10.0,
        "timezone": "UTC",
    },
    "database": {"path": ":memory:"},
    "sensors": [],
    "skills": [],
    "reasoning": {"default_tier": "rule"},
    "gateway": {"enabled": False, "broker_url": "mqtt://localhost"},
    "actions": {"primary_alert_channel": "sms", "operator_contact": "+2348000000000"},
}

# (flag path, how the runtime reads the parsed flag, settings that are valid
# only while the feature is off, or None where there are none to give).
_FLAGS: list[tuple[str, Any, dict[str, Any] | None]] = [
    ("actions.relay.enabled", lambda c: c.actions.relay["enabled"], {}),
    (
        "actions.coap.enabled",
        lambda c: c.actions.coap["enabled"],
        {"actions.coap.commands": "not-a-mapping"},
    ),
    (
        "actions.whatsapp.enabled",
        lambda c: c.actions.whatsapp["enabled"],
        {},
    ),
    (
        "actions.sms.enabled",
        lambda c: c.actions.sms["enabled"],
        {"actions.sms.transport": "carrier-pigeon"},
    ),
    (
        "actions.local_console.enabled",
        lambda c: c.actions.local_console["enabled"],
        None,
    ),
    (
        "actions.offline_tokens.enabled",
        lambda c: c.actions.offline_tokens["enabled"],
        {},
    ),
    (
        "security.remote_commands.enabled",
        lambda c: c.security["remote_commands"]["enabled"],
        {"security.remote_commands.hmac_secret_env": ""},
    ),
    (
        "security.remote_commands.allow_unlisted_senders",
        lambda c: c.security["remote_commands"]["allow_unlisted_senders"],
        None,
    ),
    ("gateway.enabled", lambda c: c.gateway.enabled, None),
    (
        "gateway.auth.enabled",
        lambda c: c.gateway.auth["enabled"],
        {"gateway.auth.shared_secret_env": ""},
    ),
    ("gateway.tls.enabled", lambda c: c.gateway.tls["enabled"], None),
    (
        "gateway.encryption.enabled",
        lambda c: c.gateway.encryption["enabled"],
        {},
    ),
    (
        "gateway.firmware_telemetry.enabled",
        lambda c: c.gateway.firmware_telemetry["enabled"],
        {"gateway.firmware_telemetry.topic": ""},
    ),
    (
        "gateway.firmware_commands.enabled",
        lambda c: c.gateway.firmware_commands["enabled"],
        {"gateway.firmware_commands.runtime_command_key_env": ""},
    ),
    (
        "gateway.node_heartbeat.enabled",
        lambda c: c.gateway.node_heartbeat["enabled"],
        None,
    ),
    ("gateway.reasoning.enabled", lambda c: c.gateway.reasoning["enabled"], None),
    (
        "reasoning.capability_posture.enabled",
        lambda c: c.reasoning.capability_posture["enabled"],
        None,
    ),
    (
        "reasoning.context_enricher.enabled",
        lambda c: c.reasoning.context_enricher["enabled"],
        None,
    ),
    (
        "reasoning.energy_aware_reasoning.enabled",
        lambda c: c.reasoning.energy_aware_reasoning["enabled"],
        None,
    ),
    (
        "reasoning.causal_memory.enabled",
        lambda c: c.reasoning.causal_memory["enabled"],
        None,
    ),
    ("device_policy.enabled", lambda c: c.device_policy["enabled"], {}),
    (
        "device_policy.refresh_enabled",
        lambda c: c.device_policy["refresh_enabled"],
        None,
    ),
    (
        "hal.external_watchdog.enabled",
        lambda c: c.hal.external_watchdog["enabled"],
        None,
    ),
    (
        "hal.status_signaling.enabled",
        lambda c: c.hal.status_signaling["enabled"],
        None,
    ),
    ("os_sandbox.enabled", lambda c: c.os_sandbox["enabled"], None),
    ("health_socket.enabled", lambda c: c.health_socket["enabled"], None),
]


# (flag path, how the runtime reads the parsed flag, settings under which the
# feature loads whether it reads as on or off), so the stored bool is checked
# for every value, the ones that turn the feature on included.
_LOADABLE: list[tuple[str, Any, dict[str, Any]]] = [
    (
        "actions.relay.enabled",
        lambda c: c.actions.relay["enabled"],
        {"actions.relay.gpio_pin": 26},
    ),
    (
        "actions.coap.enabled",
        lambda c: c.actions.coap["enabled"],
        {"actions.coap.commands": {}, "actions.coap.allowed_hosts": ["127.0.0.1"]},
    ),
    (
        "actions.sms.enabled",
        lambda c: c.actions.sms["enabled"],
        {
            "actions.sms.transport": "ip",
            "actions.sms.AT_API_KEY": "key",
            "actions.sms.AT_USERNAME": "user",
        },
    ),
    (
        "actions.sms.gsm.enabled",
        lambda c: c.actions.sms["gsm"]["enabled"],
        {"actions.sms.gsm.port": "/dev/ttyUSB0"},
    ),
    (
        "actions.offline_tokens.enabled",
        lambda c: c.actions.offline_tokens["enabled"],
        {},
    ),
    (
        "device_policy.enabled",
        lambda c: c.device_policy["enabled"],
        {
            "device_policy.url": "https://policy.example",
            "device_policy.auth_token": "token",
        },
    ),
    (
        "gateway.auth.enabled",
        lambda c: c.gateway.auth["enabled"],
        {"gateway.auth.shared_secret_env": "GATEWAY_SECRET"},
    ),
    (
        "gateway.encryption.enabled",
        lambda c: c.gateway.encryption["enabled"],
        {
            "gateway.auth.enabled": True,
            "gateway.auth.shared_secret_env": "GATEWAY_SECRET",
        },
    ),
    (
        "gateway.firmware_commands.enabled",
        lambda c: c.gateway.firmware_commands["enabled"],
        {
            "gateway.firmware_commands.runtime_command_key_env": "RUNTIME_KEY",
            "gateway.firmware_commands.provisioner_key_env": "PROVISIONER_KEY",
        },
    ),
    (
        "reasoning.energy_aware_reasoning.alert_on_throttle",
        lambda c: c.reasoning.energy_aware_reasoning["alert_on_throttle"],
        {},
    ),
    (
        "actions.setup_notifications.enabled",
        lambda c: c.actions.setup_notifications["enabled"],
        {},
    ),
    (
        "actions.approval_require_scoped_replies",
        lambda c: c.actions.approval_require_scoped_replies,
        {},
    ),
    (
        "logging.log_action_decisions",
        lambda c: c.logging.log_action_decisions,
        {},
    ),
    (
        "logging.log_approval_workflow",
        lambda c: c.logging.log_approval_workflow,
        {},
    ),
    (
        "os_sandbox.require_for_community",
        lambda c: c.os_sandbox["require_for_community"],
        {},
    ),
]


def _set(doc: dict[str, Any], path: str, value: Any) -> None:
    *parents, leaf = path.split(".")
    node = doc
    for key in parents:
        node = node.setdefault(key, {})
    node[leaf] = value


def _load(tmp_path: Path, doc: dict[str, Any]) -> Config:
    path = tmp_path / "ori.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    return Config.load(str(path))


@pytest.fixture(autouse=True)
def _no_ambient_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith(("TWILIO_", "AT_", "ORI_")):
            monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("value", _VALUES)
@pytest.mark.parametrize(
    ("flag", "read", "_invalid"), _FLAGS, ids=[f[0] for f in _FLAGS]
)
def test_a_flag_is_stored_as_the_bool_is_truthy_reads(
    tmp_path: Path, flag: str, read: Any, _invalid: Any, value: str
) -> None:
    doc = copy.deepcopy(_BASE)
    _set(doc, flag, value)
    try:
        config = _load(tmp_path, doc)
    except ConfigValidationError:
        # Refused only because the feature reads as on and its settings are
        # incomplete: a feature read as off is never validated into refusal.
        assert is_truthy(value), f"{flag}={value!r} was refused while off"
        return
    stored = read(config)
    assert type(stored) is bool, f"{flag}={value!r} stored as {stored!r}"
    assert stored is is_truthy(value), f"{flag}={value!r} stored as {stored!r}"


@pytest.mark.parametrize("value", _VALUES)
@pytest.mark.parametrize(
    ("flag", "read", "setup"), _LOADABLE, ids=[f[0] for f in _LOADABLE]
)
def test_a_loadable_flag_is_stored_as_the_bool_is_truthy_reads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    flag: str,
    read: Any,
    setup: dict[str, Any],
    value: str,
) -> None:
    # The offline-token key is an anchor, read from the environment only.
    monkeypatch.setenv(
        "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64",
        "iSPJ82j/lJ7LuYz6me3WT/rpT8FdG2jmkPq9RU+Kcok=",
    )
    doc = copy.deepcopy(_BASE)
    for path, setting in setup.items():
        _set(doc, path, setting)
    _set(doc, flag, value)
    stored = read(_load(tmp_path, doc))
    assert type(stored) is bool, f"{flag}={value!r} stored as {stored!r}"
    assert stored is is_truthy(value), f"{flag}={value!r} stored as {stored!r}"


@pytest.mark.parametrize(
    "gsm",
    [
        True,
        "on",
        [1],
        {"enabled": False, "baud": "fast"},
        {"enabled": False, "timeout_s": "slow"},
        {"enabled": False, "command_timeout_s": "slow"},
        {"enabled": False, "write_timeout_s": "slow"},
    ],
)
def test_the_modem_block_is_checked_as_the_sms_action_reads_it(
    tmp_path: Path, gsm: Any
) -> None:
    """With SMS off, a block the action ignores loads; one it would fail to
    parse at start is refused at load."""
    doc = copy.deepcopy(_BASE)
    _set(doc, "actions.sms", {"enabled": False, "gsm": gsm})
    if isinstance(gsm, dict):
        with pytest.raises(ConfigValidationError):
            _load(tmp_path, doc)
    else:
        _load(tmp_path, doc)


def test_a_modem_block_that_is_not_a_mapping_is_refused_while_sms_is_on(
    tmp_path: Path,
) -> None:
    doc = copy.deepcopy(_BASE)
    _set(
        doc,
        "actions.sms",
        {
            "enabled": True,
            "transport": "ip",
            "AT_API_KEY": "key",
            "AT_USERNAME": "user",
            "gsm": [1],
        },
    )
    with pytest.raises(ConfigValidationError, match="actions.sms.gsm"):
        _load(tmp_path, doc)


@pytest.mark.parametrize(
    ("path", "value", "loads"),
    [
        ("reasoning.energy_aware_reasoning.critical_threshold_percent", "abc", False),
        ("reasoning.energy_aware_reasoning.critical_threshold_percent", None, False),
        ("reasoning.energy_aware_reasoning.throttle_threshold_percent", "abc", False),
        ("reasoning.energy_aware_reasoning.throttle_threshold_percent", "15", True),
        ("reasoning.causal_memory.rejection_expiry_days", "abc", False),
        ("reasoning.causal_memory.rejection_expiry_days", None, False),
        ("reasoning.causal_memory.rejection_expiry_days", 7, True),
        ("reasoning.causal_memory.rejection_expiry_days", float("inf"), False),
    ],
)
def test_a_reasoning_number_is_refused_at_load_where_its_reader_would_fail(
    tmp_path: Path, path: str, value: Any, loads: bool
) -> None:
    doc = copy.deepcopy(_BASE)
    _set(doc, "reasoning.energy_aware_reasoning.enabled", True)
    _set(doc, path, value)
    if loads:
        _load(tmp_path, doc)
    else:
        with pytest.raises(ConfigValidationError, match=path.split(".")[-1]):
            _load(tmp_path, doc)


def test_a_threshold_is_not_read_while_energy_aware_reasoning_is_off(
    tmp_path: Path,
) -> None:
    doc = copy.deepcopy(_BASE)
    _set(doc, "reasoning.energy_aware_reasoning.enabled", "false")
    _set(doc, "reasoning.energy_aware_reasoning.critical_threshold_percent", "abc")
    _load(tmp_path, doc)


def test_a_reasoning_number_is_stored_as_its_reader_casts_it(tmp_path: Path) -> None:
    doc = copy.deepcopy(_BASE)
    _set(doc, "reasoning.energy_aware_reasoning.enabled", True)
    _set(doc, "reasoning.energy_aware_reasoning.critical_threshold_percent", 7.9)
    _set(doc, "reasoning.causal_memory.rejection_expiry_days", 7.9)
    reasoning = _load(tmp_path, doc).reasoning
    threshold = reasoning.energy_aware_reasoning["critical_threshold_percent"]
    assert type(threshold) is float and threshold == 7.9
    expiry = reasoning.causal_memory["rejection_expiry_days"]
    assert type(expiry) is int and expiry == 7


def test_an_absent_key_is_left_for_its_reader_s_default(tmp_path: Path) -> None:
    """A reader that tells an unconfigured section by its emptiness, as the
    elevator's rejection lookup does, still sees it empty."""
    doc = copy.deepcopy(_BASE)
    _set(doc, "actions.relay", {})
    _set(doc, "actions.coap", {})
    _set(doc, "actions.sms", {})
    _set(doc, "actions.whatsapp", {})
    config = _load(tmp_path, doc)
    assert config.reasoning.causal_memory == {}
    assert config.reasoning.energy_aware_reasoning == {}
    for section in (
        config.actions.relay,
        config.actions.coap,
        config.actions.sms,
        config.actions.whatsapp,
    ):
        assert "enabled" not in section


_VALIDATED = [f for f in _FLAGS if f[2] is not None] + [
    (
        "actions.sms.gsm.enabled",
        None,
        {},
    )
]


@pytest.mark.parametrize("value", _VALUES)
@pytest.mark.parametrize(
    ("flag", "_read", "invalid"), _VALIDATED, ids=[f[0] for f in _VALIDATED]
)
def test_a_flag_that_reads_as_on_has_its_settings_validated(
    tmp_path: Path, flag: str, _read: Any, invalid: dict[str, Any], value: str
) -> None:
    doc = copy.deepcopy(_BASE)
    _set(doc, flag, value)
    for path, setting in invalid.items():
        _set(doc, path, setting)
    if is_truthy(value):
        with pytest.raises(ConfigValidationError):
            _load(tmp_path, doc)
    else:
        _load(tmp_path, doc)


@pytest.mark.parametrize("value", _VALUES)
def test_hardened_posture_is_declared_as_the_loaded_posture_reads_it(
    tmp_path: Path, value: str
) -> None:
    doc = copy.deepcopy(_BASE)
    doc["security"] = {"enforce_production_posture": value}
    path = tmp_path / "ori.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    assert hardened_posture_declared(str(path)) is is_truthy(value)


#: Three readings of a flag that disagreed with `is_truthy`: the strict
#: `== "true"`, an exact `is True`, and `bool()`, which reads "false" as on.
_OTHER_READINGS = re.compile(
    r"""\.lower\(\)\s*(==\s*["']true["']|in\b)"""
    r"|\)\s*(is|==)\s*True\b"
    r"""|\bbool\(\s*[\w.\[\]"']+\.get\("""
)


def test_no_config_module_reads_a_flag_another_way() -> None:
    root = Path(__file__).resolve().parents[1] / "ori" / "config"
    offenders = [
        f"{p.name}:{n}: {line.strip()}"
        for p in sorted(root.glob("*.py"))
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if _OTHER_READINGS.search(line)
    ]
    # Lines only: a phrasing split across lines, or a bare truthiness test, is
    # not seen. A presence check reads `is not None` or `!= ""`, never bool().
    assert offenders == []
