# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Nothing that leaves a config load carries a value an environment variable supplied.

The sweep puts a fabricated secret, through `${VAR}`, into every node of the
fullest shipped example, one at a time and alone or beside literal text, and
fails if any refusal from `Config.load`, or any record logged during it, quotes
any word of it in any case. Cases that reach a value by a YAML escape, through
a transformation (a URI's hostname) or in a warning of a load that succeeds are
then driven end to end: `ori config validate`, the doctor's config check, and
`ori-config-install`.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori import doctor
from ori.config import Config, ConfigValidationError
from ori.config import installer as config_installer
from ori.config._env import SuppliedValue, withheld_if_quoting

# A key nobody holds the seed of: a committed literal would be a published seed.
_GENERATED_KEY = (
    Ed25519PrivateKey.generate()
    .public_key()
    .public_bytes(Encoding.Raw, PublicFormat.Raw)
)

ROOT = Path(__file__).resolve().parents[1]
SECRET = "Gu4rd Fabricated\\S3cret"
PLACEHOLDER = "${ORI_GUARD_SECRET}"
# The same reference with its dollar sign written as a YAML escape: the loader
# decodes it before it expands, so a scan of the raw text never sees it.
ESCAPED_PLACEHOLDER = "\\u0024{ORI_GUARD_SECRET}"
GUARD_HOST = "gu4rdhost.invalid"
GUARD_URI = f"coap://{GUARD_HOST}/telemetry/temp"
GUARD_ZONE = "Gu4rd/Nowhere"

# Values that make `ori.yaml.example` load, so each refusal below is caused by
# the one node the sweep changed.
EXAMPLE_ENVIRONMENT = {
    "AT_API_KEY": "atkey",
    "AT_SENDER_ID": "ORI",
    "AT_USERNAME": "sandbox",
    "MQTT_PASSWORD": "pw",
    "ORI_CLOUD_PUBKEY_B64": base64.b64encode(b"\x01" * 32).decode(),
    "ORI_DEVICE_API_KEY": "devkey",
    "ORI_OFFLINE_TOKEN_PUBKEY_B64": base64.b64encode(_GENERATED_KEY).decode(),
    "ORI_SMS_WEBHOOK_HMAC_SECRET": "hmacsecret",
    "ORI_SMS_WEBHOOK_TOKEN": "webhooktoken",
    "OWNER_PHONE_NUMBER": "+2348000000001",
    "OWNER_WHATSAPP_NUMBER": "+2348000000002",
    "TWILIO_ACCOUNT_SID": "AC" + "0" * 32,
    "TWILIO_AUTH_TOKEN": "tok",
    "TWILIO_WHATSAPP_FROM": "whatsapp:+14155238886",
    "TWILIO_CONTENT_SID_STARTUP": "HX" + "a" * 32,
    "TWILIO_CONTENT_SID_TIER_A_ALERT": "HX" + "a" * 32,
    "TWILIO_CONTENT_SID_TIER_C_APPROVAL": "HX" + "a" * 32,
    "TWILIO_CONTENT_SID_TIER_C_ESCALATION": "HX" + "a" * 32,
}


_GUARD_WORDS = ("gu4rd", "fabricated", "s3cret")


def _leaks(text: str) -> bool:
    """Any word of any guard value, in any case, anywhere in *text*."""
    folded = text.casefold()
    return any(word in folded for word in _GUARD_WORDS)


# Scalars composed from literal text and supplied parts, each read as 28.
NUMERIC_ENVIRONMENT = {"ORI_GUARD_NUM": "1c", "ORI_GUARD_A": "2", "ORI_GUARD_B": "8"}
COMPOSED_NUMBERS = {
    "a literal prefix": "0x${ORI_GUARD_NUM}",
    "a literal suffix": "${ORI_GUARD_A}8",
    "two placeholders": "${ORI_GUARD_A}${ORI_GUARD_B}",
    "a literal infix": "${ORI_GUARD_A}_${ORI_GUARD_B}",
}


def _numeric_leak(text: str) -> bool:
    return re.search(r"(?<![0-9])28(?![0-9])", text) is not None


def _paths(node: Any, prefix: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    if prefix:
        yield prefix
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _paths(value, (*prefix, key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _paths(value, (*prefix, index))


def _at(document: Any, path: tuple[Any, ...]) -> Any:
    for step in path:
        document = document[step]
    return document


def _replaced(document: Any, path: tuple[Any, ...], value: str) -> Any:
    changed = copy.deepcopy(document)
    parent = changed
    for step in path[:-1]:
        parent = parent[step]
    parent[path[-1]] = value
    return changed


def _refusal(path: Path) -> str | None:
    try:
        Config.load(str(path))
    except ConfigValidationError as exc:
        return str(exc)
    return None


def _logged(caplog: pytest.LogCaptureFixture) -> str:
    text = "\n".join(
        record.getMessage() + (f" {record.exc_info[1]!r}" if record.exc_info else "")
        for record in caplog.records
    )
    caplog.clear()
    return text


SHARDS = 4


@pytest.mark.parametrize("shard", range(SHARDS))
def test_no_refusal_from_any_node_quotes_an_environment_value(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    shard: int,
) -> None:
    caplog.set_level(logging.DEBUG)
    for name, value in EXAMPLE_ENVIRONMENT.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("ORI_GUARD_SECRET", SECRET)
    monkeypatch.delenv("ORI_GUARD_UNSET", raising=False)
    example = yaml.safe_load((ROOT / "ori.yaml.example").read_text(encoding="utf-8"))
    target = tmp_path / "ori.yaml"
    target.write_text(yaml.safe_dump(example), encoding="utf-8")
    assert _refusal(target) is None, "the base document must load"

    refusals = 0
    leaked: list[str] = []
    for path in list(_paths(example))[shard::SHARDS]:
        values = [PLACEHOLDER]
        if isinstance(_at(example, path), str):
            # Beside literal text and an unset variable: partly resolved.
            values.append(f"x-{PLACEHOLDER}-${{ORI_GUARD_UNSET}}")
        for value in values:
            target.write_text(
                yaml.safe_dump(_replaced(example, path, value)), encoding="utf-8"
            )
            message = _refusal(target)
            logged = _logged(caplog)
            if _leaks(logged):
                leaked.append(f"{'.'.join(map(str, path))} (logged): {logged}")
            if message is None:
                continue
            refusals += 1
            if _leaks(message):
                leaked.append(f"{'.'.join(map(str, path))}: {message}")

    assert leaked == []
    # Not vacuous: most nodes refuse a value like this one.
    assert refusals >= 25


_SUPPLIED = [SuppliedValue("ORI_GUARD_SECRET", SECRET)]


@pytest.mark.parametrize(
    ("value", "rendered"),
    [
        (SECRET, SECRET),
        (SECRET, SECRET.lower()),
        (SECRET, SECRET.upper()),
        (SECRET, repr(SECRET)),
        (SECRET, f"<{SECRET}>"),
        (SECRET, "fabricated"),
        (SECRET, "XS3CRETX"),
        (GUARD_URI, repr(GUARD_HOST)),
        (GUARD_URI, "'telemetry'"),
        ("coap://db/x", "host 'db' is not listed"),
        ("0x1F", "31 is above the limit"),
        ("0300", "got 300"),
        ("1e3", "got 1000.0"),
        ("yes", "True is not a string"),
    ],
)
def test_a_message_that_may_quote_a_value_is_withheld_whole(
    value: str, rendered: str
) -> None:
    supplied = [SuppliedValue("ORI_GUARD_VALUE", value)]
    message = withheld_if_quoting(f"field x: got {rendered}.", supplied)
    assert message.startswith("A configuration value supplied by ${ORI_GUARD_VALUE}")
    assert rendered not in message


# Spellings of 28 that a section parser or the YAML loader reads as 28, at
# lengths either side of any cut-off a matcher might take for "not a number".
PIN_SPELLINGS = [
    "0" * 62 + "28",
    "0" * 63 + "28",
    "0" * 4000 + "28",
    "2_8",
    "0" * 70 + "2_8",
    "034",
    "0x1c",
]


@pytest.mark.parametrize("spelling", PIN_SPELLINGS)
def test_any_number_a_spelling_reads_as_is_withheld(spelling: str) -> None:
    supplied = [SuppliedValue("ORI_GUARD_PIN", spelling)]
    message = withheld_if_quoting("hal.external_watchdog.gpio_pin=28 is bad.", supplied)
    assert "28" not in message
    assert "${ORI_GUARD_PIN}" in message


HAL_PINS = [
    ("external_watchdog", "gpio_pin"),
    *[
        ("status_signaling", key)
        for key in (
            "power_led_pin",
            "relay_led_pin",
            "network_led_pin",
            "health_led_pin",
            "buzzer_pin",
        )
    ],
]


@pytest.mark.parametrize("spelling", ["0" * 65 + "28", "0" * 63 + "28", "2_8"])
@pytest.mark.parametrize(("section", "key"), HAL_PINS)
def test_a_pin_from_the_environment_is_never_reported(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    section: str,
    key: str,
    spelling: str,
) -> None:
    monkeypatch.setenv("ORI_GUARD_PIN", spelling)
    config = tmp_path / "ori.yaml"
    config.write_text(
        BASE + f"hal:\n  {section}:\n    {key}: ${{ORI_GUARD_PIN}}\n",
        encoding="utf-8",
    )
    with caplog.at_level(logging.DEBUG):
        message = _refusal(config)
    assert message is not None
    # Named by field, or withheld whole naming the variable: either is no leak.
    assert f"hal.{section}.{key}" in message or "${ORI_GUARD_PIN}" in message
    assert not re.search(r"(?<![0-9])28(?![0-9])", message + _logged(caplog))


def test_a_message_quoting_no_supplied_value_is_kept() -> None:
    message = "actions.primary_alert_channel must be one of sms, whatsapp."
    assert withheld_if_quoting(message, _SUPPLIED) == message
    assert withheld_if_quoting(message, []) == message


BROKER_UNSET = ["ORI_MQTT_PASSWORD", "ORI_MQTT_USERNAME"]


@pytest.mark.parametrize("key", ["gateway-device-key", "set", "a", "k3J9xQ"])
def test_a_refusal_for_unset_variables_names_them_and_no_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """Whatever words another variable's value shares with the refusal."""
    monkeypatch.setenv("ORI_ENERGY_DEVICE_API_KEY", key)
    for name in BROKER_UNSET:
        monkeypatch.delenv(name, raising=False)
    config = tmp_path / "ori.yaml"
    config.write_text(
        BASE.replace("name: Office", 'name: "${ORI_ENERGY_DEVICE_API_KEY}"')
        + "gateway:\n  enabled: true\n  broker_url: "
        '"mqtts://${ORI_MQTT_USERNAME}:${ORI_MQTT_PASSWORD}@host.invalid:8883"\n',
        encoding="utf-8",
    )

    message = _refusal(config)

    assert message is not None
    assert all(name in message for name in BROKER_UNSET)
    assert "ORI_ENERGY_DEVICE_API_KEY" not in message
    if len(key) > 3:
        assert key not in message


def test_a_withheld_refusal_names_only_the_unset_variables_it_is_about() -> None:
    message = withheld_if_quoting(
        f"field x names a variable that is not set: ORI_A. Got {SECRET}.",
        _SUPPLIED,
        unset={"ORI_A", "ORI_ELSEWHERE"},
    )
    assert "${ORI_A}" in message
    assert "ORI_ELSEWHERE" not in message
    assert not _leaks(message)


def test_a_refused_value_is_still_named_beside_an_unset_variable() -> None:
    """An unset variable the refusal does not mention is not its cause."""
    message = withheld_if_quoting(
        f"field x: got {SECRET}.", _SUPPLIED, unset={"ORI_ELSEWHERE"}
    )
    assert "${ORI_GUARD_SECRET}" in message
    assert "ORI_ELSEWHERE" not in message
    assert not _leaks(message)


def test_the_config_path_is_not_matched() -> None:
    supplied = [SuppliedValue("AT_SENDER_ID", "ORI")]
    message = "Config file '/etc/ori/ori.yaml' must be a YAML mapping."
    assert (
        withheld_if_quoting(message, supplied, exempt="'/etc/ori/ori.yaml'") == message
    )
    assert withheld_if_quoting(message, supplied) != message


def test_any_ori_config_record_during_a_load_is_held_to_the_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A warning a future parser adds, quoting a value, is withheld at the logger."""
    import ori.config._device as device_module

    def logging_check(value: str) -> bool:
        logging.getLogger("ori.config").warning(
            "device.timezone=%r looks odd", value, exc_info=ValueError(value)
        )
        return True

    monkeypatch.setattr(device_module, "_validate_iana_timezone", logging_check)
    monkeypatch.setenv("ORI_GUARD_SECRET", SECRET)
    config = tmp_path / "ori.yaml"
    config.write_text(
        BASE.replace(
            "  location: Lagos\n", f'  location: Lagos\n  timezone: "{PLACEHOLDER}"\n'
        ),
        encoding="utf-8",
    )
    with caplog.at_level(logging.DEBUG):
        Config.load(str(config))
    logged = _logged(caplog)
    assert "${ORI_GUARD_SECRET}" in logged
    assert not _leaks(logged)


def test_a_record_logged_during_a_load_that_quotes_a_value_is_withheld(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("ORI_GUARD_ZONE", GUARD_ZONE)
    config = tmp_path / "ori.yaml"
    config.write_text(
        BASE.replace(
            "  location: Lagos\n",
            '  location: Lagos\n  timezone: "${ORI_GUARD_ZONE}"\n',
        ),
        encoding="utf-8",
    )
    with caplog.at_level(logging.DEBUG):
        Config.load(str(config))
        logging.getLogger("ori.config").warning("zone %s", GUARD_ZONE)
    logged = _logged(caplog)
    assert "device.timezone" in logged
    assert not _leaks(logged.replace("zone " + GUARD_ZONE, ""))
    # Outside a load nothing is recorded, so nothing is withheld.
    assert "zone " + GUARD_ZONE in logged


# --- the entry points that surface those refusals ---------------------------

BASE = """\
device:
  id: ori-01
  name: Office
  location: Lagos
  deployment_type: pi
  deployment_profile: development
sensors: []
skills: []
actions:
  primary_alert_channel: sms
  operator_contact: "+2348000000001"
  sms:
    enabled: false
"""

FAILURES = {
    "a field that quotes its value": BASE.replace(
        "primary_alert_channel: sms", f'primary_alert_channel: "{PLACEHOLDER}"'
    ),
    "a value reached by a YAML escape": BASE.replace(
        "primary_alert_channel: sms",
        f'primary_alert_channel: "{ESCAPED_PLACEHOLDER}"',
    ),
    "a hostname taken from a supplied URI": BASE.replace(
        "sensors: []",
        "sensors:\n"
        "  - id: coap-temp-01\n"
        "    type: temperature\n"
        "    protocol: coap\n"
        "    poll_interval_ms: 1000\n"
        '    uri: "${ORI_GUARD_URI}"\n'
        "    method: GET\n"
        "    json_path: metrics.temp_c",
    ).replace(
        "    enabled: false\n",
        "    enabled: false\n  coap:\n    enabled: false\n"
        "    allowed_hosts: [192.168.1.70]\n",
    ),
    "a value beside an unset variable": BASE.replace(
        "    enabled: false\n",
        "    enabled: false\n"
        "    incoming_webhook:\n"
        "      enabled: true\n"
        "      allowed_source_cidrs: []\n"
        f'      token: "{PLACEHOLDER}${{ORI_GUARD_UNSET}}"\n',
    ),
    "a device id": BASE.replace("id: ori-01", f'id: "{PLACEHOLDER}"'),
    "a section of the wrong type": BASE.replace(
        "sensors: []", f'sensors: "{PLACEHOLDER}"'
    ),
    **{
        f"a number composed with {name}": BASE.replace(
            "sensors: []",
            "sensors:\n"
            "  - id: cpu\n"
            "    type: cpu_percent\n"
            "    protocol: psutil\n"
            f"    poll_interval_ms: {scalar}",
        )
        for name, scalar in COMPOSED_NUMBERS.items()
    },
}


# A type refusal names no value at all, so there is no variable to name.
NAMES_A_VARIABLE = set(FAILURES) - {"a section of the wrong type"}


@pytest.fixture
def secret_environment(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.setenv("ORI_GUARD_SECRET", SECRET)
    monkeypatch.setenv("ORI_GUARD_URI", GUARD_URI)
    monkeypatch.setenv("ORI_GUARD_ZONE", GUARD_ZONE)
    for name, value in NUMERIC_ENVIRONMENT.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("ORI_GUARD_UNSET", raising=False)
    return dict(os.environ)


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_config_validate_output_names_variables_only(
    tmp_path: Path, secret_environment: dict[str, str], case: str
) -> None:
    config = tmp_path / "ori.yaml"
    config.write_text(FAILURES[case], encoding="utf-8")

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "ori.cli_bridge",
            "config",
            "validate",
            "--path",
            str(config),
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
        env=secret_environment,
    )

    assert completed.returncode != 0
    payload = json.loads(completed.stdout)
    assert payload["ok"] is False
    assert not _leaks(completed.stdout + completed.stderr)
    assert not _numeric_leak(completed.stdout + completed.stderr)
    assert ("ORI_GUARD" in payload["error"]["detail"]) is (case in NAMES_A_VARIABLE)


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_doctor_config_check_names_variables_only(
    tmp_path: Path, secret_environment: dict[str, str], case: str
) -> None:
    release = tmp_path / "releases" / "2.3.0"
    interpreter = release / "venv" / "bin" / "python"
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text(
        f'#!/bin/sh\ncd "{ROOT}"\nexec "{sys.executable}" "$@"\n', encoding="utf-8"
    )
    interpreter.chmod(0o755)
    config = tmp_path / "data" / "ori.yaml"
    config.parent.mkdir()
    config.write_text(FAILURES[case], encoding="utf-8")
    identity = doctor.InstallIdentity(
        scope="user",
        version="2.3.0",
        install_root=tmp_path,
        active_release=release,
        config_path=config,
        data_path=config.parent,
        health_socket=config.parent / "health.sock",
        unit_path=tmp_path / "ori-runtime.service",
        service_user=None,
    )

    checks = doctor.check_config(identity, doctor._default_runner)

    report = json.dumps([dataclasses.asdict(check) for check in checks])
    assert [check.status for check in checks] == [doctor.FAIL]
    assert not _leaks(report)
    assert not _numeric_leak(report)
    assert ("ORI_GUARD" in report) is (case in NAMES_A_VARIABLE)


@pytest.mark.parametrize("case", sorted(FAILURES))
@pytest.mark.parametrize("as_json", [True, False])
def test_config_install_output_names_variables_only(
    tmp_path: Path,
    secret_environment: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    case: str,
    as_json: bool,
) -> None:
    source = tmp_path / "generated.yaml"
    source.write_text(FAILURES[case], encoding="utf-8")
    destination = tmp_path / "out" / "ori.yaml"

    code = config_installer.main(
        ["--source", str(source), "--destination", str(destination)]
        + (["--json"] if as_json else [])
    )

    captured = capsys.readouterr()
    assert code == 2
    assert not destination.exists()
    assert not _leaks(captured.out + captured.err)
    assert not _numeric_leak(captured.out + captured.err)
    assert ("ORI_GUARD" in captured.out + captured.err) is (case in NAMES_A_VARIABLE)


def test_doctor_never_repeats_validator_output_that_is_not_json(
    tmp_path: Path,
) -> None:
    config = tmp_path / "ori.yaml"
    config.write_text(BASE, encoding="utf-8")
    identity = doctor.InstallIdentity(
        scope="user",
        version="2.3.0",
        install_root=tmp_path,
        active_release=tmp_path / "releases" / "2.3.0",
        config_path=config,
        data_path=tmp_path,
        health_socket=tmp_path / "health.sock",
        unit_path=tmp_path / "ori-runtime.service",
        service_user=None,
    )

    def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 2, f"token={SECRET}", "")

    checks = doctor.check_config(identity, runner)  # type: ignore[arg-type]

    report = json.dumps([dataclasses.asdict(check) for check in checks])
    assert not _leaks(report)
    assert "not JSON" in report


def test_a_load_that_succeeds_writes_no_supplied_value_to_stderr(
    tmp_path: Path, secret_environment: dict[str, str]
) -> None:
    config = tmp_path / "ori.yaml"
    config.write_text(
        BASE.replace(
            "  location: Lagos\n",
            '  location: Lagos\n  timezone: "${ORI_GUARD_ZONE}"\n',
        ),
        encoding="utf-8",
    )

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "ori.cli_bridge",
            "config",
            "validate",
            "--path",
            str(config),
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
        env=secret_environment,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert not _leaks(completed.stdout + completed.stderr)
    assert re.search(r"device\.timezone", completed.stderr)
