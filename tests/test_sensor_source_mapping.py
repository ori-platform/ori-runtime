# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A declared sensor's source mapping, as `Config.load` builds it.

commissioned-safety-binding/v3: the sensor's protocol and protocol configuration
as signed, before `${VAR}` expansion, with aliases resolved and defaults
applied. The verifier compares its digest with the zone's `source_sha256`.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest
import yaml

from ori.config import Config
from ori.config._runtime_config_v2 import SCHEMA_MARKER
from ori.security.commissioning.binding import source_digest
from ori.security.commissioning.loader import DeclaredInventory

_RESOLVED = {
    "protocol": "serial",
    "port": "/dev/ttyUSB0",
    "baud_rate": 9600,
    "bytesize": 8,
    "parity": "N",
    "stopbits": 1,
    "timeout": 1.0,
    "slave_id": 1,
}


def _load(tmp_path: Path, sensor: str) -> Config:
    path = tmp_path / "ori.yaml"
    path.write_text(
        textwrap.dedent(
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors:
              - id: meter
                type: energy_kwh
                protocol: serial
                poll_interval_ms: 1000
            """
        )
        + textwrap.indent(textwrap.dedent(sensor), "    ")
        + textwrap.dedent(
            """
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """
        )
    )
    return Config.load(str(path))


def test_defaults_are_applied_and_the_envelope_is_left_out(tmp_path: Path) -> None:
    config = _load(tmp_path, "port: /dev/ttyUSB0\n")
    assert config.sensor_sources == {"meter": _RESOLVED}


def test_an_alias_is_resolved_into_its_target(tmp_path: Path) -> None:
    config = _load(tmp_path, "port: /dev/ttyUSB0\nbaudrate: 9600\n")
    assert config.sensor_sources["meter"] == _RESOLVED


def test_a_reference_is_compared_as_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The adapter reads the expanded port; the source keeps what was signed."""
    monkeypatch.setenv("ORI_TEST_METER_PORT", "/dev/ttyUSB3")
    config = _load(tmp_path, "port: ${ORI_TEST_METER_PORT}\n")
    assert config.sensors[0].metadata["port"] == "/dev/ttyUSB3"
    assert config.sensor_sources["meter"] == dict(
        _RESOLVED, port="${ORI_TEST_METER_PORT}"
    )


def test_the_inventory_carries_each_sources_digest(tmp_path: Path) -> None:
    config = _load(tmp_path, "port: /dev/ttyUSB0\n")
    inventory = DeclaredInventory.from_config(config.sensor_sources, None)
    assert inventory.sensor_sources == {"meter": source_digest(_RESOLVED)}
    # The digest the contract's corpus records for this exact mapping.
    assert inventory.sensor_sources["meter"] == (
        "sha256:37769bf1e817f82dbadc0ba1b8e2e1d50dcf41e8abd35fde1920fe286d85fe1b"
    )


def test_a_moved_port_is_another_source(tmp_path: Path) -> None:
    moved = _load(tmp_path, "port: /dev/ttyUSB1\n")
    assert source_digest(moved.sensor_sources["meter"]) != source_digest(_RESOLVED)


def test_a_v2_document_keeps_the_reference_as_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_TEST_METER_PORT", "/dev/ttyUSB3")
    document = {
        "schema": SCHEMA_MARKER,
        "device": {
            "id": "edge-1",
            "name": "Bench",
            "location": "Lagos",
            "inventory_generation": 1,
        },
        "sensors": [
            {
                "id": "meter",
                "type": "energy_kwh",
                "protocol": "serial",
                "poll_interval_ms": 1000,
                "port": "${ORI_TEST_METER_PORT}",
            }
        ],
    }
    path = tmp_path / "ori.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    config = Config.load(str(path))
    assert config.sensors[0].metadata["port"] == "/dev/ttyUSB3"
    assert config.sensor_sources["meter"] == dict(
        _RESOLVED, port="${ORI_TEST_METER_PORT}"
    )


def test_a_source_with_no_canonical_bytes_has_no_digest() -> None:
    """Such a sensor cannot be bound, whatever digest a zone carries for it."""
    assert source_digest(dict(_RESOLVED, timeout=1e16)) is None
    assert source_digest(None) is None


_CORPUS = (
    Path(__file__).parent
    / "vectors/commissioned_safety_binding/sensor-source-vectors-v3.json"
)


def _load_document(tmp_path: Path, document: str) -> Config:
    path = tmp_path / "ori.yaml"
    path.write_text(textwrap.dedent(document), encoding="utf-8")
    return Config.load(str(path))


def test_a_calibrated_clamp_binds_without_its_calibration(tmp_path: Path) -> None:
    """Calibration is not the source: the pilot clamp's source is the corpus's i2c one."""
    config = _load_document(
        tmp_path,
        """
        device: {id: dev-01, name: Test, location: Lagos}
        sensors:
          - id: load-current
            type: ads1115_current
            protocol: i2c
            address: 0x48
            channel: 0
            poll_interval_ms: 1000
            calibration: {sensitivity_v_per_amp: 0.0333, mains_frequency_hz: 50}
        skills: []
        reasoning: {}
        gateway: {}
        actions: {primary_alert_channel: sms, sms: {enabled: false}}
        """,
    )
    corpus = json.loads(_CORPUS.read_text(encoding="utf-8"))
    (case,) = [c for c in corpus["inventory_cases"] if c["name"] == "protocol_changed"]
    assert config.sensor_sources["load-current"] == case["declared_source"]
    inventory = DeclaredInventory.from_config(config.sensor_sources, None)
    assert inventory.sensor_sources["load-current"] == source_digest(
        case["declared_source"]
    )


_COAP = """
    device: {id: dev-01, name: Test, location: Lagos}
    sensors:
      - id: coap-temp
        type: temperature
        protocol: coap
        poll_interval_ms: 1000
        uri: coap://${ORI_TEST_COAP_HOST}/telemetry/temp
        method: GET
        json_path: metrics.temp_c
    skills: []
    reasoning: {}
    gateway: {}
    actions:
      primary_alert_channel: sms
      sms: {enabled: false}
      coap:
        enabled: false
        allowed_hosts: ["${ORI_TEST_COAP_HOST}"]
    """


def test_a_fallback_value_is_taken_as_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fallback names `actions.coap` as signed, with runtime-config/v2's default
    for a key it omits; an environment value never reaches the source."""
    monkeypatch.setenv("ORI_TEST_COAP_HOST", "10.0.0.5")
    source = _load_document(tmp_path, _COAP).sensor_sources["coap-temp"]
    assert source is not None
    assert source["allowed_hosts"] == ["${ORI_TEST_COAP_HOST}"]
    assert source["timeout_s"] == 2.0
    monkeypatch.setenv("ORI_TEST_COAP_HOST", "10.0.0.6")
    assert _load_document(tmp_path, _COAP).sensor_sources["coap-temp"] == source


def test_a_coap_section_given_by_reference_still_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`actions.coap: ${VAR}` expanding empty reads as no section, as signed too."""
    monkeypatch.setenv("ORI_TEST_COAP_SECTION", "")
    config = _load_document(
        tmp_path,
        """
        device: {id: dev-01, name: Test, location: Lagos}
        sensors:
          - id: cpu
            type: cpu_percent
            protocol: psutil
            poll_interval_ms: 1000
        skills: []
        reasoning: {}
        gateway: {}
        actions:
          primary_alert_channel: sms
          sms: {enabled: false}
          coap: ${ORI_TEST_COAP_SECTION}
        """,
    )
    assert config.sensor_sources["cpu"] is not None
