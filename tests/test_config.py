# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import ast
import base64
import json
import logging
import os
import pathlib
import re
import subprocess
import sys
import textwrap
import threading

import pytest
import yaml

from ori.config import Config, ConfigValidationError
from ori.config._document import _MAX_CONFIG_BYTES, _load_config_document
from ori.phone_doctor import (
    _phone_profile_hints_from_invalid_config as phone_doctor_hints,
)
from ori.phone_doctor import run_phone_doctor
from ori.security.config_signatures import (
    CONFIG_SIGNATURE_SCHEMA,
    canonical_config_signature_payload,
)

EXAMPLE_YAML = os.path.join(os.path.dirname(__file__), "..", "ori.yaml.example")
LINUX_EXAMPLE_YAML = os.path.join(
    os.path.dirname(__file__),
    "..",
    "ori.linux.yaml.example",
)
PHONE_EXAMPLE_YAML = os.path.join(
    os.path.dirname(__file__),
    "..",
    "ori.yaml.phone.example",
)
PHONE_GROWATT_EXAMPLE_YAML = os.path.join(
    os.path.dirname(__file__),
    "..",
    "ori.yaml.phone.growatt.example",
)
PHONE_VICTRON_EXAMPLE_YAML = os.path.join(
    os.path.dirname(__file__),
    "..",
    "ori.yaml.phone.victron.example",
)


@pytest.fixture
def _mock_env_vars_for_examples(monkeypatch):
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "mock_sid")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "mock_token")
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886")
    monkeypatch.setenv("TWILIO_CONTENT_SID_STARTUP", "HX" + "1" * 32)
    monkeypatch.setenv("TWILIO_CONTENT_SID_TIER_A_ALERT", "HX" + "2" * 32)
    monkeypatch.setenv("TWILIO_CONTENT_SID_TIER_C_APPROVAL", "HX" + "3" * 32)
    monkeypatch.setenv("TWILIO_CONTENT_SID_TIER_C_ESCALATION", "HX" + "4" * 32)
    monkeypatch.setenv("OWNER_WHATSAPP_NUMBER", "whatsapp:+2340000000000")
    monkeypatch.setenv("AT_API_KEY", "mock_key")
    monkeypatch.setenv("AT_USERNAME", "mock_user")
    monkeypatch.setenv("OWNER_PHONE_NUMBER", "+2340000000000")


# ─── Helpers ──────────────────────────────────────────────────────────────────


def _write_yaml(tmp_path, content: str) -> str:
    p = tmp_path / "ori.yaml"
    p.write_text(textwrap.dedent(content))
    return str(p)


def _sign_config_yaml(content: str, private_key) -> str:
    raw = yaml.safe_load(textwrap.dedent(content))
    raw["config_signature"] = {
        "schema": CONFIG_SIGNATURE_SCHEMA,
        "signer_id": "product-provisioning-test",
        "signed_at_ms": 1_800_000_000_000,
        "signature": "ed25519:",
    }
    signature = private_key.sign(canonical_config_signature_payload(raw))
    raw["config_signature"]["signature"] = "ed25519:" + base64.b64encode(
        signature
    ).decode("ascii")
    return yaml.safe_dump(raw, sort_keys=False)


def _ed25519_keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return private_key, public_key_b64


# ─── Loading ori.yaml.example ─────────────────────────────────────────────────


class TestLoadExample:
    @pytest.fixture(autouse=True)
    def use_mock_env(self, _mock_env_vars_for_examples):
        pass

    def test_loads_without_error(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert isinstance(cfg, Config)

    def test_device_fields(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert cfg.device.id == "energy-monitor-ikeja-01"
        assert cfg.device.name == "Ikeja Office Energy Monitor"
        assert cfg.device.location == "Lagos, Nigeria"
        assert cfg.device.site_type == "office"
        assert cfg.device.country_code == "NG"

    def test_sensors_count_and_types(self):
        cfg = Config.load(EXAMPLE_YAML)
        # example has 3 uncommented sensors
        assert len(cfg.sensors) == 3
        types = {s.type for s in cfg.sensors}
        assert "ads1115_current" in types
        assert "ads1115_voltage" in types
        assert "active_power" in types

    def test_example_documents_runtime_inverter_profile_registry(self):
        with open(EXAMPLE_YAML, encoding="utf-8") as fh:
            text = fh.read()

        assert "protocol: solarman_modbus" in text
        assert "profile: deye_hybrid" in text
        assert "Pi / Edge Node / phone" in text

    def test_sensor_poll_intervals(self):
        cfg = Config.load(EXAMPLE_YAML)
        for sensor in cfg.sensors:
            assert 100 <= sensor.poll_interval_ms <= 60_000

    def test_calibration_parsed(self):
        """The example's calibration reaches config as the adapter requires it.

        Both keys are required by `ads1115_current` and have no defaults, and
        the units are the ones the adapter divides by: volts RMS per ampere RMS.
        The example previously declared `sensitivity: 0.1` beside a comment
        describing 0.01, for a part that is 0.0333.
        """
        cfg = Config.load(EXAMPLE_YAML)
        load_current = next(s for s in cfg.sensors if s.id == "load-current")
        assert load_current.calibration == {
            "sensitivity_v_per_amp": 0.0333,
            "mains_frequency_hz": 50,
            "window_cycles": 2,
            "data_rate": 860,
            "gain": 1,
            "overrun_tolerance": 1.5,
            "clip_margin_volts": 0.05,
        }

    def test_sensor_metadata_contains_extra_fields(self):
        cfg = Config.load(EXAMPLE_YAML)
        # address and channel are not first-class SensorConfig fields → metadata
        load_current = next(s for s in cfg.sensors if s.id == "load-current")
        assert load_current.metadata == {"address": 72, "bus": 1, "channel": 0}

    def test_skill_parsed(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert len(cfg.skills) == 1
        skill = cfg.skills[0]
        assert skill.name == "energy-anomaly-detector"
        assert skill.version == "0.1.0"

    def test_skill_config_fields(self):
        cfg = Config.load(EXAMPLE_YAML)
        skill_cfg = cfg.skills[0].config
        assert skill_cfg == {}

    def test_reasoning_fields(self):
        cfg = Config.load(EXAMPLE_YAML)
        r = cfg.reasoning
        assert r.default_tier == "local"
        assert r.local_model == "qwen2.5-0.5b-instruct-q4_k_m"
        assert r.escalation_threshold == pytest.approx(0.70)

    def test_gateway_disabled(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert cfg.gateway.enabled is False
        assert "192.168.1.10" in cfg.gateway.broker_url
        assert cfg.gateway.reasoning["enabled"] is True
        assert cfg.gateway.reasoning["timeout_ms"] == 10_000
        assert cfg.gateway.node_heartbeat["enabled"] is True
        assert cfg.gateway.node_heartbeat["interval_seconds"] == 30
        assert cfg.gateway.auth["enabled"] is False
        assert cfg.gateway.auth["shared_secret_env"] == "GATEWAY_SHARED_SECRET"
        assert cfg.gateway.auth["previous_shared_secret_env"] == ""
        assert cfg.gateway.auth["max_clock_skew_ms"] == 300_000
        assert cfg.gateway.auth["replay_ttl_ms"] == 300_000
        assert cfg.gateway.tls["enabled"] is False
        assert cfg.gateway.tls["ca_certfile"] == ""
        assert cfg.gateway.tls["certfile"] == ""
        assert cfg.gateway.tls["keyfile"] == ""
        assert cfg.gateway.tls["keyfile_password_env"] == ""
        assert cfg.gateway.encryption["enabled"] is False

    def test_telemetry_export_disabled_by_default(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert cfg.telemetry_export.enabled is False
        assert (
            cfg.telemetry_export.endpoint
            == "https://provisioning.example.invalid/runtime/telemetry"
        )
        assert cfg.telemetry_export.api_key_env == "ORI_DEVICE_API_KEY"
        assert cfg.telemetry_export.batch_size == 50

    def _custody_yaml(self, tmp_path, custody_block: str):
        return _write_yaml(
            tmp_path,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {{}}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              custody:
{custody_block}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

    def test_custody_retired_key_ids_must_have_the_derived_shape(self, tmp_path):
        """A retired identifier is the only record a generation existed.

        It cannot be re-derived, because retiring destroys the secret. A
        malformed one is therefore unrecoverable rather than merely wrong, so
        it is refused where an operator can still fix it.
        """
        yaml_path = self._custody_yaml(
            tmp_path,
            "                secret_env: ORI_CUSTODY_SECRET\n"
            '                retired_key_ids: ["gw-secret-1"]\n',
        )
        with pytest.raises(ConfigValidationError, match="hkdf-sha256"):
            Config.load(yaml_path)

    def test_custody_retired_key_ids_reject_uppercase_hex(self, tmp_path):
        """Identifiers compare byte-exact, so uppercase is malformed, not equal."""
        upper = "hkdf-sha256:" + "D6AFF3C0837CA1A07A5124E30D9612AC"
        yaml_path = self._custody_yaml(
            tmp_path,
            "                secret_env: ORI_CUSTODY_SECRET\n"
            f'                retired_key_ids: ["{upper}"]\n',
        )
        with pytest.raises(ConfigValidationError, match="hkdf-sha256"):
            Config.load(yaml_path)

    def test_custody_previous_secret_env_must_differ(self, tmp_path):
        """Both generations reading one variable is not a rotation window."""
        yaml_path = self._custody_yaml(
            tmp_path,
            "                secret_env: ORI_CUSTODY_SECRET\n"
            "                previous_secret_env: ORI_CUSTODY_SECRET\n",
        )
        with pytest.raises(ConfigValidationError, match="must differ"):
            Config.load(yaml_path)

    def test_custody_retired_key_ids_reject_duplicates(self, tmp_path):
        key_id = "hkdf-sha256:" + "d6aff3c0837ca1a07a5124e30d9612ac"
        yaml_path = self._custody_yaml(
            tmp_path,
            "                secret_env: ORI_CUSTODY_SECRET\n"
            f'                retired_key_ids: ["{key_id}", "{key_id}"]\n',
        )
        with pytest.raises(ConfigValidationError, match="more than once"):
            Config.load(yaml_path)

    def test_custody_defaults_to_absent_rather_than_to_the_envelope_secret(
        self, tmp_path
    ):
        """Omitting the section leaves custody unconfigured, never inherited.

        Falling back to `gateway.auth.shared_secret_env` is exactly the defect
        this section exists to end, so absence must stay absence.
        """
        yaml_path = self._custody_yaml(tmp_path, "                secret_env: ''\n")
        cfg = Config.load(yaml_path)
        assert cfg.gateway.custody["secret_env"] == ""
        assert cfg.gateway.custody["retired_key_ids"] == []

    def test_gateway_node_heartbeat_interval_must_be_numeric(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              node_heartbeat:
                enabled: true
                interval_seconds: often
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(
            ConfigValidationError, match="gateway.node_heartbeat.interval_seconds"
        ):
            Config.load(yaml_path)

    @staticmethod
    def _heartbeat_yaml(tmp_path, interval: str):
        return _write_yaml(
            tmp_path,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {{}}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              node_heartbeat:
                enabled: true
                interval_seconds: {interval}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

    @pytest.mark.parametrize(
        "interval",
        [
            "0",
            "0.999",
            "30.001",
            "31",
            "3600",
            ".nan",
            ".inf",
            "-.inf",
            "1" + "0" * 400,
        ],
    )
    def test_gateway_node_heartbeat_interval_outside_one_to_thirty_is_refused(
        self, tmp_path, interval
    ):
        """runtime-config/v2 bounds the interval to 1-30 s; never clamped."""
        yaml_path = self._heartbeat_yaml(tmp_path, interval)
        with pytest.raises(ConfigValidationError, match="must be between 1 and 30"):
            Config.load(yaml_path)

    @pytest.mark.parametrize("interval", ["true", "false", '"30"', '"1e1"', "null"])
    def test_gateway_node_heartbeat_interval_boolean_is_refused(
        self, tmp_path, interval
    ):
        yaml_path = self._heartbeat_yaml(tmp_path, interval)
        with pytest.raises(ConfigValidationError, match="must be a number"):
            Config.load(yaml_path)

    @pytest.mark.parametrize(
        ("interval", "expected"), [("1", 1.0), ("15.5", 15.5), ("30", 30.0)]
    )
    def test_gateway_node_heartbeat_interval_bounds_are_inclusive(
        self, tmp_path, interval, expected
    ):
        cfg = Config.load(self._heartbeat_yaml(tmp_path, interval))
        assert cfg.gateway.node_heartbeat["interval_seconds"] == expected

    def test_gateway_tls_keyfile_requires_certfile(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://broker.local
              tls:
                enabled: true
                keyfile: /etc/ori/certs/runtime.key
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.tls.certfile"):
            Config.load(yaml_path)

    def test_gateway_tls_key_password_requires_keyfile(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://broker.local
              tls:
                enabled: true
                certfile: /etc/ori/certs/runtime.crt
                keyfile_password_env: MQTT_KEY_PASSWORD
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.tls.keyfile"):
            Config.load(yaml_path)

    def test_gateway_tls_drops_insecure_skip_verify(self, tmp_path, caplog):
        """A legacy document's flag is dropped and reported, never honoured."""
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://broker.local
              tls:
                enabled: true
                insecure_skip_verify: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with caplog.at_level(logging.WARNING, logger="ori.config"):
            cfg = Config.load(yaml_path)
        assert "insecure_skip_verify" not in cfg.gateway.tls
        assert "gateway.tls.insecure_skip_verify dropped (malformed)" in caplog.text

    def test_gateway_auth_requires_secret_env_when_enabled(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              auth:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(
            ConfigValidationError, match="gateway.auth.shared_secret_env"
        ):
            Config.load(yaml_path)

    def test_gateway_auth_rejects_duplicate_previous_secret_env(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
                previous_shared_secret_env: GATEWAY_SHARED_SECRET
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="previous_shared_secret_env"):
            Config.load(yaml_path)

    def test_gateway_encryption_requires_auth_enabled(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.auth.enabled"):
            Config.load(yaml_path)

    def test_gateway_encryption_loads_when_auth_enabled(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        cfg = Config.load(yaml_path)

        assert cfg.gateway.auth["enabled"] is True
        assert cfg.gateway.encryption["enabled"] is True

    def test_non_loopback_gateway_warns_in_development(self, tmp_path, caplog):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with caplog.at_level("WARNING"):
            cfg = Config.load(yaml_path)

        assert cfg.gateway.enabled is True
        assert any(
            "non-loopback gateway broker is missing hardening" in record.message
            for record in caplog.records
        )

    def test_non_loopback_gateway_fails_in_production(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(
            ConfigValidationError, match="production posture requires gateway"
        ):
            Config.load(yaml_path)

    def test_an_in_memory_database_refuses_gateway_auth_in_production(self, tmp_path):
        """Senders: the gateway signing clock must outlive a restart.

        No document can name the store, so the posture check is driven
        directly: it stays a boundary for any caller that passes one.
        """
        from dataclasses import replace

        from ori.config._posture import validate_production_security_posture

        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://127.0.0.1:1883
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills:
                require_signed: true
            """,
        )
        cfg = Config.load(yaml_path)

        with pytest.raises(
            ConfigValidationError, match="signing clock must be durable"
        ):
            validate_production_security_posture(
                device=replace(cfg.device, deployment_profile="production"),
                gateway=cfg.gateway,
                actions=cfg.actions,
                security=cfg.security,
                state=cfg.state,
                database_path=":memory:",
                config_signature_verified=True,
            )

    def test_gateway_auth_bounds_must_be_positive(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
                max_clock_skew_ms: 999
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="max_clock_skew_ms"):
            Config.load(yaml_path)

    def test_gateway_reasoning_timeout_must_be_at_least_100ms(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              reasoning:
                enabled: true
                timeout_ms: 50
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.reasoning.timeout_ms"):
            Config.load(yaml_path)

    def test_gateway_reasoning_timeout_must_be_integer(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://broker.local
              reasoning:
                enabled: true
                timeout_ms: not-a-number
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.reasoning.timeout_ms"):
            Config.load(yaml_path)

    def test_actions_primary_channel(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert cfg.actions.primary_alert_channel == "sms"
        assert cfg.actions.alert_outbox["retry_interval_minutes"] == pytest.approx(0.5)
        assert cfg.actions.alert_outbox["max_non_tier_d_attempts"] == 10
        assert cfg.actions.alert_outbox["tier_d_critical_warning_threshold"] == 3
        assert cfg.actions.alert_outbox["batch_size"] == 50
        assert cfg.actions.setup_notifications == {
            "enabled": True,
            "channels": ["primary"],
        }

    def test_setup_notifications_config(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: test-device
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: ""
              model_path: ""
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              setup_notifications:
                enabled: true
                channels: [primary, whatsapp, sms, sms]
              sms:
                enabled: false
            """,
        )

        cfg = Config.load(yaml_path)

        assert cfg.actions.setup_notifications == {
            "enabled": True,
            "channels": ["primary", "whatsapp", "sms"],
        }

    def test_setup_notifications_rejects_invalid_channel(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: test-device
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: ""
              model_path: ""
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              setup_notifications:
                enabled: true
                channels: [telegram]
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="setup_notifications.channels"):
            Config.load(yaml_path)

    def test_alert_outbox_config_defaults(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: test-device
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: ""
              model_path: ""
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        cfg = Config.load(yaml_path)

        assert cfg.actions.alert_outbox == {
            "retry_interval_minutes": 0.5,
            "max_non_tier_d_attempts": 10,
            "tier_d_critical_warning_threshold": 3,
            "batch_size": 50,
        }
        assert cfg.actions.setup_notifications == {
            "enabled": False,
            "channels": ["primary"],
        }

    @pytest.mark.parametrize(
        ("field", "value", "message"),
        [
            ("retry_interval_minutes", 0, "retry_interval_minutes"),
            ("max_non_tier_d_attempts", 0, "max_non_tier_d_attempts"),
            (
                "tier_d_critical_warning_threshold",
                0,
                "tier_d_critical_warning_threshold",
            ),
            ("batch_size", 0, "batch_size"),
            ("batch_size", 1001, "batch_size"),
            ("batch_size", "not-a-number", "batch_size"),
        ],
    )
    def test_alert_outbox_config_rejects_invalid_values(
        self, tmp_path, field, value, message
    ):
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: test-device
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: ""
              model_path: ""
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              alert_outbox:
                {field}: {value}
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match=message):
            Config.load(yaml_path)

    def test_actions_relay(self):
        cfg = Config.load(EXAMPLE_YAML)
        relay = cfg.actions.relay
        assert relay["enabled"] is False
        assert "gpio_pin" not in relay

    def test_raw_preserved(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert "device" in cfg.raw
        assert "sensors" in cfg.raw

    def test_hal_external_watchdog_defaults(self):
        cfg = Config.load(EXAMPLE_YAML)
        ext = cfg.hal.external_watchdog
        assert ext["enabled"] is False
        assert ext["gpio_pin"] == 17
        assert ext["ping_interval_s"] == 30
        status = cfg.hal.status_signaling
        assert status["enabled"] is False
        assert status["power_led_pin"] == 17
        assert status["relay_led_pin"] == 27
        assert status["network_led_pin"] == 22
        assert status["health_led_pin"] == 23
        assert status["buzzer_pin"] == 24
        assert status["tick_ms"] == 100

    def test_health_socket_defaults(self):
        cfg = Config.load(EXAMPLE_YAML)
        assert cfg.health_socket["enabled"] is True
        assert cfg.health_socket["path"] == "/run/ori/health.sock"
        assert cfg.health_socket["mode"] == 0o660

    def test_security_remote_commands_defaults(self):
        cfg = Config.load(EXAMPLE_YAML)
        remote = cfg.security["remote_commands"]
        skills = cfg.security["skills"]
        assert cfg.security["enforce_production_posture"] is False
        assert remote["enabled"] is False
        assert remote["hmac_secret_env"] == "ORI_REMOTE_COMMAND_HMAC_SECRET"
        assert remote["previous_hmac_secret_env"] == ""
        assert remote["max_skew_seconds"] == 300
        assert remote["allow_unlisted_senders"] is False
        assert remote["allowed_senders"] == {
            "sms": ["+2340000000000"],
            "whatsapp": ["whatsapp:+2340000000000"],
        }
        lockout = remote["lockout"]
        assert lockout["risk_window_ms"] == 3_600_000
        assert lockout["state_stale_after_ms"] == 3_600_000
        assert lockout["incident_sender_limit"] == 50
        assert lockout["elevated_incident_threshold"] == 1
        assert lockout["critical_incident_threshold"] == 3
        assert lockout["elevated_rejection_threshold"] == 5
        assert lockout["critical_rejection_threshold"] == 15
        assert lockout["enforcement_enabled"] is False
        assert skills["require_signed"] is False

    def test_security_skills_require_signed_parses_truthy(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills:
                require_signed: "yes"
            """,
        )

        cfg = Config.load(yaml_path)

        assert cfg.security["skills"]["require_signed"] is True

    def test_security_skills_rejects_non_mapping(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="security.skills"):
            Config.load(yaml_path)

    def test_signed_config_verifies_with_env_trust_anchor(self, tmp_path, monkeypatch):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        yaml_path = _write_yaml(
            tmp_path,
            _sign_config_yaml(
                """
                device:
                  id: dev-01
                  name: Test
                  location: Lagos
                sensors: []
                skills: []
                reasoning: {}
                gateway: {}
                actions:
                  primary_alert_channel: sms
                  sms:
                    enabled: false
                security:
                  config_signature:
                    require_signed: true
                """,
                private_key,
            ),
        )

        cfg = Config.load(yaml_path)

        assert cfg.security["config_signature"]["verified"] is True
        assert cfg.security["config_signature"]["required"] is True
        assert (
            cfg.security["config_signature"]["signer_id"] == "product-provisioning-test"
        )
        assert cfg.security["config_signature"]["signed_at_ms"] == 1_800_000_000_000

    def test_config_load_refuses_a_signature_from_a_published_key(
        self, tmp_path, monkeypatch
    ):
        """A published key must not admit a configuration through the real loader.

        A provisioning document declares every sensor and actuator binding, and
        production posture requires a verified signature -- so a key anyone can
        sign with would satisfy a mandated control while choosing what runs.
        """
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

        published = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5" * 64))
        raw_public = published.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert raw_public in PUBLISHED_TEST_KEYS, "this test needs a refused key"
        monkeypatch.setenv(
            "ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64",
            base64.b64encode(raw_public).decode("ascii"),
        )

        yaml_path = _write_yaml(
            tmp_path,
            _sign_config_yaml(
                """
                device:
                  id: dev-01
                  name: Test
                  location: Lagos
                sensors: []
                skills: []
                reasoning: {}
                gateway: {}
                actions:
                  primary_alert_channel: sms
                  sms:
                    enabled: false
                  relay:
                    enabled: false
                    gpio_pin: 26
                security:
                  config_signature:
                    require_signed: true
                """,
                published,
            ),
        )

        with pytest.raises(ConfigValidationError) as refusal:
            Config.load(yaml_path)
        assert "private seed is published" in str(refusal.value)
        assert "ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64" in str(refusal.value)

    def test_signed_config_is_checked_before_env_expansion(self, tmp_path, monkeypatch):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        monkeypatch.setenv("DEVICE_NAME_FROM_ENV", "Expanded Device Name")
        yaml_path = _write_yaml(
            tmp_path,
            _sign_config_yaml(
                """
                device:
                  id: dev-01
                  name: ${DEVICE_NAME_FROM_ENV}
                  location: Lagos
                sensors: []
                skills: []
                reasoning: {}
                gateway: {}
                actions:
                  primary_alert_channel: sms
                  sms:
                    enabled: false
                security:
                  config_signature:
                    require_signed: true
                """,
                private_key,
            ),
        )

        cfg = Config.load(yaml_path)

        assert cfg.device.name == "Expanded Device Name"
        assert cfg.security["config_signature"]["verified"] is True

    def test_config_signature_tamper_fails_closed(self, tmp_path, monkeypatch):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        signed = _sign_config_yaml(
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              config_signature:
                require_signed: true
            """,
            private_key,
        ).replace("location: Lagos", "location: Tampered")
        yaml_path = _write_yaml(tmp_path, signed)

        with pytest.raises(
            ConfigValidationError, match="signature verification failed"
        ):
            Config.load(yaml_path)

    def test_present_config_signature_is_always_verified(self, tmp_path, monkeypatch):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        signed = _sign_config_yaml(
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              config_signature:
                require_signed: false
            """,
            private_key,
        ).replace("name: Test", "name: Tampered")
        yaml_path = _write_yaml(tmp_path, signed)

        with pytest.raises(
            ConfigValidationError, match="signature verification failed"
        ):
            Config.load(yaml_path)

    def test_required_config_signature_rejects_unsigned_config(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              config_signature:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="missing config_signature"):
            Config.load(yaml_path)

    def test_env_can_require_signed_config_even_if_yaml_does_not(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ORI_CONFIG_REQUIRE_SIGNED", "true")
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="missing config_signature"):
            Config.load(yaml_path)

    def test_signed_config_requires_external_trust_anchor(self, tmp_path):
        private_key, _ = _ed25519_keypair()
        yaml_path = _write_yaml(
            tmp_path,
            _sign_config_yaml(
                """
                device:
                  id: dev-01
                  name: Test
                  location: Lagos
                sensors: []
                skills: []
                reasoning: {}
                gateway: {}
                actions:
                  primary_alert_channel: sms
                  sms:
                    enabled: false
                security:
                  config_signature:
                    require_signed: true
                """,
                private_key,
            ),
        )

        with pytest.raises(ConfigValidationError, match="trust anchor env"):
            Config.load(yaml_path)

    def test_rejects_invalid_deployment_profile(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: prod
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="deployment_profile"):
            Config.load(yaml_path)

    def test_production_posture_requires_signed_skills(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills:
                require_signed: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="require_signed"):
            Config.load(yaml_path)

    def test_staging_profile_enforces_production_posture(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: staging
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills:
                require_signed: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="require_signed"):
            Config.load(yaml_path)

    def test_production_profile_cannot_disable_posture_enforcement(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: false
              skills:
                require_signed: false
            """,
        )

        with pytest.raises(ConfigValidationError, match="require_signed"):
            Config.load(yaml_path)

    def test_the_log_and_evidence_paths_anchor_to_the_config(
        self, tmp_path, monkeypatch
    ):
        """The service works in a runtime directory, not where it keeps state.

        The evidence key is sealed on first use, so a second working directory
        would seal a second device identity for one device.
        """
        home = tmp_path / "data"
        home.mkdir()
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            logging:
              file: ori.log
            evidence:
              enabled: false
            """,
        )
        monkeypatch.chdir(elsewhere)

        cfg = Config.load(yaml_path)

        assert cfg.logging.file == str(home / "ori.log")
        assert cfg.evidence.db_path == str(home / "ori_evidence.db")
        assert cfg.evidence.key_path == str(home / "ori_evidence.key")

    def test_an_absolute_log_path_is_left_alone(self, tmp_path):
        mount = tmp_path / "mount"
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {{}}
            gateway: {{}}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            logging:
              file: {mount / "ori.log"}
            """,
        )

        cfg = Config.load(yaml_path)

        assert cfg.logging.file == str(mount / "ori.log")

    def test_every_relative_filesystem_setting_anchors_to_the_config(
        self, tmp_path, monkeypatch
    ):
        """The unit works in a runtime directory systemd empties on every stop.

        A health socket bound there is unreachable, and a TLS material path
        resolved there is a file the broker connection will not find.
        """
        home = tmp_path / "data"
        home.mkdir()
        elsewhere = tmp_path / "runtime-dir"
        elsewhere.mkdir()
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
              model_path: models
            gateway:
              enabled: false
              broker_url: ""
              tls:
                enabled: false
                ca_certfile: tls/ca.pem
                certfile: tls/client.pem
                keyfile: tls/client.key
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            health_socket:
              enabled: true
              path: health.sock
            """,
        )
        monkeypatch.chdir(elsewhere)

        cfg = Config.load(yaml_path)

        assert cfg.health_socket["path"] == str(home / "health.sock")
        assert cfg.gateway.tls["ca_certfile"] == str(home / "tls" / "ca.pem")
        assert cfg.gateway.tls["certfile"] == str(home / "tls" / "client.pem")
        assert cfg.gateway.tls["keyfile"] == str(home / "tls" / "client.key")
        assert cfg.reasoning.model_path == str(home / "models")

    def test_absolute_filesystem_settings_are_left_alone(self, tmp_path):
        mount = tmp_path / "mount"
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
              model_path: {mount / "models"}
            gateway: {{}}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            health_socket:
              enabled: true
              path: {mount / "health.sock"}
            """,
        )

        cfg = Config.load(yaml_path)

        assert cfg.health_socket["path"] == str(mount / "health.sock")
        assert cfg.reasoning.model_path == str(mount / "models")

    def _device_config(self, home, *, sensors: str = "", gsm: str = "") -> str:
        home.mkdir(exist_ok=True)
        return _write_yaml(
            home,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors:{sensors or " []"}
            skills: []
            reasoning: {{}}
            gateway: {{}}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
{gsm}
            """,
        )

    @pytest.mark.parametrize("path", ["~/dev/ttyUSB0", "~nouser_zz/dev/x"])
    @pytest.mark.parametrize(
        ("protocol", "sensor_type", "key", "field"),
        [
            ("serial", "energy_kwh", "port", "sensors[0] (id='meter').port"),
            (
                "usb_serial",
                "usb_energy",
                "device_path",
                "sensors[0] (id='meter').device_path",
            ),
            ("smart", "drive_temp_celsius", "device", "sensors[0] (id='meter').device"),
            (None, None, "port", "actions.sms.gsm.port"),
        ],
    )
    def test_a_device_path_beginning_with_a_tilde_is_refused(
        self, tmp_path, path, protocol, sensor_type, key, field
    ):
        """It is not expanded where the device is opened, and the service
        user's home is often unset, so it is not an absolute path."""
        if protocol is None:
            yaml_path = self._device_config(
                tmp_path / "data",
                gsm=f"""                transport: gsm
                gsm:
                  enabled: true
                  port: '{path}'""",
            )
        else:
            yaml_path = self._device_config(
                tmp_path / "data",
                sensors=f"""
              - id: meter
                type: {sensor_type}
                protocol: {protocol}
                poll_interval_ms: 60000
                {key}: '{path}'""",
            )

        with pytest.raises(
            ConfigValidationError, match="absolute device path"
        ) as refusal:
            Config.load(yaml_path)
        assert field in str(refusal.value)

    def test_a_relative_serial_port_is_refused(self, tmp_path, monkeypatch):
        """It names a node the host owns, not a file beside the config.

        Anchoring it would invent a device path; leaving it relative would make
        it follow a runtime directory systemd empties on every stop.
        """
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: meter
                type: energy_kwh
                protocol: serial
                poll_interval_ms: 1000
                port: ttyUSB0""",
        )
        monkeypatch.chdir(tmp_path)

        with pytest.raises(ConfigValidationError, match="absolute device path"):
            Config.load(yaml_path)

    def test_a_serial_port_may_not_be_a_url(self, tmp_path):
        """`serial` opens with `Serial()`, which takes a port name only.

        Admitting one here would move the failure to the first read.
        """
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: meter
                type: energy_kwh
                protocol: serial
                poll_interval_ms: 1000
                port: socket://127.0.0.1:7000""",
        )

        with pytest.raises(ConfigValidationError, match="absolute device path"):
            Config.load(yaml_path)

    def test_a_usb_serial_device_path_may_be_a_url(self, tmp_path):
        """`usb_serial` hands anything with a scheme to `serial_for_url`."""
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: meter
                type: usb_energy
                protocol: usb_serial
                poll_interval_ms: 1000
                device_path: socket://127.0.0.1:7000""",
        )

        cfg = Config.load(yaml_path)

        assert cfg.sensors[0].metadata["device_path"] == "socket://127.0.0.1:7000"

    def test_an_absolute_device_path_is_taken_as_declared(self, tmp_path):
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: meter
                type: energy_kwh
                protocol: serial
                poll_interval_ms: 1000
                port: /dev/ttyUSB0""",
        )

        assert Config.load(yaml_path).sensors[0].metadata["port"] == "/dev/ttyUSB0"

    def test_a_relative_gsm_modem_port_is_refused(self, tmp_path, monkeypatch):
        """The modem is opened with `Serial()` too."""
        yaml_path = self._device_config(
            tmp_path / "data",
            gsm="""                transport: gsm
                gsm:
                  enabled: true
                  port: ttyAMA0""",
        )
        monkeypatch.chdir(tmp_path)

        with pytest.raises(ConfigValidationError, match="absolute device path"):
            Config.load(yaml_path)

    def test_a_relative_smart_device_is_refused(self, tmp_path, monkeypatch):
        """It reaches `smartctl` as an argv element, which takes a path."""
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: disk
                type: drive_temp_celsius
                protocol: smart
                poll_interval_ms: 60000
                device: disk0""",
        )
        monkeypatch.chdir(tmp_path)

        with pytest.raises(ConfigValidationError, match="absolute device path"):
            Config.load(yaml_path)

    def test_a_smart_device_that_would_arrive_as_an_option_is_refused(self, tmp_path):
        """`smartctl` would read a leading dash as one of its own flags."""
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: disk
                type: drive_temp_celsius
                protocol: smart
                poll_interval_ms: 60000
                device: -d""",
        )

        with pytest.raises(ConfigValidationError, match="absolute device path"):
            Config.load(yaml_path)

    def test_an_absolute_smart_device_is_taken_as_declared(self, tmp_path):
        yaml_path = self._device_config(
            tmp_path / "data",
            sensors="""
              - id: disk
                type: drive_temp_celsius
                protocol: smart
                poll_interval_ms: 60000
                device: /dev/sda""",
        )

        assert Config.load(yaml_path).sensors[0].metadata["device"] == "/dev/sda"

    @pytest.mark.parametrize(
        "placement",
        [
            "                mqtt:\n                  tls:\n                    ca_certfile: tls/ca.pem",
            "                mqtt_tls_ca_certfile: tls/ca.pem",
            "                tls_ca_certfile: tls/ca.pem",
            "                mqtt:\n                  mqtt_tls_ca_certfile: tls/ca.pem",
            "                mqtt:\n                  tls_ca_certfile: tls/ca.pem",
        ],
    )
    def test_every_accepted_tls_spelling_anchors(
        self, placement: str, tmp_path, monkeypatch
    ):
        """Whichever spelling an operator used, the value must be anchored.

        The schema canonicalises the deprecated spellings into `mqtt.tls.*`
        before the anchoring runs. This holds that path end to end, so a change
        that stopped canonicalising would surface here rather than as material
        resolved against a runtime directory systemd empties on every stop.
        """
        home = tmp_path / "data"
        yaml_path = self._device_config(
            home,
            sensors=f"""
              - id: broker
                type: temperature
                protocol: mqtt
                poll_interval_ms: 1000
                broker_host: 127.0.0.1
                topic: sensors/temp
{placement}""",
        )
        monkeypatch.chdir(tmp_path)

        cfg = Config.load(yaml_path)

        found = json.dumps(cfg.sensors[0].metadata)
        assert str(home / "tls" / "ca.pem") in found
        assert '"tls/ca.pem"' not in found

    @pytest.mark.parametrize(
        "retired",
        [
            'database:\n  path: ":memory:"',
            "database:\n  path: /mnt/elsewhere/ori_state.db",
            "database: {}",
            "evidence:\n  enabled: false\n  db_path: /mnt/elsewhere/ev.db",
            "evidence:\n  enabled: false\n  key_path: /mnt/elsewhere/ev.key",
        ],
        ids=["memory", "absolute", "empty", "evidence-db", "evidence-key"],
    )
    def test_a_legacy_document_never_chooses_where_state_lives(
        self, tmp_path, caplog, retired
    ):
        """runtime-config/v2 retires the keys: the layout fixes the locations.

        A legacy document has them dropped and reported under Migration, and
        the store, chain and key stay beside the configuration.
        """
        body = textwrap.dedent(
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """
        )
        yaml_path = _write_yaml(tmp_path, body + retired + "\n")

        with caplog.at_level(logging.WARNING, logger="ori.config"):
            cfg = Config.load(yaml_path)

        assert cfg.database_path == str(tmp_path / "ori_state.db")
        assert cfg.evidence.db_path == str(tmp_path / "ori_evidence.db")
        assert cfg.evidence.key_path == str(tmp_path / "ori_evidence.key")
        dropped = (
            retired.split(":")[0]
            if "evidence" not in retired
            else ("evidence.db_path" if "db_path" in retired else "evidence.key_path")
        )
        warned = "\n".join(r.getMessage() for r in caplog.records)
        assert f"{dropped} dropped" in warned

    def test_a_store_only_the_working_directory_could_find_is_reported(
        self, tmp_path, monkeypatch, caplog
    ):
        """Coming up on an empty store would strand the binding in the old one.

        Reported and not refused: a file of that name in the working directory
        is a coincidence as often as it is this device's store.
        """
        home = tmp_path / "data"
        home.mkdir()
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "ori_state.db").write_bytes(b"")
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )
        monkeypatch.chdir(elsewhere)

        with caplog.at_level(logging.WARNING, logger="ori.config"):
            cfg = Config.load(yaml_path)

        assert cfg.database_path == str(home / "ori_state.db")
        warned = "\n".join(
            r.getMessage() for r in caplog.records if r.levelname == "WARNING"
        )
        assert str(elsewhere / "ori_state.db") in warned
        assert str(home / "ori_state.db") in warned

    def test_the_ambiguity_warning_escapes_the_names_it_reports(
        self, tmp_path, monkeypatch, caplog
    ):
        """This warning reaches a terminal and a log line like any refusal."""
        home = tmp_path / "data"
        home.mkdir()
        elsewhere = tmp_path / "cwd\x1b[2K\nFORGED"
        elsewhere.mkdir()
        (elsewhere / "ori_state.db").write_bytes(b"")
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )
        monkeypatch.chdir(elsewhere)

        with caplog.at_level(logging.WARNING, logger="ori.config"):
            Config.load(yaml_path)

        warned = "\n".join(
            r.getMessage() for r in caplog.records if r.levelname == "WARNING"
        )
        assert "\x1b[2K" not in warned
        assert "\nFORGED" not in warned
        assert "\\x1b[2K" in warned

    def test_each_name_the_ambiguity_warning_reports_is_escaped(
        self, tmp_path, monkeypatch, caplog
    ):
        """One hostile argument cannot prove the other is escaped.

        The warning names where the store resolved to and where a file of that
        name was found; both directories are hostile here.
        """
        home = tmp_path / "data\x1b[2KRESOLVED"
        home.mkdir()
        elsewhere = tmp_path / "cwd\x1b[2KLEGACY"
        elsewhere.mkdir()
        (elsewhere / "ori_state.db").write_bytes(b"")
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )
        monkeypatch.chdir(elsewhere)

        with caplog.at_level(logging.WARNING, logger="ori.config"):
            Config.load(yaml_path)

        warned = "\n".join(
            r.getMessage() for r in caplog.records if r.levelname == "WARNING"
        )
        assert "\x1b[2K" not in warned
        for fragment in ("RESOLVED", "LEGACY"):
            assert f"\\x1b[2K{fragment}" in warned, fragment

    def test_a_store_beside_the_config_is_used_without_complaint(
        self, tmp_path, monkeypatch, caplog
    ):
        """The report fires on ambiguity alone, not on every relative path."""
        home = tmp_path / "data"
        home.mkdir()
        (home / "ori_state.db").write_bytes(b"")
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "ori_state.db").write_bytes(b"")
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )
        monkeypatch.chdir(elsewhere)

        with caplog.at_level(logging.WARNING, logger="ori.config"):
            cfg = Config.load(yaml_path)

        assert cfg.database_path == str(home / "ori_state.db")
        assert not [r for r in caplog.records if "state store" in r.getMessage()]

    def test_a_relative_store_path_resolves_beside_the_config(
        self, tmp_path, monkeypatch
    ):
        """Otherwise the store a command opens depends on where it was run."""
        home = tmp_path / "data"
        home.mkdir()
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        yaml_path = _write_yaml(
            home,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            """,
        )
        monkeypatch.chdir(elsewhere)

        assert Config.load(yaml_path).database_path == str(home / "ori_state.db")

    def _encrypted_posture_config(self, home, prefix, monkeypatch):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        return _write_yaml(
            home,
            _sign_config_yaml(
                f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {{}}
            gateway: {{}}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              config_signature:
                require_signed: true
              skills:
                require_signed: true
            state:
              encryption:
                mode: filesystem_required
                encrypted_path_prefixes:
                  - "{prefix}"
            """,
                private_key,
            ),
        )

    def test_the_encrypted_store_requirement_is_met_from_any_directory(
        self, tmp_path, monkeypatch
    ):
        """A config inside the encrypted prefix declares an encrypted store."""
        encrypted_dir = tmp_path / "encrypted"
        encrypted_dir.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        yaml_path = self._encrypted_posture_config(
            encrypted_dir, encrypted_dir, monkeypatch
        )
        monkeypatch.chdir(outside)

        cfg = Config.load(yaml_path)

        assert cfg.database_path == str(encrypted_dir / "ori_state.db")

    def test_standing_in_the_encrypted_directory_does_not_satisfy_the_requirement(
        self, tmp_path, monkeypatch
    ):
        """The gate is a fact about the declared store, not about the caller."""
        encrypted_dir = tmp_path / "encrypted"
        encrypted_dir.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        yaml_path = self._encrypted_posture_config(outside, encrypted_dir, monkeypatch)
        monkeypatch.chdir(encrypted_dir)

        with pytest.raises(ConfigValidationError, match="encrypted_path_prefixes"):
            Config.load(yaml_path)

    def test_production_posture_allows_loopback_gateway_without_site_tls(
        self, tmp_path, monkeypatch
    ):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        encrypted_dir = tmp_path / "encrypted"
        encrypted_dir.mkdir()
        yaml_path = _write_yaml(
            encrypted_dir,
            _sign_config_yaml(
                f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {{}}
            gateway:
              enabled: true
              broker_url: mqtt://127.0.0.1:1883
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              config_signature:
                require_signed: true
              skills:
                require_signed: true
            state:
              encryption:
                mode: filesystem_required
                encrypted_path_prefixes:
                  - "{encrypted_dir}"
            """,
                private_key,
            ),
        )

        cfg = Config.load(yaml_path)

        assert cfg.gateway.enabled is True
        assert cfg.gateway.broker_url == "mqtt://127.0.0.1:1883"
        assert cfg.database_path == str(encrypted_dir / "ori_state.db")

    def test_production_posture_requires_auth_for_loopback_gateway(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://127.0.0.1:1883
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.auth.enabled: true"):
            Config.load(yaml_path)

    def test_production_posture_rejects_gateway_broker_without_hostname(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        # Now rejected by endpoint parsing rather than by the posture check, so
        # a hostless broker fails for any enabled gateway rather than only under
        # production posture. The message comes from the shared parser.
        with pytest.raises(ConfigValidationError, match="include a broker host"):
            Config.load(yaml_path)

    def test_enabled_gateway_rejects_hostless_broker_in_any_profile(self, tmp_path):
        """The endpoint must be usable before posture is considered."""
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: development
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://
            """,
        )

        with pytest.raises(ConfigValidationError, match="include a broker host"):
            Config.load(yaml_path)

    def test_production_posture_rejects_plain_non_loopback_gateway(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtt://192.168.1.10:1883
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway TLS"):
            Config.load(yaml_path)

    def test_production_posture_rejects_gateway_without_auth(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://broker.local:8883
              encryption:
                enabled: false
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.auth.enabled"):
            Config.load(yaml_path)

    def test_production_posture_rejects_gateway_without_encryption(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://broker.local:8883
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="gateway.encryption.enabled"):
            Config.load(yaml_path)

    def test_production_posture_rejects_gateway_without_broker_posture(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://operator:secret@broker.local:8883
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="broker_posture"):
            Config.load(yaml_path)

    def test_production_posture_rejects_gateway_without_broker_credentials(
        self, tmp_path
    ):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway:
              enabled: true
              broker_url: mqtts://broker.local:8883
              broker_posture:
                deployment_check: required
                anonymous_access: disabled
                require_credentials: true
                acl_policy: per_device_required
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="username and password"):
            Config.load(yaml_path)

    def test_production_posture_rejects_public_token_only_sms_webhook(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              operator_contact: "+2348000000001"
              sms:
                enabled: true
                transport: ip
                AT_API_KEY: "key"
                AT_USERNAME: "user"
                incoming_webhook:
                  enabled: true
                  host: "0.0.0.0"
                  allowed_source_cidrs:
                    - "203.0.113.0/24"
                  token: "token"
                  signature:
                    mode: token_only
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="token_only"):
            Config.load(yaml_path)

    def test_production_posture_rejects_public_sms_webhook_without_source_cidrs(
        self, tmp_path
    ):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              operator_contact: "+2348000000001"
              sms:
                enabled: true
                transport: ip
                AT_API_KEY: "key"
                AT_USERNAME: "user"
                incoming_webhook:
                  enabled: true
                  host: "0.0.0.0"
                  token: "token"
                  signature:
                    mode: token_and_hmac
                    shared_secret: "hmac-secret"
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="allowed_source_cidrs"):
            Config.load(yaml_path)

    def test_production_posture_treats_empty_sms_webhook_host_as_public(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              operator_contact: "+2348000000001"
              sms:
                enabled: true
                transport: ip
                AT_API_KEY: "key"
                AT_USERNAME: "user"
                incoming_webhook:
                  enabled: true
                  host: ""
                  token: "token"
                  signature:
                    mode: token_and_hmac
                    shared_secret: "hmac-secret"
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="allowed_source_cidrs"):
            Config.load(yaml_path)

    def test_production_posture_rejects_remote_command_test_allowlist(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
              remote_commands:
                enabled: true
                allow_unlisted_senders: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="allow_unlisted_senders"):
            Config.load(yaml_path)

    def test_production_posture_rejects_plaintext_state_store(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="state.encryption.mode"):
            Config.load(yaml_path)

    def test_state_encryption_rejects_relative_encrypted_prefix(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            state:
              encryption:
                mode: filesystem_required
                encrypted_path_prefixes:
                  - "relative/encrypted"
            """,
        )

        with pytest.raises(ConfigValidationError, match="absolute paths"):
            Config.load(yaml_path)

    def test_state_encryption_rejects_root_encrypted_prefix(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            state:
              encryption:
                mode: filesystem_required
                encrypted_path_prefixes:
                  - "/"
            """,
        )

        with pytest.raises(ConfigValidationError, match="root path"):
            Config.load(yaml_path)

    def test_production_posture_rejects_state_store_outside_encrypted_prefix(
        self, tmp_path
    ):
        encrypted_dir = tmp_path / "encrypted"
        encrypted_dir.mkdir()
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {{}}
            gateway: {{}}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              skills:
                require_signed: true
            state:
              encryption:
                mode: filesystem_required
                encrypted_path_prefixes:
                  - "{encrypted_dir}"
            """,
        )

        with pytest.raises(ConfigValidationError, match="the state store"):
            Config.load(yaml_path)

    def test_production_posture_accepts_state_store_marker_file(
        self, tmp_path, monkeypatch
    ):
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        marker = tmp_path / ".ori-encrypted-volume"
        marker.write_text("ok", encoding="utf-8")
        yaml_path = _write_yaml(
            tmp_path,
            _sign_config_yaml(
                f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {{}}
            gateway: {{}}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              enforce_production_posture: true
              config_signature:
                require_signed: true
              skills:
                require_signed: true
            state:
              encryption:
                mode: filesystem_required
                marker_file: "{marker}"
            """,
                private_key,
            ),
        )

        cfg = Config.load(yaml_path)

        assert cfg.state.encryption.marker_file == str(marker)

    @pytest.mark.parametrize(
        "contact_line",
        [
            'operator_contact: "+2348000000001"',
            'operator_contact: ""',
            "operator_contact: '${ORI_TEST_NEVER_SET_CONTACT}'",
            'operator_contact: "changeme"',
            'operator_contact: "$OWNER_PHONE"',
            "",
        ],
        ids=["set", "empty", "uninterpolated", "not-a-number", "unbraced", "absent"],
    )
    def test_production_posture_accepts_hardened_site_config(
        self, tmp_path, monkeypatch, contact_line
    ):
        """Hardened, it starts only with an operator to propose Tier C to: SMS
        is enabled, and without operator_contact no proposal reaches anyone."""
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        encrypted_dir = tmp_path / "encrypted"
        encrypted_dir.mkdir()
        yaml_path = _write_yaml(
            encrypted_dir,
            _sign_config_yaml(
                f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {{}}
            gateway:
              enabled: true
              broker_url: mqtts://operator:secret@broker.local:8883
              broker_posture:
                deployment_check: required
                anonymous_access: disabled
                require_credentials: true
                acl_policy: per_device_required
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              {contact_line}
              sms:
                enabled: true
                transport: ip
                AT_API_KEY: "key"
                AT_USERNAME: "user"
                incoming_webhook:
                  enabled: true
                  host: "0.0.0.0"
                  allowed_source_cidrs:
                    - "203.0.113.0/24"
                  token: "token"
                  signature:
                    mode: token_and_hmac
                    shared_secret: "hmac-secret"
            security:
              config_signature:
                require_signed: true
              skills:
                require_signed: true
              remote_commands:
                enabled: true
                allow_unlisted_senders: false
                allowed_senders:
                  sms:
                    - "+2348012345678"
                lockout:
                  enforcement_enabled: true
            state:
              encryption:
                mode: filesystem_required
                encrypted_path_prefixes:
                  - "{encrypted_dir}"
            """,
                private_key,
            ),
        )

        if "+234" not in contact_line:
            with pytest.raises(
                ConfigValidationError, match="requires actions.operator_contact"
            ):
                Config.load(yaml_path)
            return
        cfg = Config.load(yaml_path)

        assert cfg.device.deployment_profile == "production"
        assert cfg.security["skills"]["require_signed"] is True
        assert cfg.gateway.broker_posture["acl_policy"] == "per_device_required"

    def test_gateway_message_secret_separate_from_remote_command_secret(self):
        cfg = Config.load(EXAMPLE_YAML)

        assert cfg.gateway.auth["shared_secret_env"] == "GATEWAY_SHARED_SECRET"
        assert (
            cfg.gateway.auth["shared_secret_env"]
            != cfg.security["remote_commands"]["hmac_secret_env"]
        )

    def test_security_remote_command_lockout_overrides(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                enabled: false
                lockout:
                  risk_window_ms: 120000
                  state_stale_after_ms: 240000
                  incident_sender_limit: 7
                  elevated_incident_threshold: 2
                  critical_incident_threshold: 4
                  elevated_rejection_threshold: 8
                  critical_rejection_threshold: 20
                  enforcement_enabled: true
            """,
        )

        cfg = Config.load(yaml_path)

        lockout = cfg.security["remote_commands"]["lockout"]
        assert lockout["risk_window_ms"] == 120_000
        assert lockout["state_stale_after_ms"] == 240_000
        assert lockout["incident_sender_limit"] == 7
        assert lockout["elevated_incident_threshold"] == 2
        assert lockout["critical_incident_threshold"] == 4
        assert lockout["elevated_rejection_threshold"] == 8
        assert lockout["critical_rejection_threshold"] == 20
        assert lockout["enforcement_enabled"] is True

    def test_production_remote_commands_require_lockout_enforcement(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_profile: production
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              config_signature:
                require_signed: false
              skills:
                require_signed: true
              remote_commands:
                enabled: true
                allow_unlisted_senders: false
                allowed_senders:
                  sms:
                    - "+2348012345678"
            """,
        )

        with pytest.raises(ConfigValidationError, match="lockout.enforcement_enabled"):
            Config.load(yaml_path)

    def test_remote_command_rejects_duplicate_previous_secret_env(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                enabled: true
                hmac_secret_env: ORI_REMOTE_COMMAND_HMAC_SECRET
                previous_hmac_secret_env: ORI_REMOTE_COMMAND_HMAC_SECRET
                allow_unlisted_senders: true
            """,
        )

        with pytest.raises(ConfigValidationError, match="previous_hmac_secret_env"):
            Config.load(yaml_path)

    def test_security_remote_command_allowed_senders_are_normalized(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                enabled: true
                hmac_secret_env: ORI_REMOTE_COMMAND_HMAC_SECRET
                allow_unlisted_senders: true
                allowed_senders:
                  sms:
                    - " +234 801 234 5678 "
                    - "+2348012345678"
                  whatsapp:
                    - " WhatsApp:+2348012345678 "
            """,
        )

        cfg = Config.load(yaml_path)

        remote = cfg.security["remote_commands"]
        assert remote["allow_unlisted_senders"] is True
        assert remote["allowed_senders"] == {
            "sms": ["+2348012345678"],
            "whatsapp": ["whatsapp:+2348012345678"],
        }


# ─── DeviceConfig validation ──────────────────────────────────────────────────


class TestDeviceValidation:
    @pytest.mark.parametrize(
        "device_id",
        [
            "bad id",
            "${OWNER_ID}",
            "{device}",
            "dev/01",
            "dev+",
            "dév-01",
            "a" * 129,
            '""',
        ],
        ids=[
            "space",
            "placeholder",
            "braces",
            "slash",
            "wildcard",
            "non-ascii",
            "129",
            "empty",
        ],
    )
    def test_rejects_id_outside_the_routing_pattern(self, tmp_path, device_id):
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: {device_id if device_id == '""' else repr(device_id)}
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        with pytest.raises(ConfigValidationError, match="device.id must be 1 to 128"):
            Config.load(yaml_path)

    @pytest.mark.parametrize("device_id", ["a" * 128, "site-a.edge_01", "0"])
    def test_accepts_id_inside_the_routing_pattern(self, tmp_path, device_id):
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: "{device_id}"
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        assert Config.load(yaml_path).device.id == device_id

    def test_rejects_missing_device_id(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        with pytest.raises(ConfigValidationError, match="device.id"):
            Config.load(yaml_path)

    def test_rated_capacity_is_not_a_device_setting(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert not hasattr(cfg.device, "rated_capacity_amps")

    def test_phone_deployment_type(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: phone-01
              name: Phone Gateway
              location: Lagos
              deployment_type: phone
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              relay:
                enabled: false
                gpio_pin: 26
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.device.deployment_type == "phone"

    def test_edge_node_deployment_type(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: edge-node-01
              name: Ori Edge Node
              location: Lagos
              deployment_type: edge_node
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              relay:
                enabled: true
                gpio_pin: 26
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.device.deployment_type == "edge_node"

    def test_invalid_device_timezone_falls_back_to_host_tz_env(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("TZ", "Europe/London")
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              timezone: Invalid/Timezone
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.device.timezone == "Europe/London"

    def test_missing_device_timezone_falls_back_to_host_tz_env(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("TZ", "America/New_York")
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.device.timezone == "America/New_York"

    def test_timezone_falls_back_to_utc_when_config_and_host_unavailable(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr("ori.config._device._detect_host_timezone", lambda: None)
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              timezone: Invalid/Timezone
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.device.timezone == "UTC"

    def test_rejects_invalid_deployment_type(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
              deployment_type: edge-phone
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        with pytest.raises(ConfigValidationError, match="deployment_type"):
            Config.load(yaml_path)

    def test_accepts_valid_country_code(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Nairobi
              country_code: ke
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.device.country_code == "KE"

    def test_rejects_invalid_country_code(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Test
              country_code: NGR
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        with pytest.raises(ConfigValidationError, match="country_code"):
            Config.load(yaml_path)


# ─── Security validation ──────────────────────────────────────────────────────


class TestSecurityValidation:
    def test_rejects_non_mapping_security(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security: []
            """,
        )

        with pytest.raises(ConfigValidationError, match="security"):
            Config.load(yaml_path)

    def test_rejects_invalid_remote_command_skew(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                enabled: true
                hmac_secret_env: ORI_REMOTE_COMMAND_HMAC_SECRET
                max_skew_seconds: -1
            """,
        )

        with pytest.raises(ConfigValidationError, match="max_skew_seconds"):
            Config.load(yaml_path)

    def test_rejects_invalid_remote_command_lockout_value(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                lockout:
                  risk_window_ms: -1
            """,
        )

        with pytest.raises(ConfigValidationError, match="risk_window_ms"):
            Config.load(yaml_path)

    def test_rejects_invalid_remote_command_allowed_senders(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                allowed_senders:
                  sms: "+2348012345678"
            """,
        )

        with pytest.raises(ConfigValidationError, match="allowed_senders.sms"):
            Config.load(yaml_path)

    def test_rejects_remote_command_lockout_critical_below_elevated(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning: {}
            gateway: {}
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
            security:
              remote_commands:
                lockout:
                  elevated_rejection_threshold: 10
                  critical_rejection_threshold: 5
            """,
        )

        with pytest.raises(ConfigValidationError, match="critical_rejection_threshold"):
            Config.load(yaml_path)


# ─── SensorConfig validation ──────────────────────────────────────────────────


class TestSensorValidation:
    def _base_yaml(self, sensors_block: str) -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors:
{sensors_block}
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
"""

    def _coap_sensor_yaml(self, uri: str, timeout_s: str = "") -> str:
        return (
            self._base_yaml(
                "  - id: coap-temp-01\n"
                "    type: temperature\n"
                "    protocol: coap\n"
                "    poll_interval_ms: 1000\n"
                f"    uri: {uri}\n"
                "    method: GET\n"
                "    json_path: metrics.temp_c\n"
                f"{timeout_s}"
            )
            + "  coap:\n"
            + "    enabled: false\n"
            + '    allowed_hosts: ["192.168.1.70"]\n'
        )

    def test_rejects_poll_interval_too_low(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: s1\n    type: ads1115_voltage\n    protocol: i2c\n    poll_interval_ms: 50"
            ),
        )
        with pytest.raises(ConfigValidationError, match="poll_interval_ms"):
            Config.load(yaml_path)

    def test_rejects_poll_interval_too_high(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: s1\n    type: ads1115_voltage\n    protocol: i2c\n    poll_interval_ms: 999999"
            ),
        )
        with pytest.raises(ConfigValidationError, match="poll_interval_ms"):
            Config.load(yaml_path)

    def test_accepts_boundary_poll_intervals(self, tmp_path):
        for ms in (100, 60_000):
            yaml_path = _write_yaml(
                tmp_path,
                self._base_yaml(
                    f"  - id: s1\n    type: ads1115_voltage\n    protocol: i2c\n    poll_interval_ms: {ms}"
                ),
            )
            cfg = Config.load(yaml_path)
            assert cfg.sensors[0].poll_interval_ms == ms

    def test_declared_protocol_fields_go_to_metadata(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: s1\n    type: ads1115_voltage\n    protocol: i2c\n"
                "    poll_interval_ms: 1000\n    address: 0x48\n    channel: 0"
            ),
        )
        cfg = Config.load(yaml_path)
        # YAML parses hex literals like 0x48 as integers (72)
        assert cfg.sensors[0].metadata == {"address": 0x48, "bus": 1, "channel": 0}

    def test_missing_type_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: s1\n    protocol: i2c\n    poll_interval_ms: 1000"
            ),
        )
        with pytest.raises(ConfigValidationError, match="type"):
            Config.load(yaml_path)

    def test_rejects_unknown_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: s1\n    type: voltage\n    protocol: unknown_proto\n    poll_interval_ms: 1000"
            ),
        )
        with pytest.raises(ConfigValidationError, match="unknown protocol"):
            Config.load(yaml_path)

    def test_accepts_growatt_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: inverter-battery\n    type: growatt_battery_soc\n    protocol: growatt\n    host: 192.168.1.50\n    serial: '123'\n    poll_interval_ms: 5000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "growatt"

    def test_accepts_solarman_modbus_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: inverter-grid\n"
                "    type: deye_grid_power\n"
                "    protocol: solarman_modbus\n"
                "    profile: deye_hybrid\n"
                "    host: 192.168.1.50\n"
                "    serial: '1234567890'\n"
                "    poll_interval_ms: 5000"
            ),
        )
        cfg = Config.load(yaml_path)

        assert cfg.sensors[0].protocol == "solarman_modbus"
        assert cfg.sensors[0].metadata["profile"] == "deye_hybrid"

    def test_accepts_usb_serial_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: mains-power\n    type: usb_power\n    protocol: usb_serial\n    device_path: /dev/ttyUSB0\n    poll_interval_ms: 2000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "usb_serial"

    def test_accepts_http_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: outdoor-temp\n    type: temperature\n    protocol: http\n    url: http://sensor.local/metrics\n    json_path: temperature\n    poll_interval_ms: 10000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "http"

    def test_accepts_victron_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: victron-battery\n    type: victron_battery_soc\n    protocol: victron\n    broker_host: 192.168.1.50\n    portal_id: abc\n    poll_interval_ms: 5000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "victron"

    def test_accepts_zigbee_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: living-room-temp\n    type: temperature\n    protocol: zigbee\n    broker_host: 192.168.1.50\n    topic: zigbee2mqtt/living-room\n    poll_interval_ms: 1000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "zigbee"

    def test_accepts_lorawan_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: field-temp\n    type: lorawan_temperature\n    protocol: lorawan\n    broker_host: 192.168.1.50\n    topic: v3/app/devices/up\n    poll_interval_ms: 5000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "lorawan"

    def test_accepts_mqtt_perception_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: ppe-hardhat-cam-01\n    type: ppe_hardhat_violation_score\n    protocol: mqtt_perception\n    broker_host: 192.168.1.50\n    topic: ori/perception/camera\n    poll_interval_ms: 1000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "mqtt_perception"

    def test_accepts_mqtt_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: chiller-supply\n    type: temperature\n    protocol: mqtt\n    broker_host: 192.168.1.50\n    topic: building/chiller/supply\n    poll_interval_ms: 1000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "mqtt"

    def test_accepts_opcua_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: plc-temperature\n    type: temperature\n    protocol: opcua\n    url: opc.tcp://plc.local:4840\n    node_id: ns=2;i=42\n    poll_interval_ms: 1000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "opcua"

    def test_accepts_smart_protocol(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  - id: drive-health\n    type: drive_temp_celsius\n    protocol: smart\n    device: /dev/disk0\n    poll_interval_ms: 60000"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "smart"

    def test_accepts_coap_protocol_with_required_fields(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
device:
  id: dev-01
  name: Test
  location: Lagos
sensors:
  - id: coap-temp-01
    type: temperature
    protocol: coap
    poll_interval_ms: 1000
    uri: coap://192.168.1.70/telemetry/temp
    method: GET
    json_path: metrics.temp_c
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
  coap:
    enabled: false
    allowed_hosts: ["192.168.1.70"]
""",
        )
        cfg = Config.load(yaml_path)
        assert cfg.sensors[0].protocol == "coap"
        assert cfg.sensors[0].metadata["uri"].startswith("coap://")

    def test_rejects_coap_sensor_without_uri(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
device:
  id: dev-01
  name: Test
  location: Lagos
sensors:
  - id: coap-temp-01
    type: temperature
    protocol: coap
    poll_interval_ms: 1000
    json_path: metrics.temp_c
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
  coap:
    enabled: false
    allowed_hosts: ["192.168.1.70"]
""",
        )
        with pytest.raises(ConfigValidationError, match="uri.*required"):
            Config.load(yaml_path)

    @pytest.mark.parametrize(
        ("uri", "timeout_s", "message"),
        [
            ("http://192.168.1.70/x", "", "uri must use coap/coaps"),
            ("file:///etc/passwd", "", "uri must use coap/coaps"),
            ("coap:///x", "", "uri host is required"),
            ("coap://192.168.1.70/x", "    timeout_s: 0\n", "timeout_s: 0 is below"),
            (
                "coap://192.168.1.70/x",
                "    timeout_s: 0.0009\n",
                "timeout_s: 0.0009 is below",
            ),
            ("coap://192.168.1.70/x", "    timeout_s: .nan\n", "not a finite"),
        ],
    )
    def test_rejects_coap_sensor_uri_or_timeout_outside_security_contract(
        self, tmp_path, uri, timeout_s, message
    ):
        yaml_path = _write_yaml(tmp_path, self._coap_sensor_yaml(uri, timeout_s))
        with pytest.raises(ConfigValidationError, match=message):
            Config.load(yaml_path)

    def test_rejects_coap_sensor_when_host_not_in_global_allowlist(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
device:
  id: dev-01
  name: Test
  location: Lagos
sensors:
  - id: coap-temp-01
    type: temperature
    protocol: coap
    poll_interval_ms: 1000
    uri: coap://10.0.0.9/telemetry/temp
    method: GET
    json_path: metrics.temp_c
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
  coap:
    enabled: false
    allowed_hosts: ["192.168.1.70"]
""",
        )
        with pytest.raises(ConfigValidationError, match="allowed_hosts"):
            Config.load(yaml_path)

    def test_accepts_coap_action_config(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
  coap:
    enabled: true
    allowed_hosts: ["192.168.1.70"]
    commands:
      open_bypass_valve:
        uri: coap://192.168.1.70/actuators/bypass
        method: POST
        payload: '{"state":"open"}'
""",
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.coap["enabled"] is True
        assert "open_bypass_valve" in cfg.actions.coap["commands"]

    def test_rejects_coap_enabled_without_allowlist(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
  coap:
    enabled: true
    commands:
      open_bypass_valve:
        uri: coap://192.168.1.70/actuators/bypass
        method: POST
""",
        )
        with pytest.raises(ConfigValidationError, match="allowed_hosts"):
            Config.load(yaml_path)


# ─── SkillConfig / action_tier validation ─────────────────────────────────────


class TestSkillValidation:
    def _base_yaml(self, skills_block: str) -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills:
{skills_block}
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
"""

    def _skill(self, tmp_path, body: str):
        return _write_yaml(
            tmp_path,
            self._base_yaml(f"  - name: skill-x\n    version: '1.0'\n{body}"),
        )

    @pytest.mark.parametrize(
        "key",
        [
            "safe_default_action",
            "action_tier",
            "requires_approval_for_soft_actions",
            "approval_timeout_seconds",
        ],
    )
    def test_trigger_owned_keys_are_refused(self, key):
        """The section parser's own boundary, behind migration's drop."""
        from ori.config._skills import parse_skills

        entry = {"name": "skill-x", "version": "1.0", "config": {key: "C"}}
        with pytest.raises(ConfigValidationError) as caught:
            parse_skills([entry])
        message = str(caught.value)
        assert f"skills[0] (skill-x).config.{key}" in message
        assert "on its trigger in skill.yaml" in message
        from ori.config._skill_entry import (
            TRIGGER_OWNED_SKILL_KEYS as _TRIGGER_OWNED_SKILL_KEYS,
        )

        assert f"`{_TRIGGER_OWNED_SKILL_KEYS[key]}`" in message

    def test_each_trigger_owned_key_names_a_real_trigger_key(self):
        from ori.config._skill_entry import (
            TRIGGER_OWNED_SKILL_KEYS as _TRIGGER_OWNED_SKILL_KEYS,
        )
        from ori.skills._manifest import TRIGGER_ALLOWED_KEYS

        assert set(_TRIGGER_OWNED_SKILL_KEYS.values()) <= TRIGGER_ALLOWED_KEYS
        assert _TRIGGER_OWNED_SKILL_KEYS["requires_approval_for_soft_actions"] == (
            "requires_approval"
        )

    @pytest.mark.parametrize(
        "key",
        [
            "secondary_contact_number",
            "energy_cost_naira",
            "owner_name",
            "tariff_per_kwh",
            "battery_sensor_id",
            "triggers",
        ],
    )
    def test_unread_keys_are_refused(self, key):
        from ori.config._skills import parse_skills

        entry = {"name": "skill-x", "version": "1.0", "config": {key: "x"}}
        with pytest.raises(
            ConfigValidationError, match=rf"skills\[0\] \(skill-x\)\.config\.{key}"
        ):
            parse_skills([entry])

    @pytest.mark.parametrize(
        "body",
        [
            "    config: {}",
            "    config:",
            "    config: [1]",
            "    config: text",
            "    config: false",
            "    config: ''",
            "    config: 0",
        ],
    )
    def test_a_legacy_skill_config_is_dropped_and_reported(
        self, tmp_path, body, caplog
    ):
        with caplog.at_level(logging.WARNING, logger="ori.config"):
            cfg = Config.load(self._skill(tmp_path, body))
        assert (cfg.skills[0].name, cfg.skills[0].config) == ("skill-x", {})
        assert "skills[0].config dropped" in caplog.text

    @pytest.mark.parametrize(
        "name",
        ["'../escape'", "a/b", "'.hidden'", "''", "-dash", "'a b'", "x" * 65],
    )
    def test_a_skill_entry_names_a_directory(self, tmp_path, name):
        path = _write_yaml(tmp_path, self._base_yaml(f"  - name: {name}\n"))
        with pytest.raises(ConfigValidationError, match="is not a skill name"):
            Config.load(path)

    @pytest.mark.parametrize("again", ["skill-x", "SKILL-X", "Skill-X"])
    def test_a_skill_is_named_once(self, tmp_path, again):
        path = self._skill(tmp_path, f"  - name: {again}\n")
        with pytest.raises(ConfigValidationError, match=f"'{again}' a second time"):
            Config.load(path)

    def test_a_skill_entry_is_name_and_version(self, tmp_path):
        cfg = Config.load(self._skill(tmp_path, ""))
        assert (cfg.skills[0].name, cfg.skills[0].version) == ("skill-x", "1.0")
        assert cfg.skills[0].config == {}

    @pytest.mark.parametrize("key", ["actions", "triggers", "defaults", "tier"])
    def test_skill_entry_keys_are_closed(self, tmp_path, key):
        path = self._skill(tmp_path, f"    {key}: x")
        with pytest.raises(
            ConfigValidationError, match="names the skill and its version only"
        ):
            Config.load(path)


# ─── ReasoningConfig ──────────────────────────────────────────────────────────


class TestReasoningConfig:
    def test_escalation_threshold_default(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.reasoning.escalation_threshold == pytest.approx(0.70)

    def test_escalation_threshold_custom(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              escalation_threshold: 0.85
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.reasoning.escalation_threshold == pytest.approx(0.85)

    def test_energy_aware_reasoning_parsed(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              energy_aware_reasoning:
                enabled: true
                throttle_threshold_percent: 20
                critical_threshold_percent: 10
                battery_sensor_id: inverter-battery
                alert_on_throttle: true
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        ear = cfg.reasoning.energy_aware_reasoning
        assert ear["enabled"] is True
        assert ear["battery_sensor_id"] == "inverter-battery"

    def test_causal_memory_parsed(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              causal_memory:
                rejection_expiry_days: 30
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        cm = cfg.reasoning.causal_memory
        assert cm["rejection_expiry_days"] == 30

    def test_capability_posture_defaults(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        cp = cfg.reasoning.capability_posture
        assert cp["enabled"] is True
        assert cp["probe_interval_seconds"] == 30
        assert cp["gateway_heartbeat_ttl_seconds"] == 90

    def test_capability_posture_custom_values(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              capability_posture:
                enabled: true
                probe_interval_seconds: 20
                gateway_heartbeat_ttl_seconds: 120
                internet_probe_timeout_ms: 1500
                internet_probe_port: 443
                internet_probe_host: one.one.one.one
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cfg = Config.load(yaml_path)
        cp = cfg.reasoning.capability_posture
        assert cp["probe_interval_seconds"] == 20
        assert cp["gateway_heartbeat_ttl_seconds"] == 120
        assert cp["internet_probe_timeout_ms"] == 1500
        assert cp["internet_probe_port"] == 443
        assert cp["internet_probe_host"] == "one.one.one.one"

    def test_capability_posture_accepts_a_heartbeat_ttl_of_90(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              capability_posture:
                gateway_heartbeat_ttl_seconds: 90
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        cp = Config.load(yaml_path).reasoning.capability_posture
        assert cp["gateway_heartbeat_ttl_seconds"] == 90

    @pytest.mark.parametrize(
        "value",
        ["89", "30", "1", "0", "-90", '"90"', "90.0", "90.5", "true", "null", "[90]"]
        + ["{a: 90}"],
    )
    def test_capability_posture_refuses_a_heartbeat_ttl_off_the_floor(
        self, tmp_path, value
    ):
        """runtime-config/v2: an integer of at least 90, refused, never clamped."""
        yaml_path = _write_yaml(
            tmp_path,
            f"""
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              capability_posture:
                gateway_heartbeat_ttl_seconds: {value}
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        with pytest.raises(
            ConfigValidationError,
            match="gateway_heartbeat_ttl_seconds must be an integer of at least 90",
        ):
            Config.load(yaml_path)

    def test_capability_posture_rejects_probe_interval_over_30(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
              capability_posture:
                probe_interval_seconds: 31
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
            """,
        )
        with pytest.raises(
            ConfigValidationError,
            match="probe_interval_seconds must be between 1 and 30",
        ):
            Config.load(yaml_path)


# ─── ActionChannelConfig validation ───────────────────────────────────────────


class TestActionsValidation:
    def test_rejects_invalid_primary_channel(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: telegram
            """,
        )
        with pytest.raises(ConfigValidationError, match="primary_alert_channel"):
            Config.load(yaml_path)

    def test_gpio_pin_coerced_to_int(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              relay:
                enabled: false
                gpio_pin: 26
            """,
        )
        cfg = Config.load(yaml_path)
        assert isinstance(cfg.actions.relay["gpio_pin"], int)
        assert cfg.actions.relay["gpio_pin"] == 26

    def test_gpio_pin_out_of_bcm_range_raises(self, tmp_path):
        """gpio_pin=45 is outside BCM 2-27 — must raise at config load time."""
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              relay:
                enabled: true
                gpio_pin: 45
            """,
        )
        with pytest.raises(ConfigValidationError, match="gpio_pin=45"):
            Config.load(yaml_path)

    def test_relay_gpio_conflicts_status_signaling_relay_led_pin(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              relay:
                enabled: true
                gpio_pin: 26
            hal:
              status_signaling:
                enabled: true
                power_led_pin: 17
                relay_led_pin: 26
                network_led_pin: 22
                health_led_pin: 23
                buzzer_pin: 24
                tick_ms: 100
            """,
        )
        with pytest.raises(
            ConfigValidationError,
            match="hal.status_signaling.relay_led_pin conflicts with actions.relay.gpio_pin",
        ):
            Config.load(yaml_path)


# ─── HAL / Circuit Breaker validation ─────────────────────────────────────────


class TestHalCircuitBreakerValidation:
    def _base_yaml(self, hal_block: str) -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
hal:
{hal_block}
"""

    def test_failure_threshold_must_be_positive(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  circuit_breaker:\n"
                "    failure_threshold: 0\n"
                "    recovery_timeout_s: 300\n"
                "    success_threshold: 2"
            ),
        )
        with pytest.raises(ConfigValidationError, match="failure_threshold"):
            Config.load(yaml_path)

    def test_recovery_timeout_must_be_positive(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  circuit_breaker:\n"
                "    failure_threshold: 5\n"
                "    recovery_timeout_s: 0\n"
                "    success_threshold: 2"
            ),
        )
        with pytest.raises(ConfigValidationError, match="recovery_timeout_s"):
            Config.load(yaml_path)

    def test_success_threshold_must_be_positive(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  circuit_breaker:\n"
                "    failure_threshold: 5\n"
                "    recovery_timeout_s: 300\n"
                "    success_threshold: 0"
            ),
        )
        with pytest.raises(ConfigValidationError, match="success_threshold"):
            Config.load(yaml_path)

    def test_external_watchdog_gpio_must_be_valid_bcm(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  external_watchdog:\n"
                "    enabled: true\n"
                "    gpio_pin: 45\n"
                "    ping_interval_s: 30"
            ),
        )
        with pytest.raises(
            ConfigValidationError, match="hal.external_watchdog.gpio_pin is outside"
        ):
            Config.load(yaml_path)

    def test_external_watchdog_ping_interval_must_be_positive(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  external_watchdog:\n"
                "    enabled: true\n"
                "    gpio_pin: 17\n"
                "    ping_interval_s: 0"
            ),
        )
        with pytest.raises(
            ConfigValidationError,
            match="hal.external_watchdog.ping_interval_s",
        ):
            Config.load(yaml_path)

    def test_status_signaling_pin_must_be_valid_bcm(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  status_signaling:\n"
                "    enabled: true\n"
                "    power_led_pin: 45\n"
                "    relay_led_pin: 27\n"
                "    network_led_pin: 22\n"
                "    health_led_pin: 23\n"
                "    buzzer_pin: 24\n"
                "    tick_ms: 100"
            ),
        )
        with pytest.raises(
            ConfigValidationError, match="hal.status_signaling.power_led_pin is outside"
        ):
            Config.load(yaml_path)

    def test_status_signaling_pins_must_be_unique(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  status_signaling:\n"
                "    enabled: true\n"
                "    power_led_pin: 17\n"
                "    relay_led_pin: 17\n"
                "    network_led_pin: 22\n"
                "    health_led_pin: 23\n"
                "    buzzer_pin: 24\n"
                "    tick_ms: 100"
            ),
        )
        with pytest.raises(ConfigValidationError, match="pins must be unique"):
            Config.load(yaml_path)

    def test_status_signaling_tick_must_be_min_50(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  status_signaling:\n"
                "    enabled: true\n"
                "    power_led_pin: 17\n"
                "    relay_led_pin: 27\n"
                "    network_led_pin: 22\n"
                "    health_led_pin: 23\n"
                "    buzzer_pin: 24\n"
                "    tick_ms: 40"
            ),
        )
        with pytest.raises(ConfigValidationError, match="tick_ms must be >= 50"):
            Config.load(yaml_path)

    def test_status_signaling_power_pin_conflicts_external_watchdog(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._base_yaml(
                "  external_watchdog:\n"
                "    enabled: true\n"
                "    gpio_pin: 17\n"
                "    ping_interval_s: 30\n"
                "  status_signaling:\n"
                "    enabled: true\n"
                "    power_led_pin: 17\n"
                "    relay_led_pin: 27\n"
                "    network_led_pin: 22\n"
                "    health_led_pin: 23\n"
                "    buzzer_pin: 24\n"
                "    tick_ms: 100"
            ),
        )
        with pytest.raises(
            ConfigValidationError,
            match="power_led_pin conflicts with hal.external_watchdog.gpio_pin",
        ):
            Config.load(yaml_path)


# ─── Environment variable expansion ───────────────────────────────────────────


class TestEnvExpansion:
    def test_env_var_substituted(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OWNER_PHONE_NUMBER", "+2348012345678")
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
                AT_API_KEY: "mock_key"
                AT_USERNAME: "mock_user"
                OWNER_PHONE_NUMBER: "${OWNER_PHONE_NUMBER}"
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.sms["OWNER_PHONE_NUMBER"] == "+2348012345678"

    def test_unset_env_var_preserved_as_literal(self, tmp_path, monkeypatch):
        monkeypatch.delenv("UNSET_VAR", raising=False)
        yaml_path = _write_yaml(
            tmp_path,
            """
            device:
              id: dev-01
              name: Test
              location: Lagos
            sensors: []
            skills: []
            reasoning:
              default_tier: local
              local_model: x
              model_path: /tmp
            gateway:
              enabled: false
              broker_url: mqtt://localhost
            actions:
              primary_alert_channel: sms
              sms:
                enabled: false
                AT_API_KEY: "mock_key"
                AT_USERNAME: "mock_user"
                OWNER_PHONE_NUMBER: "${UNSET_VAR}"
            """,
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.sms["OWNER_PHONE_NUMBER"] == "${UNSET_VAR}"


# ─── File not found ───────────────────────────────────────────────────────────


class TestFileErrors:
    def test_missing_file_raises(self):
        with pytest.raises(ConfigValidationError, match="Cannot read"):
            Config.load("/nonexistent/path/ori.yaml")

    def test_invalid_yaml_raises(self, tmp_path):
        p = tmp_path / "bad.yaml"
        p.write_text("device: [\nunclosed bracket")
        with pytest.raises(ConfigValidationError, match="YAML parse error"):
            Config.load(str(p))


class TestActionEnvValidation:
    def _yaml(self, actions_block: str) -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
{actions_block}
"""

    @staticmethod
    def _whatsapp_templates() -> str:
        return (
            "    templates:\n"
            f"      startup: 'HX{'1' * 32}'\n"
            f"      tier_a_alert: 'HX{'2' * 32}'\n"
            f"      tier_c_approval: 'HX{'3' * 32}'\n"
            f"      tier_c_escalation: 'HX{'4' * 32}'\n"
        )

    def test_whatsapp_missing_critical_var_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: '${TWILIO_ACCOUNT_SID}'\n"
                "    TWILIO_AUTH_TOKEN: 'token'\n"
                "    TWILIO_WHATSAPP_FROM: 'from'\n"
                "    OWNER_WHATSAPP_NUMBER: 'to'"
            ),
        )
        with pytest.raises(ConfigValidationError, match="TWILIO_ACCOUNT_SID"):
            Config.load(yaml_path)

    def test_whatsapp_from_must_use_whatsapp_prefix(self, tmp_path, monkeypatch):
        monkeypatch.setenv("TWILIO_ACCOUNT_SID", "sid")
        monkeypatch.setenv("TWILIO_AUTH_TOKEN", "token")
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: '${TWILIO_ACCOUNT_SID}'\n"
                "    TWILIO_AUTH_TOKEN: '${TWILIO_AUTH_TOKEN}'\n"
                "    TWILIO_WHATSAPP_FROM: '+14155238886'\n"
            ),
        )
        with pytest.raises(
            ConfigValidationError, match="must start with 'whatsapp:\\+'"
        ):
            Config.load(yaml_path)

    @pytest.mark.parametrize(
        "address", ["whatsapp:+14155238886 ", "whatsapp:+1 4155238886"]
    )
    def test_a_whatsapp_from_that_cannot_receive_does_not_stop_the_start(
        self, tmp_path, monkeypatch, address
    ):
        monkeypatch.setenv("TWILIO_ACCOUNT_SID", "sid")
        monkeypatch.setenv("TWILIO_AUTH_TOKEN", "token")
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: '${TWILIO_ACCOUNT_SID}'\n"
                "    TWILIO_AUTH_TOKEN: '${TWILIO_AUTH_TOKEN}'\n"
                f"    TWILIO_WHATSAPP_FROM: '{address}'\n"
                "    OWNER_WHATSAPP_NUMBER: 'whatsapp:+2340000000000'\n"
                + self._whatsapp_templates()
            ),
        )
        assert Config.load(yaml_path).actions.whatsapp["enabled"] is True

    def test_whatsapp_requires_all_business_template_content_sids(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: 'sid'\n"
                "    TWILIO_AUTH_TOKEN: 'token'\n"
                "    TWILIO_WHATSAPP_FROM: 'whatsapp:+14155238886'\n"
            ),
        )

        with pytest.raises(
            ConfigValidationError, match="actions.whatsapp.templates must configure"
        ):
            Config.load(yaml_path)

    def test_whatsapp_rejects_malformed_business_template_content_sid(self, tmp_path):
        templates = self._whatsapp_templates().replace(
            f"HX{'2' * 32}", "not-a-content-sid"
        )
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: 'sid'\n"
                "    TWILIO_AUTH_TOKEN: 'token'\n"
                "    TWILIO_WHATSAPP_FROM: 'whatsapp:+14155238886'\n"
                f"{templates}"
            ),
        )

        with pytest.raises(
            ConfigValidationError,
            match="actions.whatsapp.templates.tier_a_alert",
        ):
            Config.load(yaml_path)

    def test_whatsapp_accepts_complete_approved_template_configuration(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: 'sid'\n"
                "    TWILIO_AUTH_TOKEN: 'token'\n"
                "    TWILIO_WHATSAPP_FROM: 'whatsapp:+14155238886'\n"
                f"{self._whatsapp_templates()}"
            ),
        )

        config = Config.load(yaml_path)

        assert config.actions.whatsapp["templates"] == {
            "startup": "HX" + "1" * 32,
            "tier_a_alert": "HX" + "2" * 32,
            "tier_c_approval": "HX" + "3" * 32,
            "tier_c_escalation": "HX" + "4" * 32,
        }

    def _whatsapp_with(self, tmp_path, extra: str):
        return _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  whatsapp:\n"
                "    enabled: true\n"
                "    TWILIO_ACCOUNT_SID: 'sid'\n"
                "    TWILIO_AUTH_TOKEN: 'token'\n"
                "    TWILIO_WHATSAPP_FROM: 'whatsapp:+14155238886'\n"
                f"{self._whatsapp_templates()}{extra}"
            ),
        )

    @pytest.mark.parametrize("intent", ["enrolment_possession", "enrolment_ask"])
    def test_whatsapp_accepts_an_optional_enrolment_template(self, tmp_path, intent):
        sid = "HX" + "a" * 32
        config = Config.load(
            self._whatsapp_with(tmp_path, f"      {intent}: '{sid}'\n")
        )
        assert config.actions.whatsapp["templates"][intent] == sid

    @pytest.mark.parametrize("intent", ["enrolment_possession", "enrolment_ask"])
    @pytest.mark.parametrize(
        "value", ["'not-a-content-sid'", "''", "null", f"'HX{'a' * 31}'"]
    )
    def test_whatsapp_refuses_a_present_malformed_enrolment_template(
        self, tmp_path, intent, value
    ):
        path = self._whatsapp_with(tmp_path, f"      {intent}: {value}\n")
        with pytest.raises(
            ConfigValidationError, match=f"actions.whatsapp.templates.{intent}"
        ):
            Config.load(path)

    def test_whatsapp_section_must_be_a_mapping(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml("  primary_alert_channel: whatsapp\n  whatsapp: enabled\n"),
        )

        with pytest.raises(ConfigValidationError, match="actions.whatsapp"):
            Config.load(yaml_path)

    def test_sms_missing_critical_var_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: '${AT_USERNAME}'"
            ),
        )
        with pytest.raises(ConfigValidationError, match="AT_USERNAME"):
            Config.load(yaml_path)

    def test_sms_invalid_transport_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    transport: satellite\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="actions.sms.transport"):
            Config.load(yaml_path)

    def test_sms_gsm_transport_does_not_require_at_credentials(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    transport: gsm\n"
                "    gsm:\n"
                "      enabled: true\n"
                "      port: '/dev/ttyUSB0'\n"
                "      baud: 115200\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.sms["transport"] == "gsm"

    def test_sms_gsm_transport_requires_port(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    transport: gsm\n"
                "    gsm:\n"
                "      enabled: true\n"
                "      baud: 115200\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="actions.sms.gsm.port"):
            Config.load(yaml_path)

    def test_sms_hybrid_transport_accepts_gsm_without_ip_credentials(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    transport: hybrid\n"
                "    gsm:\n"
                "      enabled: true\n"
                "      port: '/dev/ttyUSB0'\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.sms["transport"] == "hybrid"

    def test_sms_hybrid_transport_requires_at_least_one_path(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    transport: hybrid\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="at least one configured"):
            Config.load(yaml_path)

    def test_operator_contact_missing_warns(self, tmp_path, caplog):
        import logging

        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: whatsapp\n"
                "  operator_contact: '${OWNER_PHONE_NUMBER}'\n"
            ),
        )
        with caplog.at_level(logging.WARNING):
            Config.load(yaml_path)
            assert "actions.operator_contact is missing" in caplog.text

    def test_sms_incoming_webhook_missing_token_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: '${ORI_SMS_WEBHOOK_TOKEN}'\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="ORI_SMS_WEBHOOK_TOKEN"):
            Config.load(yaml_path)

    def test_sms_incoming_webhook_token_set_is_valid(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.sms["incoming_webhook"]["token"] == "super-secret-token"

    def test_sms_incoming_webhook_allowed_source_cidrs_are_validated(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
                "      allowed_source_cidrs:\n"
                "        - 'not-a-cidr'\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="allowed_source_cidrs"):
            Config.load(yaml_path)

    def test_sms_incoming_webhook_rejects_catch_all_source_cidr(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
                "      allowed_source_cidrs:\n"
                "        - '0.0.0.0/0'\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="catch-all"):
            Config.load(yaml_path)

    def test_sms_incoming_webhook_hmac_missing_secret_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
                "      signature:\n"
                "        mode: token_and_hmac\n"
                "        shared_secret: '${ORI_SMS_WEBHOOK_HMAC_SECRET}'\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="ORI_SMS_WEBHOOK_HMAC_SECRET"):
            Config.load(yaml_path)

    def test_sms_incoming_webhook_hmac_secret_set_is_valid(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
                "      signature:\n"
                "        mode: token_and_hmac\n"
                "        shared_secret: 'hmac-secret'\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert (
            cfg.actions.sms["incoming_webhook"]["signature"]["shared_secret"]
            == "hmac-secret"
        )

    def test_sms_incoming_webhook_previous_hmac_secret_set_is_valid(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
                "      signature:\n"
                "        mode: token_and_hmac\n"
                "        shared_secret: 'hmac-secret'\n"
                "        previous_shared_secret: 'previous-hmac-secret'\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert (
            cfg.actions.sms["incoming_webhook"]["signature"]["previous_shared_secret"]
            == "previous-hmac-secret"
        )

    def test_sms_incoming_webhook_duplicate_previous_hmac_secret_raises(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: 'super-secret-token'\n"
                "      signature:\n"
                "        mode: token_and_hmac\n"
                "        shared_secret: 'hmac-secret'\n"
                "        previous_shared_secret: 'hmac-secret'\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="previous_shared_secret"):
            Config.load(yaml_path)

    def test_sms_incoming_webhook_hmac_required_without_token_is_valid(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: true\n"
                "    AT_API_KEY: 'key'\n"
                "    AT_USERNAME: 'user'\n"
                "    incoming_webhook:\n"
                "      enabled: true\n"
                "      token: ''\n"
                "      signature:\n"
                "        mode: hmac_required\n"
                "        shared_secret: 'hmac-secret'\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.sms["incoming_webhook"]["token"] == ""
        assert cfg.actions.sms["incoming_webhook"]["signature"]["mode"] == (
            "hmac_required"
        )

    def test_approval_require_scoped_replies_parses_truthy_strings(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  approval_require_scoped_replies: 'yes'\n"
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: false\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.approval_require_scoped_replies is True

    def test_approval_require_scoped_replies_parses_integer_one(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  approval_require_scoped_replies: 1\n"
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: false\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.approval_require_scoped_replies is True

    def test_local_console_defaults(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml("  primary_alert_channel: sms\n  sms:\n    enabled: false\n"),
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.local_console["enabled"] is False
        assert cfg.actions.local_console["poll_interval_ms"] == 1000
        assert cfg.actions.local_console["approval_channel_id"] == "local_console"
        assert cfg.actions.offline_tokens["enabled"] is False
        assert cfg.actions.offline_tokens["max_clock_skew_s"] == 300

    def test_local_console_poll_interval_minimum(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  local_console:\n"
                "    enabled: true\n"
                "    poll_interval_ms: 10\n"
            ),
        )
        with pytest.raises(
            ConfigValidationError,
            match="actions.local_console.poll_interval_ms must be >= 100",
        ):
            Config.load(yaml_path)

    def test_offline_tokens_enabled_requires_public_key(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: false\n"
                "  offline_tokens:\n"
                "    enabled: true\n"
            ),
        )
        with pytest.raises(
            ConfigValidationError,
            match="actions.offline_tokens.enabled=true requires",
        ):
            Config.load(yaml_path)

    def test_offline_tokens_key_comes_from_the_environment_only(
        self, tmp_path, monkeypatch
    ):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "  primary_alert_channel: sms\n"
                "  sms:\n"
                "    enabled: false\n"
                "  offline_tokens:\n"
                "    enabled: true\n"
                "    public_key_b64: 'ZG9jdW1lbnQ='\n"
                "    max_clock_skew_s: 10\n"
            ),
        )
        monkeypatch.delenv("ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64", raising=False)
        with pytest.raises(
            ConfigValidationError, match="requires ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64"
        ):
            Config.load(yaml_path)
        monkeypatch.setenv(
            "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64",
            "HcPR+DXitjjBTBhy8m5/bS5GhAJ2X9ya9AVjBvOygFI=",
        )
        cfg = Config.load(yaml_path)
        assert cfg.actions.offline_tokens["enabled"] is True
        assert (
            cfg.actions.offline_tokens["public_key_b64"]
            == "HcPR+DXitjjBTBhy8m5/bS5GhAJ2X9ya9AVjBvOygFI="
        )
        assert cfg.actions.offline_tokens["max_clock_skew_s"] == 10


class TestLoadPhoneExample:
    def test_phone_example_loads_with_usb_power_and_telemetry_export(self):
        cfg = Config.load(PHONE_EXAMPLE_YAML)

        assert cfg.device.deployment_type == "phone"
        assert cfg.gateway.enabled is False
        assert cfg.actions.relay["enabled"] is False
        assert cfg.sensors[0].protocol == "usb_serial"
        assert cfg.sensors[0].type == "usb_power"
        # The example is the regression guard for the block the schema once
        # refused. Asserted here so removing it from the example is caught.
        assert cfg.sensors[0].metadata["usb_binding"] == {
            "vendor_id": 4292,
            "product_id": 60000,
            "serial_number": "",
        }
        assert cfg.telemetry_export.enabled is False
        assert cfg.telemetry_export.api_key_env == "ORI_DEVICE_API_KEY"
        assert cfg.health_socket["path"] == (
            "/data/data/com.termux/files/home/.ori/health.sock"
        )

    def test_phone_growatt_example_loads_with_inverter_profile(self):
        cfg = Config.load(PHONE_GROWATT_EXAMPLE_YAML)

        assert cfg.device.deployment_type == "phone"
        assert cfg.gateway.enabled is False
        assert cfg.actions.relay["enabled"] is False
        assert {sensor.protocol for sensor in cfg.sensors} == {"growatt"}
        assert {sensor.type for sensor in cfg.sensors} == {
            "growatt_pv_power",
            "growatt_grid_power",
            "growatt_battery_soc",
        }
        assert cfg.sensors[0].metadata["host"] == "192.168.1.XXX"
        assert cfg.sensors[0].metadata["serial"] == "XXXXXXXXXX"
        assert cfg.health_socket["path"] == (
            "/data/data/com.termux/files/home/.ori/health.sock"
        )

    def test_phone_victron_example_loads_with_inverter_profile(self):
        cfg = Config.load(PHONE_VICTRON_EXAMPLE_YAML)

        assert cfg.device.deployment_type == "phone"
        assert cfg.gateway.enabled is False
        assert cfg.actions.relay["enabled"] is False
        assert {sensor.protocol for sensor in cfg.sensors} == {"victron"}
        assert {sensor.type for sensor in cfg.sensors} == {
            "victron_pv_power",
            "victron_grid_power",
            "victron_battery_soc",
        }
        assert cfg.sensors[0].metadata["broker_host"] == "192.168.1.50"
        assert cfg.sensors[0].metadata["portal_id"] == "YOUR_PORTAL_ID"
        assert cfg.health_socket["path"] == (
            "/data/data/com.termux/files/home/.ori/health.sock"
        )


class TestLoadLinuxExample:
    def test_linux_example_loads_without_error(self):
        cfg = Config.load(LINUX_EXAMPLE_YAML)

        assert isinstance(cfg, Config)
        assert cfg.device.deployment_type == "server"
        assert {sensor.protocol for sensor in cfg.sensors} == {"psutil"}

    def test_linux_example_documents_runtime_inverter_profile_registry(self):
        with open(LINUX_EXAMPLE_YAML, encoding="utf-8") as fh:
            text = fh.read()

        assert "protocol: solarman_modbus" in text
        assert "profile: deye_hybrid" in text
        assert "not phone-specific" in text


class TestDevicePolicyConfig:
    def _yaml(self, extra_block: str = "") -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
{extra_block}
"""

    def test_defaults_when_block_missing(self, tmp_path):
        yaml_path = _write_yaml(tmp_path, self._yaml())
        cfg = Config.load(yaml_path)
        assert cfg.device_policy["enabled"] is False
        assert cfg.device_policy["url"] == ""
        assert cfg.device_policy["auth_token"] == ""
        assert cfg.device_policy["public_key_b64"] == ""
        assert cfg.device_policy["request_timeout_ms"] == 3000
        assert cfg.device_policy["max_clock_skew_s"] == 300
        assert cfg.device_policy["refresh_enabled"] is False
        assert cfg.device_policy["refresh_interval_s"] == 21600

    def test_enabled_requires_https_url(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "device_policy:\n"
                "  enabled: true\n"
                "  url: http://localhost/policy\n"
                "  auth_token: token\n"
                "  public_key_b64: key\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="must start with https://"):
            Config.load(yaml_path)

    def test_enabled_requires_auth_token(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "device_policy:\n"
                "  enabled: true\n"
                "  url: https://example.com/policy\n"
                "  auth_token: ''\n"
                "  public_key_b64: key\n"
            ),
        )
        with pytest.raises(ConfigValidationError, match="auth_token"):
            Config.load(yaml_path)

    def test_the_document_never_supplies_the_verifying_key(self, tmp_path, monkeypatch):
        """Without the commercial anchor in the environment no policy verifies."""
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "device_policy:\n"
                "  enabled: true\n"
                "  url: https://example.com/policy\n"
                "  auth_token: token\n"
                "  public_key_b64: ZG9jdW1lbnQ=\n"
            ),
        )
        monkeypatch.delenv("ORI_DEVICE_POLICY_PUBLIC_KEY_B64", raising=False)
        cfg = Config.load(yaml_path)
        assert cfg.device_policy["enabled"] is True
        assert cfg.device_policy["public_key_b64"] == ""

    def test_enabled_valid_configuration(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "device_policy:\n"
                "  enabled: true\n"
                "  url: https://example.com/policy\n"
                "  auth_token: token\n"
                "  request_timeout_ms: 5000\n"
                "  max_clock_skew_s: 120\n"
                "  refresh_enabled: true\n"
                "  refresh_interval_s: 3600\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.device_policy["enabled"] is True
        assert cfg.device_policy["url"] == "https://example.com/policy"
        assert cfg.device_policy["request_timeout_ms"] == 5000
        assert cfg.device_policy["max_clock_skew_s"] == 120
        assert cfg.device_policy["refresh_enabled"] is True
        assert cfg.device_policy["refresh_interval_s"] == 3600

    @pytest.mark.parametrize("skew", [0, 301, 86400])
    def test_a_clock_skew_outside_one_to_300_is_refused(self, tmp_path, skew):
        yaml_path = _write_yaml(
            tmp_path, self._yaml(f"device_policy:\n  max_clock_skew_s: {skew}\n")
        )
        with pytest.raises(ConfigValidationError, match="max_clock_skew_s"):
            Config.load(yaml_path)

    def test_a_clock_skew_of_300_is_accepted(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path, self._yaml("device_policy:\n  max_clock_skew_s: 300\n")
        )
        assert Config.load(yaml_path).device_policy["max_clock_skew_s"] == 300


class TestTelemetryExportConfig:
    def _yaml(self, extra_block: str = "") -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
{extra_block}
"""

    def test_defaults_when_block_missing(self, tmp_path):
        yaml_path = _write_yaml(tmp_path, self._yaml())

        cfg = Config.load(yaml_path)

        assert cfg.telemetry_export.enabled is False
        assert cfg.telemetry_export.endpoint == ""
        assert cfg.telemetry_export.api_key_env == ""
        assert cfg.telemetry_export.flush_interval_s == 30.0
        assert cfg.telemetry_export.batch_size == 50
        assert cfg.telemetry_export.timeout_ms == 3000
        assert cfg.telemetry_export.max_queue_size == 1000

    def test_enabled_valid_configuration(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "telemetry_export:\n"
                "  enabled: true\n"
                "  endpoint: https://api.example.test/runtime/telemetry\n"
                "  api_key_env: ORI_DEVICE_API_KEY\n"
                "  flush_interval_s: 5\n"
                "  batch_size: 10\n"
                "  timeout_ms: 2500\n"
                "  max_queue_size: 100\n"
            ),
        )

        cfg = Config.load(yaml_path)

        assert cfg.telemetry_export.enabled is True
        assert cfg.telemetry_export.endpoint.endswith("/runtime/telemetry")
        assert cfg.telemetry_export.api_key_env == "ORI_DEVICE_API_KEY"
        assert cfg.telemetry_export.flush_interval_s == 5.0
        assert cfg.telemetry_export.batch_size == 10
        assert cfg.telemetry_export.timeout_ms == 2500
        assert cfg.telemetry_export.max_queue_size == 100

    def test_enabled_requires_endpoint(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "telemetry_export:\n"
                "  enabled: true\n"
                "  endpoint: ''\n"
                "  api_key_env: ORI_DEVICE_API_KEY\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="telemetry_export.endpoint"):
            Config.load(yaml_path)

    def test_enabled_requires_https_for_non_loopback(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "telemetry_export:\n"
                "  enabled: true\n"
                "  endpoint: http://api.example.test/runtime/telemetry\n"
                "  api_key_env: ORI_DEVICE_API_KEY\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="must use https"):
            Config.load(yaml_path)

    def test_enabled_allows_http_loopback(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "telemetry_export:\n"
                "  enabled: true\n"
                "  endpoint: http://127.0.0.1:8000/runtime/telemetry\n"
                "  api_key_env: ORI_DEVICE_API_KEY\n"
            ),
        )

        cfg = Config.load(yaml_path)

        assert cfg.telemetry_export.enabled is True

    def test_enabled_requires_api_key_env_name(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "telemetry_export:\n"
                "  enabled: true\n"
                "  endpoint: https://api.example.test/runtime/telemetry\n"
                "  api_key_env: 'not valid'\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="api_key_env"):
            Config.load(yaml_path)

    def test_queue_size_must_cover_batch_size(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "telemetry_export:\n"
                "  enabled: true\n"
                "  endpoint: https://api.example.test/runtime/telemetry\n"
                "  api_key_env: ORI_DEVICE_API_KEY\n"
                "  batch_size: 20\n"
                "  max_queue_size: 10\n"
            ),
        )

        with pytest.raises(ConfigValidationError, match="max_queue_size"):
            Config.load(yaml_path)

    def test_refresh_interval_minimum_enforced(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "device_policy:\n"
                "  enabled: false\n"
                "  refresh_enabled: true\n"
                "  refresh_interval_s: 59\n"
            ),
        )
        with pytest.raises(
            ConfigValidationError,
            match="refresh_interval_s must be >= 60",
        ):
            Config.load(yaml_path)


class TestHealthSocketConfig:
    def _yaml(self, extra_block: str = "") -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
{extra_block}
"""

    def test_defaults_when_block_missing(self, tmp_path):
        yaml_path = _write_yaml(tmp_path, self._yaml())
        cfg = Config.load(yaml_path)
        assert cfg.health_socket["enabled"] is True
        assert cfg.health_socket["path"] == "/run/ori/health.sock"
        assert cfg.health_socket["mode"] == 0o660

    def test_rejects_empty_path(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml("health_socket:\n  enabled: true\n  path: ''\n"),
        )
        with pytest.raises(ConfigValidationError, match="health_socket.path"):
            Config.load(yaml_path)

    def test_rejects_invalid_mode(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml("health_socket:\n  enabled: true\n  mode: invalid\n"),
        )
        with pytest.raises(ConfigValidationError, match="health_socket.mode"):
            Config.load(yaml_path)

    def test_accepts_mode_string(self, tmp_path):
        yaml_path = _write_yaml(
            tmp_path,
            self._yaml(
                "health_socket:\n"
                "  enabled: true\n"
                "  path: /tmp/ori-health.sock\n"
                "  mode: '0o666'\n"
            ),
        )
        cfg = Config.load(yaml_path)
        assert cfg.health_socket["mode"] == 0o666


class TestReasoningDefaultTierValidation:
    def _yaml(self, tier: str) -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: {tier}
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
"""

    def test_rejects_gateway_default_tier_pre_v1(self, tmp_path):
        yaml_path = _write_yaml(tmp_path, self._yaml("gateway"))
        with pytest.raises(ConfigValidationError, match="reasoning.default_tier"):
            Config.load(yaml_path)

    def test_rejects_cloud_default_tier_pre_v1(self, tmp_path):
        yaml_path = _write_yaml(tmp_path, self._yaml("cloud"))
        with pytest.raises(ConfigValidationError, match="reasoning.default_tier"):
            Config.load(yaml_path)


class TestGatewayFirmwareTelemetryConfig:
    def _yaml(self, gateway_extra: str = "") -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: true
  broker_url: mqtt://localhost
{gateway_extra}
actions:
  primary_alert_channel: sms
"""

    def test_defaults_to_disabled(self, tmp_path):
        cfg = Config.load(_write_yaml(tmp_path, self._yaml()))
        assert cfg.gateway.firmware_telemetry["enabled"] is False
        assert cfg.gateway.firmware_telemetry["topic"] == "ori/fw/+/telemetry"
        assert cfg.gateway.firmware_telemetry["qos"] == 1
        assert cfg.gateway.firmware_commands == {
            "enabled": False,
            "qos": 1,
            "publish_timeout_s": 10.0,
            "confirmation_retry_interval_s": 60.0,
            "runtime_command_key_env": "",
            "provisioner_key_env": "",
        }

    def test_accepts_explicit_firmware_telemetry_subscription(self, tmp_path):
        cfg = Config.load(
            _write_yaml(
                tmp_path,
                self._yaml(
                    "  firmware_telemetry:\n"
                    "    enabled: true\n"
                    "    topic: ori/fw/site-a/telemetry\n"
                    "    qos: 2\n"
                ),
            )
        )
        assert cfg.gateway.firmware_telemetry == {
            "enabled": True,
            "topic": "ori/fw/site-a/telemetry",
            "qos": 2,
            "controller_profiles_dir": "",
        }

    def test_controller_profiles_dir_is_anchored_to_the_config(self, tmp_path):
        path = _write_yaml(
            tmp_path,
            self._yaml(
                "  firmware_telemetry:\n"
                "    enabled: true\n"
                "    controller_profiles_dir: profiles\n"
            ),
        )
        cfg = Config.load(path)
        assert cfg.gateway.firmware_telemetry["controller_profiles_dir"] == str(
            pathlib.Path(path).resolve().parent / "profiles"
        )

    def test_rejects_a_controller_profiles_dir_with_a_nul(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="controller_profiles_dir"):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_telemetry:\n"
                        '    controller_profiles_dir: "pro\\0files"\n'
                    ),
                )
            )

    def test_rejects_a_controller_profiles_dir_that_is_not_a_path(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="controller_profiles_dir"):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_telemetry:\n    controller_profiles_dir: [a]\n"
                    ),
                )
            )

    def test_rejects_hash_wildcard_topic(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="firmware_telemetry.topic"):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_telemetry:\n"
                        "    enabled: true\n"
                        "    topic: ori/fw/#\n"
                    ),
                )
            )

    def test_rejects_invalid_qos(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="firmware_telemetry.qos"):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_telemetry:\n    enabled: true\n    qos: 3\n"
                    ),
                )
            )

    def test_accepts_explicit_firmware_command_egress(self, tmp_path):
        cfg = Config.load(
            _write_yaml(
                tmp_path,
                self._yaml(
                    "  firmware_commands:\n"
                    "    enabled: true\n"
                    "    runtime_command_key_env: ORI_FW_RUNTIME_COMMAND_KEY\n"
                    "    provisioner_key_env: ORI_FW_PROVISIONER_KEY\n"
                    "    publish_timeout_s: 4.5\n"
                ),
            )
        )
        assert cfg.gateway.firmware_commands == {
            "enabled": True,
            "qos": 1,
            "publish_timeout_s": 4.5,
            "confirmation_retry_interval_s": 60.0,
            "runtime_command_key_env": "ORI_FW_RUNTIME_COMMAND_KEY",
            "provisioner_key_env": "ORI_FW_PROVISIONER_KEY",
        }

    @pytest.mark.parametrize(
        "value", ["not-a-number", ".nan", ".inf", "0", "-1", "900.5", "3600"]
    )
    def test_rejects_invalid_confirmation_retry_interval(self, tmp_path, value):
        """A malformed interval must fail config load, not runtime construction.

        NaN in particular would make every deadline comparison false and stop
        the worker retrying while it reported itself healthy — the failure the
        retry exists to prevent.
        """
        with pytest.raises(
            ConfigValidationError, match="confirmation_retry_interval_s"
        ):
            Config.load(
                _write_yaml(
                    tmp_path,
                    f"""
                    device:
                      id: d
                      name: n
                      location: l
                    sensors:
                      - id: cpu
                        type: cpu_percent
                        protocol: psutil
                        poll_interval_ms: 1000
                    gateway:
                      enabled: true
                      broker_url: mqtt://127.0.0.1:1883
                      firmware_commands:
                        confirmation_retry_interval_s: {value}
                    """,
                )
            )

    def test_rejects_enabled_firmware_commands_without_key_envs(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="firmware_commands"):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml("  firmware_commands:\n    enabled: true\n"),
                )
            )

    def test_rejects_non_qos1_firmware_commands(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="firmware_commands.qos"):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_commands:\n"
                        "    enabled: true\n"
                        "    runtime_command_key_env: ORI_FW_RUNTIME_COMMAND_KEY\n"
                        "    provisioner_key_env: ORI_FW_PROVISIONER_KEY\n"
                        "    qos: 0\n"
                    ),
                )
            )

    @pytest.mark.parametrize("value", ["true", "false", '"true"', "null"])
    def test_the_retired_liveness_v2_switch_is_refused_whatever_its_value(
        self, tmp_path, value
    ):
        """firmware-commands/v2 publishes liveness at v 2 alone; a deployment
        that set the switch, even to keep v 1, is told rather than changed."""
        with pytest.raises(
            ConfigValidationError, match="publish_liveness_v2 is retired"
        ):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_commands:\n"
                        "    enabled: true\n"
                        "    runtime_command_key_env: ORI_FW_RUNTIME_COMMAND_KEY\n"
                        "    provisioner_key_env: ORI_FW_PROVISIONER_KEY\n"
                        f"    publish_liveness_v2: {value}\n"
                    ),
                )
            )

    @pytest.mark.parametrize("timeout", ["0", "-1", ".nan", ".inf"])
    def test_rejects_invalid_firmware_command_timeout(self, tmp_path, timeout):
        with pytest.raises(
            ConfigValidationError, match="firmware_commands.publish_timeout_s"
        ):
            Config.load(
                _write_yaml(
                    tmp_path,
                    self._yaml(
                        "  firmware_commands:\n"
                        "    enabled: true\n"
                        "    runtime_command_key_env: ORI_FW_RUNTIME_COMMAND_KEY\n"
                        "    provisioner_key_env: ORI_FW_PROVISIONER_KEY\n"
                        f"    publish_timeout_s: {timeout}\n"
                    ),
                )
            )


def test_relay_polarity_is_dropped_from_a_legacy_document(tmp_path, caplog):
    """Polarity is a commissioned fact; `active_high` in ori.yaml is a foreign field."""
    yaml_path = _write_yaml(
        tmp_path,
        """
        device:
          id: bench-01
          name: Bench
          location: Lagos
        sensors: []
        skills: []
        reasoning:
          default_tier: rule
        gateway:
          enabled: false
          broker_url: mqtt://localhost
        actions:
          primary_alert_channel: sms
          relay:
            enabled: false
            gpio_pin: 26
            active_high: false
        """,
    )
    with caplog.at_level(logging.WARNING, logger="ori.config"):
        cfg = Config.load(yaml_path)
    assert "active_high" not in cfg.actions.relay
    assert "actions.relay.active_high dropped (foreign_field)" in caplog.text


class TestHostileDocumentIsRefused:
    """`Config.load` answers a malformed document with a refusal, never a traceback.

    Every case here must reach the caller as a refusal naming the file, never
    as a raw interpreter error: the loader exists to turn a bad document into a
    clear refusal.
    """

    def _load(self, tmp_path, content: str):
        path = tmp_path / "ori.yaml"
        path.write_text(content)
        return Config.load(str(path))

    def test_the_issues_own_reproducer_is_refused_naming_the_file(self, tmp_path):
        """The headline shape: a 5000-digit integer literal."""
        with pytest.raises(ConfigValidationError) as excinfo:
            self._load(
                tmp_path,
                "device:\n  id: x\n  rated_capacity_amps: " + "9" * 5000 + "\n",
            )
        assert "ori.yaml" in str(excinfo.value)

    def test_a_constructor_refusal_names_the_line(self, tmp_path):
        """The mark path, exercised by a literal short enough to be constructed.

        Every literal long enough to reach the interpreter's 4300-digit limit
        is also past the 4096-character scalar bound, so the bound refuses it
        first. A malformed timestamp is short, so it reaches a constructor and
        carries the node's mark.
        """
        with pytest.raises(ConfigValidationError) as excinfo:
            self._load(tmp_path, "device:\n  id: x\n  t: 2026-13-45T99:99:99\n")
        assert "line 3" in str(excinfo.value)
        assert "YAML parse error" in str(excinfo.value)

    def test_a_constructor_failure_that_is_not_the_digit_limit_is_also_refused(
        self, tmp_path
    ):
        """Not an integer literal: `datetime` refuses this one, not `int`."""
        with pytest.raises(ConfigValidationError) as excinfo:
            self._load(tmp_path, "device:\n  id: x\n  t: 2026-13-45T99:99:99\n")
        assert "ori.yaml" in str(excinfo.value)
        # The conversion's own message is withheld, as a document's text is.
        assert "cannot construct value: ValueError (line 3" in str(excinfo.value)

    @pytest.mark.parametrize(
        "document",
        [
            pytest.param(
                "device:\n  k: " + "[" * 5000 + "]" * 5000 + "\n", id="flow-seq"
            ),
            pytest.param(
                "device:\n  k: " + "{a: " * 3000 + "1" + "}" * 3000 + "\n",
                id="flow-map",
            ),
            pytest.param(
                # 500 levels, not 2000: at 2000 the document is past the
                # 1 MiB admission cap and that is what would refuse it.
                "".join("  " * i + f"k{i}:\n" for i in range(500))
                + "  " * 500
                + "v: 1\n",
                id="block",
            ),
        ],
    )
    def test_deep_nesting_is_refused_by_the_depth_bound(self, tmp_path, document):
        with pytest.raises(ConfigValidationError, match="nesting deeper than 32"):
            self._load(tmp_path, document)

    def test_a_document_nested_just_under_the_bound_loads(self, tmp_path):
        """The bound refuses hostile input, not a legitimately nested document.

        The deepest shipped example reaches depth 6. This composes to 31, one
        under the bound, and its value survives to the parsed config.
        """
        nesting = 27  # plus the four levels of mapping around it
        config = self._load(
            tmp_path,
            textwrap.dedent(
                """
                device:
                  id: bench-01
                  name: Bench
                  location: Lagos
                sensors: []
                skills: []
                reasoning:
                  default_tier: rule
                gateway:
                  enabled: false
                  broker_url: mqtt://localhost
                actions:
                  primary_alert_channel: sms
                  deep:
                    nested: PLACEHOLDER
                """
            ).replace("PLACEHOLDER", "[" * nesting + '"leaf"' + "]" * nesting),
        )
        value = config.raw["actions"]["deep"]["nested"]
        observed = 0
        while isinstance(value, list):
            value = value[0]
            observed += 1
        assert (observed, value) == (nesting, "leaf")

    def test_no_parser_failure_reaches_the_caller_unclassified(
        self, tmp_path, monkeypatch
    ):
        """The backstop, asserted rather than assumed.

        The parse step is wrapped rather than the two known shapes
        special-cased. The bounds and the constructor mark cover every
        shape reachable today, which leaves the general guard untested unless
        the parser is made to raise something none of them classify.

        The refusal must name the parse step. `Config.load` also classifies
        interpretation, and that outer guard would catch this too, so a test
        asserting only the exception type passes with the parse guard removed.
        """

        def _explode(*args, **kwargs):
            raise OverflowError("parser exploded")

        monkeypatch.setattr(yaml, "load", _explode)
        with pytest.raises(ConfigValidationError) as excinfo:
            self._load(tmp_path, "device:\n  id: x\n")
        message = str(excinfo.value)
        assert "ori.yaml" in message
        assert "OverflowError" in message
        assert "parser exploded" not in message
        # The parse step classifies it, not the wrapper around interpretation.
        # Both catch it, and each has to be a boundary in its own right; asserting
        # only the exception type would pass with the parse guard deleted.
        assert "could not be parsed" in message

    def test_the_depth_bound_is_pinned_at_exactly_32(self, tmp_path):
        """The last accepted depth and the first refused one, measured.

        Without both sides only the constant in the refusal message is pinned,
        and a bound can move without any test noticing.
        """
        prefix = "device:\n  id: x\n  k: "
        # Measured: the two mapping levels above `k` mean N brackets compose
        # to depth N + 2, so 30 is the last accepted and 31 the first refused.
        at_bound = prefix + "[" * 30 + "]" * 30 + "\n"
        past_bound = prefix + "[" * 31 + "]" * 31 + "\n"

        with pytest.raises(ConfigValidationError) as accepted:
            self._load(tmp_path, at_bound)
        assert "nesting deeper" not in str(accepted.value)

        with pytest.raises(ConfigValidationError, match="nesting deeper than 32"):
            self._load(tmp_path, past_bound)

    def test_an_alias_is_refused(self, tmp_path):
        """A depth bound that permits aliases bounds nothing — see the next test."""
        with pytest.raises(ConfigValidationError, match="aliases are not permitted"):
            self._load(tmp_path, "device: &d\n  id: x\nother: *d\n")

    def test_an_alias_chain_would_otherwise_build_a_graph_past_the_depth_bound(self):
        """Why aliases are refused rather than bounded.

        Each alias composes at its own shallow depth while referencing an
        already-composed node, so the depth bound never sees the graph the
        document actually builds. Asserted against the parser directly, since
        the loader now refuses the document before this can happen.
        """
        levels = 2000
        document = "a0: &a0 [x]\n" + "".join(
            f"a{i}: &a{i} [*a{i - 1}]\n" for i in range(1, levels)
        )
        graph = yaml.safe_load(document)

        node = graph[f"a{levels - 1}"]
        observed = 0
        while isinstance(node, list) and node:
            node = node[0]
            observed += 1
        assert observed == levels

        def visit(value):
            if isinstance(value, dict):
                return sum(visit(v) for v in value.values())
            if isinstance(value, list):
                return sum(visit(v) for v in value)
            return 1

        with pytest.raises(RecursionError):
            visit(graph)

    def test_an_oversized_mapping_is_refused(self, tmp_path):
        document = "device:\n  id: x\n" + "".join(f"  k{i}: 1\n" for i in range(1500))
        with pytest.raises(ConfigValidationError, match="more than 1000 keys"):
            self._load(tmp_path, document)

    def test_an_oversized_sequence_is_refused(self, tmp_path):
        document = "device:\n  id: x\n  k: [" + ",".join(["1"] * 1500) + "]\n"
        with pytest.raises(ConfigValidationError, match="more than 1000 entries"):
            self._load(tmp_path, document)

    def test_an_oversized_node_count_is_refused(self, tmp_path):
        document = "".join(f"k{i}: [1,2,3,4,5,6,7,8,9,0]\n" for i in range(2000))
        with pytest.raises(ConfigValidationError, match="more than 20000 nodes"):
            self._load(tmp_path, document)

    def test_the_limits_apply_to_an_environment_substituted_scalar(
        self, tmp_path, monkeypatch
    ):
        """The bounds see substituted values, not only what is on disk.

        An environment value can no longer become structure, so nesting is not
        the shape to test any more. Length still is: a substituted scalar is
        bounded exactly as a written one.
        """
        monkeypatch.setenv("ORI_TEST_INJECTED", "A" * 5000)
        with pytest.raises(ConfigValidationError, match="longer than 4096"):
            self._load(tmp_path, "device:\n  id: x\n  k: ${ORI_TEST_INJECTED}\n")

    def test_a_file_that_is_not_utf8_is_refused(self, tmp_path):
        """Found by the adversarial pass, not by the issue.

        The read happened in text mode with the host's locale encoding, so a
        corrupt or truncated download reached the caller as
        ``UnicodeDecodeError``. The encoding is now fixed, because a signed
        configuration has to decode to the same document on every device.
        """
        path = tmp_path / "ori.yaml"
        path.write_bytes(b"device:\n  id: \xff\xfe\xff\n")
        with pytest.raises(ConfigValidationError, match="not valid UTF-8"):
            Config.load(str(path))

    def test_a_non_ascii_document_loads_under_a_non_utf8_locale(self, tmp_path):
        """The other half: fixing the encoding must not refuse a legitimate file.

        Driven in a subprocess, because ``open()``'s default encoding comes
        from the C locale fixed at interpreter startup. Setting ``LC_ALL`` in
        ``os.environ`` afterwards changes nothing, so a monkeypatched version
        of this test passes whether or not the encoding is pinned.
        """
        path = tmp_path / "ori.yaml"
        path.write_text(
            textwrap.dedent(
                """
                device:
                  id: bench-01
                  name: Bench
                  location: Lagos — Ikeja
                sensors: []
                skills: []
                reasoning:
                  default_tier: rule
                gateway:
                  enabled: false
                  broker_url: mqtt://localhost
                actions:
                  primary_alert_channel: sms
                """
            ),
            encoding="utf-8",
        )
        env = dict(os.environ)
        env.update(
            LC_ALL="C",
            LANG="C",
            PYTHONCOERCECLOCALE="0",
            PYTHONUTF8="0",
            PYTHONIOENCODING="utf-8",
        )
        program = (
            "import sys; from ori.config import Config; "
            "print(Config.load(sys.argv[1]).device.location)"
        )
        completed = subprocess.run(
            [sys.executable, "-c", program, str(path)],
            capture_output=True,
            text=True,
            env=env,
            cwd=os.path.join(os.path.dirname(__file__), ".."),
        )
        assert completed.returncode == 0, completed.stderr
        assert "Lagos — Ikeja" in completed.stdout

    def test_an_overlong_scalar_is_refused(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="longer than 4096 characters"):
            self._load(tmp_path, "device:\n  id: x\n  k: " + "A" * 5000 + "\n")

    def test_the_scalar_bound_does_not_rest_on_the_interpreter_digit_limit(
        self, tmp_path
    ):
        """`PYTHONINTMAXSTRDIGITS=0` removes the interpreter's own limit.

        The headline reproducer is a 5000-digit integer, which the
        interpreter refuses only while that limit is in force and only for
        decimal. The loader's own bound has to be what refuses it.
        """
        for literal in ("9" * 5000, "0x" + "f" * 5000, "0b" + "1" * 5000):
            with pytest.raises(ConfigValidationError, match="longer than 4096"):
                self._load(tmp_path, f"device:\n  id: x\n  k: {literal}\n")

    def test_a_value_that_no_conversion_accepts_is_refused_not_raised(self, tmp_path):
        """The same defect, one step past the parse it was found in.

        `reasoning.escalation_threshold` is read through `float()`. A
        309-digit integer parses cleanly and then overflows; a string and a
        list fail differently again. None of them is a `YAMLError`, and
        `Config.load`'s callers catch nothing else.
        """
        for value in ("9" * 309, "abc", "[1]", "{a: 1}"):
            document = textwrap.dedent(
                f"""
                device:
                  id: bench-01
                  name: Bench
                  location: Lagos
                sensors: []
                skills: []
                reasoning:
                  default_tier: rule
                  escalation_threshold: {value}
                gateway:
                  enabled: false
                  broker_url: mqtt://localhost
                actions:
                  primary_alert_channel: sms
                """
            )
            with pytest.raises(ConfigValidationError) as excinfo:
                self._load(tmp_path, document)
            assert "ori.yaml" in str(excinfo.value)

    def test_the_top_level_shape_refusal_names_the_file(self, tmp_path):
        """The likeliest bad document of all: a truncated or zero-byte write."""
        for document in ("", "   \n\n", "just-a-string\n", "- a\n- b\n", "~\n"):
            with pytest.raises(ConfigValidationError) as excinfo:
                self._load(tmp_path, document)
            assert "ori.yaml" in str(excinfo.value)

    def test_a_valid_document_is_unaffected(self, tmp_path):
        config = self._load(
            tmp_path,
            textwrap.dedent(
                """
                device:
                  id: bench-01
                  name: Bench
                  location: Lagos
                sensors: []
                skills: []
                reasoning:
                  default_tier: rule
                gateway:
                  enabled: false
                  broker_url: mqtt://localhost
                actions:
                  primary_alert_channel: sms
                """
            ),
        )
        assert config.device.id == "bench-01"


class TestEnvironmentExpansionCannotRewriteTheDocument:
    """Environment expansion cannot rewrite the signed document.

    The signature was verified over the document as written, and the document
    the runtime built from was a textual substitution of it. A value carrying
    a quote and a newline did not stay inside the scalar it replaced.
    """

    def _load(self, tmp_path, content: str):
        path = tmp_path / "ori.yaml"
        path.write_text(textwrap.dedent(content))
        return Config.load(str(path))

    _DOCUMENT = """
        device:
          id: bench-01
          name: Bench
          location: Lagos
          site_type: office
          contact: "${ORI_TEST_INJECT}"
        sensors: []
        skills: []
        reasoning:
          default_tier: rule
        gateway:
          enabled: false
          broker_url: mqtt://localhost
        actions:
          primary_alert_channel: sms
        """

    @pytest.mark.parametrize(
        "injected",
        [
            pytest.param('+234000"\n  site_type: attacker\n  z: "y', id="sibling-key"),
            pytest.param('+234000"\nevil_top_level: 1\nz: "y', id="top-level-key"),
            pytest.param('+234000"\n  id: attacker\n  z: "y', id="overwrite-id"),
            pytest.param("+234000\"\n  name: 'x'\n  z: \"y", id="overwrite-name"),
        ],
    )
    def test_an_environment_value_cannot_add_or_replace_a_key(
        self, tmp_path, monkeypatch, injected
    ):
        monkeypatch.setenv("ORI_TEST_INJECT", injected)
        config = self._load(tmp_path, self._DOCUMENT)

        assert config.device.site_type == "office"
        assert config.device.id == "bench-01"
        assert config.device.name == "Bench"
        assert "evil_top_level" not in config.raw
        # Whatever it contained, it is still exactly one scalar.
        assert config.raw["device"]["contact"] == injected

    _KEY_DOCUMENT = """
        device:
          id: bench-01
          name: Bench
          location: Lagos
          site_type: office
          site_${ORI_TEST_INJECT}: attacker
        sensors: []
        skills: []
        reasoning:
          default_tier: rule
        gateway:
          enabled: false
          broker_url: mqtt://localhost
        actions:
          primary_alert_channel: sms
        """

    def test_an_environment_value_cannot_choose_a_key_name(self, tmp_path, monkeypatch):
        """A placeholder in key position is not a value.

        Expanding one lets an environment variable name the key it lands on,
        so `site_${SUFFIX}` becomes `site_type` and a signed setting moves —
        under a signature that still verifies, because the bytes on disk did
        not change.
        """
        monkeypatch.setenv("ORI_TEST_INJECT", "type")
        config = self._load(tmp_path, self._KEY_DOCUMENT)

        assert config.device.site_type == "office"
        assert "site_${ORI_TEST_INJECT}" in config.raw["device"]
        assert list(config.raw["device"]).count("site_type") == 1

    @pytest.mark.parametrize(
        "document",
        [
            pytest.param("${ORI_TEST_INJECT}: 1\n", id="plain-key"),
            pytest.param('"${ORI_TEST_INJECT}": 1\n', id="quoted-key"),
            pytest.param("a:\n  ${ORI_TEST_INJECT}: 1\n", id="nested-key"),
        ],
    )
    def test_a_placeholder_in_key_position_stays_literal(self, monkeypatch, document):
        monkeypatch.setenv("ORI_TEST_INJECT", "substituted")
        loaded = _load_config_document(document, "ori.yaml", expand_env=True)
        assert "${ORI_TEST_INJECT}" in str(loaded)
        assert "substituted" not in str(loaded)

    @pytest.mark.parametrize(
        "document",
        [
            pytest.param("? {a: 1}\n: 2\n", id="mapping-key"),
            pytest.param("? [a]\n: 2\n", id="sequence-key"),
        ],
    )
    def test_a_complex_key_is_refused_outright(self, document):
        """Why key position is inherited but cannot matter in an accepted document.

        Expansion is suppressed for everything inside a complex (`?`) key, and
        that guard is unreachable in a document the loader accepts, because a
        non-string key is refused when the mapping is constructed. Pinned here
        so the claim is a tested fact rather than an assumption: if complex
        keys ever became constructible, the inheritance would start to matter
        and this test would say so.
        """
        with pytest.raises(ConfigValidationError, match="keys must be strings"):
            _load_config_document(document, "ori.yaml", expand_env=True)

    def test_an_environment_value_cannot_become_a_merge_key(self, monkeypatch):
        """`<<` is not an ordinary key: it rewrites the mapping it appears in."""
        monkeypatch.setenv("ORI_TEST_INJECT", "<<")
        loaded = _load_config_document(
            "base:\n  b: 1\nd:\n  ${ORI_TEST_INJECT}:\n    c: 2\n",
            "ori.yaml",
            expand_env=True,
        )
        assert loaded["d"] == {"${ORI_TEST_INJECT}": {"c": 2}}

    def test_a_plain_scalar_still_has_its_whitespace_stripped(self, monkeypatch):
        """The parser strips a plain scalar, and substitution used to precede it.

        Without this an environment value with a stray trailing space types as
        a string, and a deployment that loads today stops loading.
        """
        monkeypatch.setenv("ORI_TEST_INJECT", "1000 ")
        assert (
            _load_config_document("k: ${ORI_TEST_INJECT}", "ori.yaml", expand_env=True)[
                "k"
            ]
            == 1000
        )
        # Quoting still means exactly what it says.
        assert (
            _load_config_document(
                'k: "${ORI_TEST_INJECT}"', "ori.yaml", expand_env=True
            )["k"]
            == "1000 "
        )

    def test_the_expanded_document_has_the_structure_that_was_signed(
        self, tmp_path, monkeypatch
    ):
        """The invariant, asserted directly rather than through one attack.

        Both passes parse the same bytes, so the key structure cannot differ,
        and a key is never expanded, so nothing can name a key either.
        """
        monkeypatch.setenv("ORI_TEST_INJECT", '+234000"\n  injected: 1\n  z: "y')
        text = textwrap.dedent(self._DOCUMENT)

        def shape(value):
            if isinstance(value, dict):
                return {key: shape(item) for key, item in value.items()}
            if isinstance(value, list):
                return [shape(item) for item in value]
            return None

        signed = _load_config_document(text, "ori.yaml")
        used = _load_config_document(text, "ori.yaml", expand_env=True)

        assert shape(signed) == shape(used)
        assert signed != used  # values did change; only the shape may not

        # Driven through `Config.load` as well, because the two calls above
        # would still agree if `Config.load` went back to substituting text.
        path = tmp_path / "ori.yaml"
        path.write_text(text)
        loaded = Config.load(str(path))
        assert shape(loaded.raw["device"]) == shape(signed["device"])
        assert loaded.device.site_type == "office"

    @pytest.mark.parametrize(
        ("document", "value", "expected"),
        [
            pytest.param("k: ${ORI_TEST_INJECT}", "8899", 8899, id="plain-int"),
            pytest.param("k: ${ORI_TEST_INJECT}", "true", True, id="plain-bool"),
            pytest.param("k: ${ORI_TEST_INJECT}", "1.5", 1.5, id="plain-float"),
            pytest.param("k: ${ORI_TEST_INJECT}", "text", "text", id="plain-str"),
            pytest.param(
                'k: "${ORI_TEST_INJECT}"', "8899", "8899", id="quoted-stays-str"
            ),
            pytest.param("k: '${ORI_TEST_INJECT}'", "8899", "8899", id="single-quoted"),
            pytest.param('k: "+234${ORI_TEST_INJECT}"', "555", "+234555", id="partial"),
            pytest.param("k: !!str ${ORI_TEST_INJECT}", "8899", "8899", id="tagged"),
        ],
    )
    def test_typing_matches_what_the_textual_substitution_produced(
        self, monkeypatch, document, value, expected
    ):
        """Expansion moved into the parser; it must not retype anything.

        A plain scalar still takes implicit typing from the substituted text
        and a quoted one still stays a string, because that is what the
        re-parse did.
        """
        monkeypatch.setenv("ORI_TEST_INJECT", value)
        loaded = _load_config_document(document, "ori.yaml", expand_env=True)
        assert loaded["k"] == expected
        assert type(loaded["k"]) is type(expected)

    def test_an_unset_variable_is_left_alone(self, monkeypatch):
        monkeypatch.delenv("ORI_TEST_ABSENT", raising=False)
        loaded = _load_config_document(
            "k: ${ORI_TEST_ABSENT}", "ori.yaml", expand_env=True
        )
        assert loaded["k"] == "${ORI_TEST_ABSENT}"

    def test_expansion_is_off_for_the_pass_the_signature_covers(self, monkeypatch):
        monkeypatch.setenv("ORI_TEST_INJECT", "substituted")
        loaded = _load_config_document("k: ${ORI_TEST_INJECT}", "ori.yaml")
        assert loaded["k"] == "${ORI_TEST_INJECT}"

    _SIGNED_ATTACK_DOCUMENT = """
        device:
          id: dev-01
          name: Test
          location: Lagos
          site_type: office
          contact: "${ORI_TEST_INJECT}"
          site_${ORI_TEST_INJECT}: attacker
        sensors: []
        skills: []
        reasoning: {}
        gateway: {}
        actions:
          primary_alert_channel: sms
          sms:
            enabled: false
        security:
          config_signature:
            require_signed: true
        """

    @pytest.mark.parametrize(
        ("injected", "label"),
        [
            pytest.param(
                '+234000"\n  site_type: attacker\n  z: "y',
                "value-breakout",
                id="value-breakout",
            ),
            pytest.param("type", "key-name", id="key-name"),
        ],
    )
    def test_a_verified_signature_still_means_what_it_says(
        self, tmp_path, monkeypatch, injected, label
    ):
        """The attack against a document that is actually signed.

        The other tests in this class drive `Config.load` with an unsigned
        document, which proves containment but not the property the issue is
        about: that a *verified* signature binds the semantics the runtime
        runs on. Here the trust anchor is supplied, the signature verifies,
        and the environment is hostile at the same time.
        """
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        monkeypatch.setenv("ORI_TEST_INJECT", injected)
        yaml_path = _write_yaml(
            tmp_path, _sign_config_yaml(self._SIGNED_ATTACK_DOCUMENT, private_key)
        )

        config = Config.load(yaml_path)

        assert config.security["config_signature"]["verified"] is True
        assert config.security["config_signature"]["required"] is True

        # The signed value, not one an environment variable chose.
        assert config.device.site_type == "office"
        device = config.raw["device"]
        assert device["site_${ORI_TEST_INJECT}"] == "attacker"
        assert "z" not in device
        assert "z" not in config.raw
        assert device["contact"] == injected
        # Exactly the keys the signed document declared.
        assert set(device) == {
            "id",
            "name",
            "location",
            "site_type",
            "contact",
            "site_${ORI_TEST_INJECT}",
            "timezone",
        } - {"timezone"} | ({"timezone"} if "timezone" in device else set())

    def test_a_substituted_merge_token_is_refused_not_applied(
        self, tmp_path, monkeypatch
    ):
        """`<<` in a plain value fails closed rather than merging anything.

        PyYAML resolves a plain `<<` to the merge tag wherever it appears, and
        `SafeLoader` has no constructor for one in value position, so the
        document is refused. Recorded because it is a behaviour an operator
        could hit with an ordinary-looking environment value, and because the
        refusal is the outcome that matters: the token is never honoured.
        """
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        monkeypatch.setenv("ORI_TEST_INJECT", "<<")
        yaml_path = _write_yaml(
            tmp_path, _sign_config_yaml(self._SIGNED_ATTACK_DOCUMENT, private_key)
        )

        with pytest.raises(ConfigValidationError, match="merge"):
            Config.load(yaml_path)


class TestNoShippedGeneratorEmitsAPlaceholderInKeyPosition:
    """The config-generating paths are checked for key-position placeholders.

    A placeholder is no longer expanded in key position, so a generator that
    emitted one would produce a document whose key stays literal. Nothing in
    this repository does. The provisioning backend that signs the phone's
    configuration is not in this repository and cannot be checked from here;
    the requirement on it is recorded in `DECISIONS.md` instead.
    """

    def _keys(self, value, found=None):
        found = [] if found is None else found
        if isinstance(value, dict):
            for key, item in value.items():
                found.append(str(key))
                self._keys(item, found)
        elif isinstance(value, list):
            for item in value:
                self._keys(item, found)
        return found

    @pytest.mark.parametrize(
        "example",
        [
            EXAMPLE_YAML,
            LINUX_EXAMPLE_YAML,
            PHONE_EXAMPLE_YAML,
            PHONE_GROWATT_EXAMPLE_YAML,
            PHONE_VICTRON_EXAMPLE_YAML,
        ],
    )
    def test_no_shipped_example_places_a_placeholder_in_a_key(self, example):
        document = yaml.safe_load(pathlib.Path(example).read_text(encoding="utf-8"))
        offenders = [key for key in self._keys(document) if "${" in key]
        assert offenders == [], offenders

    def test_the_installer_generator_emits_no_placeholder_key(self):
        """The one generator this repository owns, checked by parsing it.

        `ori/installer/linux.py` builds the configuration as dict literals, so
        every key it can emit is a literal in that source. Read with `ast`
        rather than by slicing text, so the check does not depend on the
        formatting of the block it examines.
        """
        source = (
            pathlib.Path(__file__).resolve().parents[1]
            / "ori"
            / "installer"
            / "linux.py"
        ).read_text(encoding="utf-8")
        offenders = [
            key.value
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Dict)
            for key in node.keys
            if isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and "${" in key.value
        ]
        assert offenders == [], offenders


class TestDuplicateKeysAreRefused:
    """A mapping with a duplicate key is refused."""

    def _load(self, tmp_path, content: str):
        path = tmp_path / "ori.yaml"
        path.write_text(content)
        return Config.load(str(path))

    def test_a_repeated_key_is_refused_rather_than_last_wins(self, tmp_path):
        """The signature covers the parsed document, so last-wins means a
        reviewer reads one rated capacity and the runtime uses another."""
        with pytest.raises(ConfigValidationError, match="duplicate configuration key"):
            self._load(
                tmp_path,
                "device:\n  rated_capacity_amps: 10.0\n  rated_capacity_amps: 5000.0\n",
            )

    def test_a_repeated_top_level_key_is_refused(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="duplicate configuration key"):
            self._load(tmp_path, "device:\n  id: a\nsensors: []\ndevice:\n  id: b\n")

    def test_the_refusal_names_the_key_and_the_line(self, tmp_path):
        with pytest.raises(ConfigValidationError) as excinfo:
            self._load(tmp_path, "device:\n  id: a\nsensors: []\ndevice:\n  id: b\n")
        message = str(excinfo.value)
        assert "'device'" in message
        assert "line 4" in message

    def test_a_non_string_key_is_refused(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="keys must be strings"):
            self._load(tmp_path, "1: x\n")

    def test_a_duplicate_is_refused_in_the_expanded_pass_too(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ORI_TEST_INJECT", "value")
        with pytest.raises(ConfigValidationError, match="duplicate configuration key"):
            self._load(tmp_path, 'device:\n  k: "${ORI_TEST_INJECT}"\n  k: 2\n')


class TestFileAdmissionIsBounded:
    """The file is admitted under bounds before it is read.

    The bounds the loader applies begin after the text is in memory. Getting
    it there was unbounded, and all of it happens before signature
    verification.
    """

    def test_a_fifo_is_refused_instead_of_blocking(self, tmp_path):
        """It blocked with no refusal and no timeout.

        Driven on a thread so that a regression is a failure rather than a
        hung suite: without `O_NONBLOCK` the open itself never returns, and
        `pytest.raises` can never be reached to report it.
        """
        path = tmp_path / "ori.yaml"
        os.mkfifo(path)

        outcome: list[Exception | None] = []

        def load() -> None:
            try:
                Config.load(str(path))
                outcome.append(None)
            except Exception as exc:  # noqa: BLE001 - recorded, then asserted
                outcome.append(exc)

        worker = threading.Thread(target=load, daemon=True)
        worker.start()
        worker.join(timeout=10)

        assert not worker.is_alive(), "Config.load blocked on a FIFO"
        raised = outcome[0]
        assert isinstance(raised, ConfigValidationError)
        assert "not a regular file" in str(raised)

    def test_a_symlinked_config_path_is_refused(self, tmp_path):
        """The Linux installer already refuses to write to one."""
        target = tmp_path / "real.yaml"
        target.write_text("device:\n  id: x\n")
        link = tmp_path / "ori.yaml"
        os.symlink(target, link)

        with pytest.raises(ConfigValidationError, match="symbolic link"):
            Config.load(str(link))

    def test_a_directory_is_refused(self, tmp_path):
        with pytest.raises(ConfigValidationError, match="not a regular file"):
            Config.load(str(tmp_path))

    def test_the_cap_stays_small_enough_to_exercise(self):
        """Pins the constant, and keeps the two tests below cheap.

        Both size the document they write from `_MAX_CONFIG_BYTES`, so a cap
        raised past this would have them writing gigabytes rather than
        reporting the change.
        """
        assert _MAX_CONFIG_BYTES == 1024 * 1024

    def test_an_oversized_document_is_refused(self, tmp_path):
        """Comments compose no nodes, so no structural bound can fire on them."""
        assert _MAX_CONFIG_BYTES <= 4 * 1024 * 1024, "cap too large for this test"
        path = tmp_path / "ori.yaml"
        with path.open("w") as handle:
            while path.stat().st_size <= _MAX_CONFIG_BYTES:
                handle.write("# " + "c" * 200 + "\n")
                handle.flush()

        with pytest.raises(ConfigValidationError, match="larger than"):
            Config.load(str(path))

    def test_an_oversized_document_is_not_read_past_the_cap(
        self, tmp_path, monkeypatch
    ):
        """Refusing a large file after reading all of it defeats the cap.

        The refusal is the visible half; the bound on what it costs to reach
        that refusal is the half the issue is actually about, and nothing else
        here observes it.
        """
        assert _MAX_CONFIG_BYTES <= 4 * 1024 * 1024, "cap too large for this test"
        path = tmp_path / "ori.yaml"
        filler = "# " + "c" * 200 + "\n"
        path.write_text(filler * ((_MAX_CONFIG_BYTES * 3) // len(filler)))
        assert path.stat().st_size > _MAX_CONFIG_BYTES * 2

        read_sizes: list[int] = []
        real_read = os.read

        def counting_read(descriptor: int, length: int) -> bytes:
            chunk = real_read(descriptor, length)
            read_sizes.append(len(chunk))
            return chunk

        monkeypatch.setattr(os, "read", counting_read)

        with pytest.raises(ConfigValidationError, match="larger than"):
            Config.load(str(path))

        assert sum(read_sizes) == _MAX_CONFIG_BYTES + 1

    def test_a_document_just_under_the_cap_is_admitted(self, tmp_path):
        """The cap refuses hostile input, not a large legitimate document."""
        assert _MAX_CONFIG_BYTES <= 4 * 1024 * 1024, "cap too large for this test"
        path = tmp_path / "ori.yaml"
        filler = "# " + "c" * 200 + "\n"
        body = "device:\n  id: bench-01\n"
        padding = filler * ((_MAX_CONFIG_BYTES - len(body) - 1024) // len(filler))
        path.write_text(body + padding)
        assert _MAX_CONFIG_BYTES - 4096 < path.stat().st_size < _MAX_CONFIG_BYTES

        with pytest.raises(ConfigValidationError) as excinfo:
            Config.load(str(path))
        assert "larger than" not in str(excinfo.value)


class TestSiblingReadersDoNotEscape:
    """Other readers of `ori.yaml` refuse what the loader refuses.

    Three other readers of `ori.yaml` parsed it independently and caught only
    `yaml.YAMLError`, so the 5000-digit integer escaped all three.
    """

    _HOSTILE = "device:\n  id: x\n  rated_capacity_amps: " + "9" * 5000 + "\n"

    def test_the_installer_device_id_reader_does_not_raise(self, tmp_path):
        """Its docstring says it must not raise and mask a clearer diagnosis."""
        from ori.installer.paths import _device_id

        path = tmp_path / "ori.yaml"
        path.write_text(self._HOSTILE)
        assert _device_id(path) == ""

    def test_the_doctor_profile_hints_reader_does_not_raise(self, tmp_path):
        path = tmp_path / "ori.yaml"
        path.write_text(self._HOSTILE)
        assert phone_doctor_hints(str(path)) == []

    def test_the_doctor_reports_a_hostile_document_as_a_failed_check(self, tmp_path):
        """Through the real entry point: a report, not a traceback."""
        path = tmp_path / "ori.yaml"
        path.write_text(self._HOSTILE)

        checks = run_phone_doctor(str(path))

        by_name = {check.name: check for check in checks}
        assert by_name["config.load"].status == "fail"


def test_secondary_contact_number_names_the_real_setting():
    from ori.config._skills import parse_skills

    entry = {
        "name": "skill-x",
        "version": "1.0",
        "config": {"secondary_contact_number": "+2348000000000"},
    }
    with pytest.raises(ConfigValidationError, match="actions.secondary_contact"):
        parse_skills([entry])


@pytest.mark.parametrize("channel", ["sms", "whatsapp"])
def test_hardened_posture_needs_an_operator_for_either_approval_channel(channel):
    """Either channel can carry a Tier C proposal to operator_contact."""
    from types import SimpleNamespace

    from ori.config import ActionChannelConfig
    from ori.config._posture import (
        validate_production_security_posture as _validate_production_security_posture,
    )

    actions = (
        ActionChannelConfig(primary_alert_channel="sms", sms={"enabled": True})
        if channel == "sms"
        else ActionChannelConfig(
            primary_alert_channel="whatsapp", whatsapp={"enabled": True}
        )
    )
    with pytest.raises(ConfigValidationError, match=f"when {channel} is enabled"):
        _validate_production_security_posture(
            device=SimpleNamespace(deployment_profile="production"),  # type: ignore[arg-type]
            gateway=SimpleNamespace(),  # type: ignore[arg-type]
            actions=actions,
            security={"skills": {"require_signed": True}},
            state=SimpleNamespace(),  # type: ignore[arg-type]
            database_path="ori_state.db",
            config_signature_verified=True,
        )


def test_skill_version_rejects_non_string(tmp_path):
    """skills[].version must be a string or absent — not str() of a mapping."""
    path = _write_yaml(
        tmp_path,
        """
        device:
          id: dev-1
          name: Lab Node
          location: lab
        sensors: []
        skills:
          - name: trip-relay
            version: {actions: [trip_relay]}
        """,
    )
    with pytest.raises(ConfigValidationError) as exc:
        Config.load(path)
    msg = str(exc.value)
    assert "version" in msg
    assert "trip-relay" in msg


def test_skill_version_accepts_string_and_absent(tmp_path):
    path = _write_yaml(
        tmp_path,
        """
        device:
          id: dev-1
          name: Lab Node
          location: lab
        sensors: []
        skills:
          - name: trip-relay
            version: "1.2.3"
          - name: other
        """,
    )
    cfg = Config.load(path)
    by_name = {s.name: s for s in cfg.skills}
    assert by_name["trip-relay"].version == "1.2.3"
    assert by_name["other"].version == ""


_STRING_FIELDS_YAML = """
device:
  id: {device_id}
  name: {device_name}
  location: {location}
sensors: []
skills:
  - name: {skill_name}
    version: {version}
"""
_STRING_FIELD_DEFAULTS = {
    "device_id": "dev-1",
    "device_name": "Lab Node",
    "location": "lab",
    "skill_name": "trip-relay",
    "version": "'1.2.3'",
}


@pytest.mark.parametrize(
    ("field", "context"),
    [
        ("device_id", "device.id"),
        ("device_name", "device.name"),
        ("location", "device.location"),
        ("skill_name", "skills[0].name"),
        ("version", "skills[0].version"),
    ],
)
@pytest.mark.parametrize(
    "value", ["{actions: [trip_relay]}", "[a, b]", "1.0", "2", "true", "2026-10-19"]
)
def test_string_fields_refuse_other_types(tmp_path, field, context, value):
    """A string field is refused, not str()-coerced, whatever other type YAML gives."""
    path = _write_yaml(
        tmp_path,
        _STRING_FIELDS_YAML.format(**dict(_STRING_FIELD_DEFAULTS, **{field: value})),
    )
    with pytest.raises(ConfigValidationError, match=re.escape(context)) as exc:
        Config.load(path)
    msg = str(exc.value)
    assert "must be a string" in msg
    scalar = not value.startswith(("{", "["))
    assert ("quote the value" in msg) is scalar
    if field == "version":
        assert "trip-relay" in msg


def test_a_null_skill_version_loads_as_absent(tmp_path):
    path = _write_yaml(
        tmp_path,
        _STRING_FIELDS_YAML.format(**dict(_STRING_FIELD_DEFAULTS, version="null")),
    )
    assert Config.load(path).skills[0].version == ""


@pytest.mark.parametrize("expand_env", [False, True])
@pytest.mark.parametrize(
    "document",
    ["<<: [{x: A}, {x: C}]\n", "<<: {x: A, x: C}\n", "<<: {x: A}\n<<: {y: C}\n"],
)
def test_the_config_reader_refuses_a_repeat_inside_a_merge(
    document: str, expand_env: bool
) -> None:
    with pytest.raises(ConfigValidationError, match="duplicate"):
        _load_config_document(document, "ori.yaml", expand_env=expand_env)


@pytest.mark.parametrize("process_limit", [0, 640, 4300])
def test_ori_yaml_integers_read_alike_under_any_process_digit_limit(
    process_limit: int,
) -> None:
    """`PYTHONINTMAXSTRDIGITS` may be lowered to 640; a document still reads."""
    import sys
    from decimal import Decimal

    import yaml

    from ori.config._document import _BoundedConfigSafeLoader

    expected = int(Decimal("7" * 1000))
    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(process_limit)
    try:
        loaded = yaml.load("a: " + "7" * 1000, Loader=_BoundedConfigSafeLoader)
        assert loaded["a"] == expected
    finally:
        sys.set_int_max_str_digits(before)


def test_an_explicit_int_refusal_never_quotes_an_expanded_secret(
    tmp_path, monkeypatch
) -> None:
    secret = "sk_live_SUPERSECRETTOKEN_abcdef1234567890"
    monkeypatch.setenv("ORI_TEST_SECRET", secret)
    path = tmp_path / "ori.yaml"
    path.write_text("a: !!int ${ORI_TEST_SECRET}\n")
    from ori.config._document import _load_config_document

    with pytest.raises(ConfigValidationError) as refused:
        _load_config_document(path.read_text(), str(path), expand_env=True)
    text = str(refused.value)
    assert "not an integer" in text
    assert "SUPERSECRET" not in text and "abcdef" not in text


class TestGsmReceiveInALegacyFile:
    """The modem receive switch is a boolean on an enabled modem with a port."""

    def _yaml(self, gsm_block: str) -> str:
        return f"""
device:
  id: dev-01
  name: Test
  location: Lagos
sensors: []
skills: []
reasoning:
  default_tier: local
  local_model: x
  model_path: /tmp
gateway:
  enabled: false
  broker_url: mqtt://localhost
actions:
  primary_alert_channel: sms
  sms:
    enabled: false
    gsm:
{gsm_block}
"""

    @pytest.mark.parametrize(
        "gsm_block",
        [
            '      enabled: true\n      port: /dev/ttyUSB0\n      receive: "true"\n',
            "      enabled: true\n      port: /dev/ttyUSB0\n      receive: 1\n",
        ],
        ids=["string", "integer"],
    )
    def test_a_non_boolean_receive_is_refused(self, tmp_path, gsm_block):
        with pytest.raises(ConfigValidationError, match="must be true or false"):
            Config.load(_write_yaml(tmp_path, self._yaml(gsm_block)))

    @pytest.mark.parametrize(
        "gsm_block",
        [
            "      enabled: false\n      port: /dev/ttyUSB0\n      receive: true\n",
            '      enabled: true\n      port: ""\n      receive: true\n',
            "      enabled: true\n      receive: true\n",
        ],
        ids=["modem_disabled", "port_empty", "port_absent"],
    )
    def test_receive_without_an_enabled_modem_and_port_is_refused(
        self, tmp_path, gsm_block
    ):
        with pytest.raises(ConfigValidationError, match="receive=true requires"):
            Config.load(_write_yaml(tmp_path, self._yaml(gsm_block)))

    def test_receive_on_an_enabled_modem_with_a_port_loads(self, tmp_path):
        block = "      enabled: true\n      port: /dev/ttyUSB0\n      receive: true\n"
        cfg = Config.load(_write_yaml(tmp_path, self._yaml(block)))
        assert cfg.actions.sms["gsm"]["receive"] is True

    @pytest.mark.parametrize("enabled", ['"true"', "1"], ids=["string", "integer"])
    def test_receive_reads_the_modem_flag_as_the_loader_does(self, tmp_path, enabled):
        block = (
            f"      enabled: {enabled}\n      port: /dev/ttyUSB0\n      receive: true\n"
        )
        cfg = Config.load(_write_yaml(tmp_path, self._yaml(block)))
        assert cfg.actions.sms["gsm"]["receive"] is True


def test_a_legacy_file_still_carrying_os_sandbox_loads(tmp_path):
    """The section is retired from runtime-config/v2; a legacy file ignores it."""
    body = TestGsmReceiveInALegacyFile()._yaml("      enabled: false\n")
    body += "os_sandbox:\n  exec_timeout_ms: abc\n"
    cfg = Config.load(_write_yaml(tmp_path, body))
    assert not hasattr(cfg, "os_sandbox")
