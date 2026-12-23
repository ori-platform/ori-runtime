# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import base64
import copy
import hashlib
import json
import os
import secrets
import sqlite3
import textwrap
import uuid
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori import cli_bridge
from ori.network.events import ActionResult, OriEvent, SensorReading
from ori.security.config_signatures import (
    CONFIG_SIGNATURE_SCHEMA,
    canonical_config_signature_payload,
)
from ori.state.store import StateStore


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


def _base_config(*, deployment_type: str = "phone") -> str:
    return f"""
    device:
      id: {deployment_type}-01
      name: Test Device
      location: Lagos
      deployment_type: {deployment_type}
      deployment_profile: development
    sensors:
      - id: pzem-power
        type: usb_power
        protocol: usb_serial
        poll_interval_ms: 1000
        device_path: socket://127.0.0.1:17891
    skills: []
    reasoning: {{}}
    gateway:
      enabled: false
    telemetry_export:
      enabled: true
      endpoint: http://127.0.0.1:8010/runtime/telemetry
      api_key_env: ORI_DEVICE_API_KEY
      flush_interval_s: 30
      batch_size: 50
      timeout_ms: 3000
      max_queue_size: 1000
    device_policy:
      enabled: false
    actions:
      primary_alert_channel: sms
      operator_contact: "+2348012345678"
      sms:
        enabled: false
      relay:
        enabled: false
    security:
      config_signature:
        require_signed: false
      skills:
        require_signed: false
    """


def _write_config(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "ori.yaml"
    path.write_text(textwrap.dedent(content), encoding="utf-8")
    return path


def _read_stdout_json(capsys) -> dict:
    captured = capsys.readouterr()
    assert captured.err == ""
    return json.loads(captured.out)


async def _seed_state_store(path: Path, action: str = "trip_relay") -> None:
    store = StateStore(str(path))
    await store.open()
    try:
        await store.append_history(
            OriEvent.from_reading(
                SensorReading(
                    sensor_id="pir_01",
                    sensor_type="motion",
                    value=1.0,
                    unit="binary",
                    timestamp=1_800_000_000_000,
                    quality=0.95,
                    metadata={"source": "test"},
                    producer_time="reported",
                ),
                device_id="dev-01",
            )
        )
        await store.log_action_for_event(
            ActionResult(
                action_name=action,
                tier="D",
                executed=True,
                approved=None,
                action_taken="open_relay",
                timestamp=1_800_000_000_100,
            ),
            trigger_name="dangerous_overcurrent",
            device_id="dev-01",
            sensor_id="pir_01",
            sensor_type="motion",
            record_key=uuid.uuid4().hex,
        )
    finally:
        await store.close()


def test_cli_bridge_config_validate_reports_signed_phone_posture(
    tmp_path, monkeypatch, capsys
):
    assert monkeypatch is not None, "a hardened config needs monkeypatch for its anchor"
    private_key, public_key_b64 = _ed25519_keypair()
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
    config_path = _write_config(
        tmp_path,
        _sign_config_yaml(
            _base_config().replace("require_signed: false", "require_signed: true"),
            private_key,
        ),
    )

    rc = cli_bridge.main(["config-validate", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["ok"] is True
    result = payload["result"]["config"]
    assert result["device"]["deployment_type"] == "phone"
    assert result["config_signature"] == {
        "required": True,
        "verified": True,
        "signer_id": "product-provisioning-test",
        "signed_at_ms": 1_800_000_000_000,
        "trust_anchor_env": "ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64",
    }
    assert result["telemetry_export"]["api_key_env"] == "ORI_DEVICE_API_KEY"
    assert result["telemetry_export"]["endpoint_host"] == "127.0.0.1"
    assert result["phone_runtime_mobile"]["applies"] is True
    assert result["phone_runtime_mobile"]["socket_bridge_sensor_ids"] == ["pzem-power"]
    assert result["phone_runtime_mobile"]["tier_c_physical_authority"] is False
    assert public_key_b64 not in json.dumps(payload)


def test_cli_bridge_config_validate_accepts_public_noun_verb_command(tmp_path, capsys):
    config_path = _write_config(tmp_path, _base_config())

    rc = cli_bridge.main(["config", "validate", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "config validate"
    assert payload["result"]["valid"] is True


def test_cli_bridge_config_show_preserves_edge_node_deployment_type(tmp_path, capsys):
    config_path = _write_config(tmp_path, _base_config(deployment_type="edge_node"))

    rc = cli_bridge.main(["config", "show", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 0
    result = payload["result"]["config"]
    assert result["device"]["deployment_type"] == "edge_node"
    assert result["phone_runtime_mobile"]["applies"] is False
    assert result["phone_runtime_mobile"]["tier_c_physical_authority"] is None


def test_cli_bridge_config_show_accepts_legacy_alias_during_cli_migration(
    tmp_path, capsys
):
    config_path = _write_config(tmp_path, _base_config(deployment_type="edge_node"))

    rc = cli_bridge.main(["config-show", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "config show"


def test_cli_bridge_invalid_config_returns_structured_json(tmp_path, capsys):
    config_path = _write_config(
        tmp_path,
        _base_config(deployment_type="edge-phone"),
    )

    rc = cli_bridge.main(["config-validate", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "config_validation_error"
    assert "deployment_type" in payload["error"]["detail"]


def test_cli_bridge_health_snapshot_preserves_device_policy_caps(monkeypatch, capsys):
    async def _fake_health_snapshot(socket_path: str, timeout_ms: int):
        assert socket_path == "/tmp/ori-health.sock"
        assert timeout_ms == 500
        return {
            "schema_version": 1,
            "ok": True,
            "health": {
                "device_id": "phone-01",
                "device_policy": {
                    "available": True,
                    "alert_sms_monthly_cap": 10,
                    "alert_whatsapp_monthly_cap": 20,
                },
            },
        }

    monkeypatch.setattr(cli_bridge, "_read_health_snapshot", _fake_health_snapshot)

    rc = cli_bridge.main(
        [
            "health",
            "snapshot",
            "--socket",
            "/tmp/ori-health.sock",
            "--timeout-ms",
            "500",
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["result"]["health"]["device_policy"]["alert_sms_monthly_cap"] == 10
    assert (
        payload["result"]["health"]["device_policy"]["alert_whatsapp_monthly_cap"] == 20
    )


@pytest.mark.parametrize(
    "reply",
    [
        b'{"ok": true, "n": ' + b"9" * 5000 + b"}\n",
        b"[" * 12000 + b"]" * 12000 + b"\n",
        b'{"ok": \xff}\n',
    ],
    ids=[
        "an integer past the digit limit",
        "nesting past the recursion limit",
        "invalid utf-8",
    ],
)
async def test_a_health_reply_that_is_not_json_is_refused_as_invalid_json(reply):
    import tempfile

    directory = Path(tempfile.mkdtemp(prefix="ori-hs-", dir="/tmp"))
    path = directory / "health.sock"

    async def answer(reader, writer):
        await reader.readline()
        writer.write(reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_unix_server(answer, path=str(path))
    try:
        rc, payload = await asyncio.to_thread(
            cli_bridge.run_bridge, ["health", "snapshot", "--socket", str(path)]
        )
    finally:
        server.close()
        await server.wait_closed()
        path.unlink(missing_ok=True)
        directory.rmdir()
    assert payload["ok"] is False
    assert payload["error"]["code"] == "health_socket_invalid_json", payload
    assert rc == 2


def test_cli_bridge_state_action_log_reads_runtime_store(tmp_path, monkeypatch, capsys):
    config_path = _relative_store_config(tmp_path / "data")
    asyncio.run(_seed_state_store(tmp_path / "data" / "ori_state.db"))
    monkeypatch.chdir(tmp_path)

    rc = cli_bridge.main(["state", "action-log", "--path", str(config_path), "limit=5"])

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "state action-log"
    assert payload["result"][0]["action_name"] == "trip_relay"
    assert payload["result"][0]["tier"] == "D"
    assert payload["result"][0]["executed"] is True
    assert payload["result"][0]["sensor_id"] == "pir_01"


def test_cli_bridge_state_history_requires_sensor_id(tmp_path, monkeypatch, capsys):
    config_path = _relative_store_config(tmp_path / "data")
    asyncio.run(_seed_state_store(tmp_path / "data" / "ori_state.db"))
    monkeypatch.chdir(tmp_path)

    rc = cli_bridge.main(["state", "history", "--path", str(config_path), "limit=5"])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["command"] == "state history"
    assert payload["error"]["code"] == "invalid_arguments"
    assert "sensor_id" in payload["error"]["detail"]


def test_cli_bridge_state_history_reads_bounded_sensor_history(
    tmp_path, monkeypatch, capsys
):
    config_path = _relative_store_config(tmp_path / "data")
    asyncio.run(_seed_state_store(tmp_path / "data" / "ori_state.db"))
    monkeypatch.chdir(tmp_path)

    rc = cli_bridge.main(
        [
            "state",
            "history",
            "--path",
            str(config_path),
            "sensor_id=pir_01",
            "limit=5",
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "state history"
    # The store's own receipt travels beside the producer's timestamp.
    received = [row.pop("received_at_ms") for row in payload["result"]]
    assert received and all(isinstance(value, int) and value > 0 for value in received)
    assert payload["result"] == [
        {
            "sensor_id": "pir_01",
            "sensor_type": "motion",
            "value": 1.0,
            "unit": "binary",
            "timestamp": 1_800_000_000_000,
            "quality": 0.95,
            "metadata": {"source": "test"},
            "producer_time": "reported",
        }
    ]


def test_cli_bridge_state_rejects_unknown_filter(tmp_path, monkeypatch, capsys):
    config_path = _relative_store_config(tmp_path / "data")
    asyncio.run(_seed_state_store(tmp_path / "data" / "ori_state.db"))
    monkeypatch.chdir(tmp_path)

    rc = cli_bridge.main(
        ["state", "action-log", "--path", str(config_path), "table=sensor_history"]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "invalid_arguments"
    assert "unsupported filter" in payload["error"]["detail"]


def test_cli_bridge_state_rejects_missing_database(tmp_path, monkeypatch, capsys):
    """A read must refuse an absent store, not build one and answer from it."""
    home = tmp_path / "data"
    config_path = _relative_store_config(home)
    monkeypatch.chdir(tmp_path)

    rc = cli_bridge.main(["state", "action-log", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "state_store_unavailable"
    assert "does not exist" in payload["error"]["detail"]
    assert str(home / "ori_state.db") in payload["error"]["detail"]
    assert not (home / "ori_state.db").exists()
    assert not (tmp_path / "ori_state.db").exists()


def test_cli_bridge_state_separates_an_absent_store_from_one_that_is_not_a_file(
    tmp_path, monkeypatch, capsys
):
    """A directory in the store's place is a wrong path, not a fresh device."""
    home = tmp_path / "data"
    config_path = _relative_store_config(home)
    (home / "ori_state.db").mkdir()
    monkeypatch.chdir(tmp_path)

    cli_bridge.main(["state", "action-log", "--path", str(config_path)])

    detail = _read_stdout_json(capsys)["error"]["detail"]
    assert "is not a file" in detail
    assert "does not exist" not in detail


def test_cli_bridge_state_read_requires_the_installation_it_reads(
    tmp_path, monkeypatch, capsys
):
    """Without a configuration the command cannot know whose store it opened."""
    asyncio.run(_seed_state_store(tmp_path / "ori_state.db"))
    monkeypatch.chdir(tmp_path)

    rc = cli_bridge.main(["state", "action-log"])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["error"]["code"] == "invalid_arguments"
    assert "--path" in payload["error"]["detail"]


def test_cli_bridge_state_reads_the_store_the_config_names_not_the_cwd(
    tmp_path, monkeypatch, capsys
):
    """A store sitting in the caller's directory must not answer for another."""
    home = tmp_path / "data"
    config_path = _relative_store_config(home)
    asyncio.run(_seed_state_store(home / "ori_state.db"))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    asyncio.run(_seed_state_store(elsewhere / "ori_state.db", action="close_gas_valve"))
    monkeypatch.chdir(elsewhere)

    cli_bridge.main(["state", "action-log", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert payload["result"][0]["action_name"] == "trip_relay"


def test_cli_bridge_skills_validate_reports_invalid_skill(tmp_path, capsys):
    skill_dir = tmp_path / "skills" / "bad-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "skill.yaml").write_text(
        textwrap.dedent(
            """
            name: bad-skill
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: usb_power
            triggers:
              - name: missing_tier
                condition: value > 1
            actions:
              available:
                - name: log_to_dashboard
                  tier: A
              defaults:
                missing_tier: [log_to_dashboard]
            """
        ),
        encoding="utf-8",
    )

    rc = cli_bridge.main(
        ["skills", "validate", "--skills-dir", str(tmp_path / "skills")]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 0
    assert payload["result"]["valid"] is False
    # A skill that never parsed is not activatable either. Reporting it as
    # activatable would describe a malformed skill as runnable.
    assert payload["result"]["activatable"] is False
    assert payload["result"]["skill_count"] == 0
    assert payload["result"]["errors"][0]["code"] == "skill_validation_error"
    assert "action_tier" in payload["result"]["errors"][0]["detail"]


_ACTIVATABLE_SKILL = """
name: community-skill
version: 0.1.0
author: test
signature: bundled
sensors_required:
  - type: usb_power
triggers:
  - name: warm
    condition: value > 1
    action_tier: A
actions:
  available:
    - name: log_to_dashboard
      tier: A
  defaults:
    warm: [log_to_dashboard]
"""


def _write_community_skill_with_hooks(tmp_path: Path) -> Path:
    skills_dir = tmp_path / "skills"
    skill_dir = skills_dir / "community-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "skill.yaml").write_text(
        textwrap.dedent(_ACTIVATABLE_SKILL), encoding="utf-8"
    )
    (skill_dir / "hooks.py").write_text("MARKER = 1\n", encoding="utf-8")
    return skills_dir


def test_cli_bridge_skills_list_does_not_report_valid_for_unactivatable_skill(
    tmp_path, capsys, monkeypatch
):
    """`valid` must not be true for a skill the runtime refuses to activate.

    The aggregate is what automation branches on. Reporting `valid: true` while
    burying `activation.ok: false` inside the per-skill entry would put the
    safe-looking answer in the field consumers read and the disqualifying
    detail in one they do not.
    """
    monkeypatch.setattr(
        "ori.skills.loader.SkillLoader._verify_community_signature",
        lambda self, raw, skill_dir: None,
    )
    skills_dir = _write_community_skill_with_hooks(tmp_path)

    rc = cli_bridge.main(["skills", "list", "--skills-dir", str(skills_dir)])

    payload = _read_stdout_json(capsys)
    result = payload["result"]
    assert rc == 0
    # Listing still describes the skill — that is what listing is for.
    assert result["skill_count"] == 1
    assert result["skills"][0]["name"] == "community-skill"
    assert result["skills"][0]["activation"]["ok"] is False
    assert result["skills"][0]["activation"]["code"] == "hooks_not_activatable"
    # But it is not reported as usable.
    assert result["valid"] is False
    assert result["activatable"] is False
    assert result["unactivatable_count"] == 1


def test_cli_bridge_skills_validate_rejects_unactivatable_skill(
    tmp_path, capsys, monkeypatch
):
    """Validation fails for anything the runtime would refuse to activate."""
    monkeypatch.setattr(
        "ori.skills.loader.SkillLoader._verify_community_signature",
        lambda self, raw, skill_dir: None,
    )
    skills_dir = _write_community_skill_with_hooks(tmp_path)

    rc = cli_bridge.main(["skills", "validate", "--skills-dir", str(skills_dir)])

    payload = _read_stdout_json(capsys)
    result = payload["result"]
    assert rc == 0
    assert result["valid"] is False
    assert result["activatable"] is False
    assert result["skill_count"] == 0
    assert result["errors"][0]["code"] == "skill_security_error"
    assert "not first-party" in result["errors"][0]["detail"]


def test_cli_bridge_skills_commands_report_valid_for_an_activatable_skill(
    tmp_path, capsys, monkeypatch
):
    """The aggregate is not simply always false — a clean skill still passes."""
    monkeypatch.setattr(
        "ori.skills.loader.SkillLoader._verify_community_signature",
        lambda self, raw, skill_dir: None,
    )
    skills_dir = tmp_path / "skills"
    skill_dir = skills_dir / "community-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "skill.yaml").write_text(
        textwrap.dedent(_ACTIVATABLE_SKILL), encoding="utf-8"
    )

    for command in ("list", "validate"):
        rc = cli_bridge.main(["skills", command, "--skills-dir", str(skills_dir)])
        result = _read_stdout_json(capsys)["result"]
        assert rc == 0, command
        assert result["valid"] is True, command
        assert result["activatable"] is True, command
        assert result["skill_count"] == 1, command


def test_cli_bridge_skills_commands_never_execute_hooks(tmp_path, capsys, monkeypatch):
    """Neither command runs hook code, for any skill it reports on."""
    monkeypatch.setattr(
        "ori.skills.loader.SkillLoader._verify_community_signature",
        lambda self, raw, skill_dir: None,
    )
    sentinel = tmp_path / "executed.marker"
    skills_dir = tmp_path / "skills"
    skill_dir = skills_dir / "community-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "skill.yaml").write_text(
        textwrap.dedent(_ACTIVATABLE_SKILL), encoding="utf-8"
    )
    (skill_dir / "hooks.py").write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('executed')\n",
        encoding="utf-8",
    )

    for command in ("list", "validate"):
        cli_bridge.main(["skills", command, "--skills-dir", str(skills_dir)])
        _read_stdout_json(capsys)
        assert not sentinel.exists(), f"skills {command} executed hooks.py"


def test_cli_bridge_unknown_command_returns_json_error(capsys):
    rc = cli_bridge.main(["unknown"])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "unknown_command"


def test_cli_bridge_public_group_requires_supported_subcommand(capsys):
    rc = cli_bridge.main(["config", "reload"])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "unknown_command"
    assert "expected one of: show, validate" in payload["error"]["detail"]


# ─── Gateway posture in `config show` ─────────────────────────────────────────


_GATEWAY_CONFIG_BASE = """\
device:
  id: gw-device-01
  name: Gateway Device
  location: Lagos
sensors:
  - id: cpu
    type: cpu_percent
    protocol: psutil
    poll_interval_ms: 1000
skills: []
reasoning:
  default_tier: rule
gateway:
"""


def _config_with_gateway(tmp_path: Path, gateway: str) -> Path:
    """Write a config whose ``gateway:`` block is *gateway*.

    Composed rather than interpolated into a ``textwrap.dedent`` block: dedent
    runs after substitution, so an injected block's own indentation becomes the
    common prefix and silently mangles the surrounding YAML.
    """
    cfg = tmp_path / "ori.yaml"
    cfg.write_text(_GATEWAY_CONFIG_BASE + gateway + "\n", encoding="utf-8")
    return cfg


def _gateway_from_show(capsys, cfg: Path) -> dict:
    rc = cli_bridge.main(["config", "show", "--path", str(cfg)])
    payload = _read_stdout_json(capsys)
    assert rc == 0
    return payload["result"]["config"]["gateway"]


def test_config_show_reports_disabled_gateway(tmp_path, capsys):
    cfg = _config_with_gateway(tmp_path, "  enabled: false\n  broker_url: ''")
    gateway = _gateway_from_show(capsys, cfg)

    assert gateway["enabled"] is False
    assert gateway["broker_configured"] is False


@pytest.mark.parametrize(
    ("broker_url", "host", "port", "scheme"),
    [
        ("mqtt://localhost", "localhost", 1883, "mqtt"),
        ("localhost", "localhost", 1883, "mqtt"),
        ("mqtts://localhost", "localhost", 8883, "mqtts"),
        ("mqtt://127.0.0.1:1884", "127.0.0.1", 1884, "mqtt"),
    ],
    ids=["default_port", "bare_host", "mqtts_default_port", "explicit_port"],
)
def test_config_show_normalises_broker_url_like_the_runtime(
    tmp_path, capsys, broker_url, host, port, scheme
):
    """Diagnostics must agree with the transport about defaults and bare hosts.

    A raw `urlparse()` reported no port for `mqtt://localhost` and no host for a
    bare `localhost`, so doctor warned about a broker the runtime would have
    reached. Both now use `parse_gateway_broker_endpoint`.
    """
    cfg = _config_with_gateway(tmp_path, f"  enabled: true\n  broker_url: {broker_url}")
    gateway = _gateway_from_show(capsys, cfg)

    assert gateway["broker_host"] == host
    assert gateway["broker_port"] == port
    assert gateway["broker_scheme"] == scheme
    assert "broker_error" not in gateway


@pytest.mark.parametrize(
    ("broker_url", "expected"),
    [
        ("mqtt://localhost:notaport", "invalid port"),
        ("mqtt://", "must include a broker host"),
        ("http://localhost", "must use mqtt://"),
        ("''", "is required when gateway.enabled is true"),
    ],
    ids=["bad_port", "no_host", "bad_scheme", "empty"],
)
def test_enabled_gateway_with_unusable_broker_url_fails_validation(
    tmp_path, capsys, broker_url, expected
):
    """An unusable endpoint is invalid configuration, not broker unavailability.

    Returning success with a `broker_error` field would make a config the
    transport cannot act on look merely degraded. It fails validation instead,
    so doctor's mandatory `config.valid` check catches it.
    """
    cfg = _config_with_gateway(tmp_path, f"  enabled: true\n  broker_url: {broker_url}")

    rc = cli_bridge.main(["config", "show", "--path", str(cfg)])

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "config_validation_error"
    assert expected in payload["error"]["detail"]


def test_disabled_gateway_tolerates_an_unusable_broker_url(tmp_path, capsys):
    """A disabled gateway never connects, so its stale URL is not an error."""
    cfg = _config_with_gateway(
        tmp_path, "  enabled: false\n  broker_url: mqtt://localhost:notaport"
    )
    gateway = _gateway_from_show(capsys, cfg)

    assert gateway["enabled"] is False
    assert "invalid port" in gateway["broker_error"]


def test_config_show_names_the_secret_variable_but_never_its_value(
    tmp_path, capsys, monkeypatch
):
    """The variable name is useful; the value is not this command's to emit.

    Presence is not reported at all — the service reads the secret from its own
    environment file, which this process does not inherit.
    """
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", "super-secret-value")
    cfg = _config_with_gateway(
        tmp_path,
        "  enabled: true\n  broker_url: mqtt://127.0.0.1:1883\n"
        "  auth:\n    enabled: true\n    shared_secret_env: GATEWAY_SHARED_SECRET",
    )
    rc = cli_bridge.main(["config", "show", "--path", str(cfg)])
    raw = capsys.readouterr().out
    gateway = json.loads(raw)["result"]["config"]["gateway"]

    assert rc == 0
    assert gateway["shared_secret_env"] == "GATEWAY_SHARED_SECRET"
    assert "shared_secret_env_set" not in gateway
    assert "super-secret-value" not in raw


# --------------------------------------------------------------------------
# Commissioned safety binding ceremony
# --------------------------------------------------------------------------
#
# The bridge exists here because CLI-7 stops the CLI reading `ori.yaml` and
# CLI-9 stops it driving a contactor. What it must not do is form a second
# opinion: `deliver` runs the runtime's own verifier over the context the
# loader builds at startup, so a document accepted here is the one accepted
# then.


def _commissioning_config(
    tmp_path: Path,
    *,
    hardened: bool = False,
    monkeypatch: pytest.MonkeyPatch | None = None,
) -> Path:
    """A config the runtime would load, in the posture the test needs.

    Hardened posture is reached the way a deployment reaches it, not by
    mutating a loaded object: the whole chain the loader enforces has to be
    satisfied, config signature included, because the config the bridge reads
    is the config the runtime reads.
    """
    body = textwrap.dedent(f"""\
        device:
          id: bench-01
          name: Bench
          location: Test Lab
          deployment_profile: development
        sensors:
          - id: load-current
            type: cpu_percent
            protocol: psutil
            poll_interval_ms: 1000
        skills: []
        reasoning:
          default_tier: rule
        actions:
          relay:
            enabled: false
            gpio_pin: 26
        logging:
          level: INFO
          file: {tmp_path / "ori.log"}
        """)
    config_path = tmp_path / "ori.yaml"
    if not hardened:
        config_path.write_text(body, encoding="utf-8")
        return config_path

    assert monkeypatch is not None, "a hardened config needs monkeypatch for its anchor"
    private_key, public_key_b64 = _ed25519_keypair()
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
    body += textwrap.dedent(f"""\
        security:
          enforce_production_posture: true
          skills:
            require_signed: true
          config_signature:
            require_signed: true
            trust_anchor_env: ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64
        state:
          encryption:
            mode: filesystem_required
            encrypted_path_prefixes: ["{tmp_path}"]
        """)
    config_path.write_text(_sign_config_yaml(body, private_key), encoding="utf-8")
    return config_path


def _bench_source_sha256(sensor_id: str = "load-current") -> str | None:
    """The digest of the source `_commissioning_config` declares for a sensor."""
    import tempfile

    from tests.commissioning.signing import config_source_sha256

    with tempfile.TemporaryDirectory() as scratch:
        return config_source_sha256(_commissioning_config(Path(scratch)), sensor_id)


def _bench_envelope(**overrides):
    """A binding with both proof legs unless a test overrides one."""
    from tests.commissioning.signing import (
        EPHEMERAL_SEED,
        local_gpio_binding,
        sign_envelope,
    )

    overrides.setdefault("proof_method", "actuate_and_observe")
    overrides.setdefault("control_proof_method", "commanded_and_observed")
    overrides.setdefault("source_sha256", _bench_source_sha256())
    binding = local_gpio_binding(
        device_id="bench-01",
        sensor_id="load-current",
        gpio_pin=26,
        active_high=False,
        **overrides,
    )
    return sign_envelope(binding, EPHEMERAL_SEED)


def _other_seed() -> str:
    from tests.commissioning.signing import EPHEMERAL_SEED_OTHER

    return EPHEMERAL_SEED_OTHER


def _anchor(monkeypatch, seed: str | None = None) -> None:
    from ori.security.commissioning.anchors import COMMISSIONING_ANCHOR_ENV
    from tests.commissioning.signing import EPHEMERAL_SEED, public_key_b64

    monkeypatch.setenv(COMMISSIONING_ANCHOR_ENV, public_key_b64(seed or EPHEMERAL_SEED))


def _relative_store_config(home: Path) -> Path:
    """A configuration declaring its store the way every generated one does."""
    home.mkdir(parents=True, exist_ok=True)
    body = textwrap.dedent("""\
        device:
          id: bench-01
          name: Bench
          location: Test Lab
          deployment_profile: development
        sensors:
          - id: load-current
            type: cpu_percent
            protocol: psutil
            poll_interval_ms: 1000
        skills: []
        reasoning:
          default_tier: rule
        actions:
          relay:
            enabled: false
            gpio_pin: 26
        logging:
          level: INFO
          file: ori.log
        """)
    config_path = home / "ori.yaml"
    config_path.write_text(body, encoding="utf-8")
    return config_path


def test_the_bridge_looks_for_the_store_beside_the_config_not_the_caller(
    tmp_path, monkeypatch, capsys
):
    """`--path` names an installation, so the answer cannot depend on the cwd."""
    home = tmp_path / "data"
    config_path = _relative_store_config(home)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    rc = cli_bridge.main(["commissioning", "proof-export", "--path", str(config_path)])

    error = _read_stdout_json(capsys)["error"]
    assert rc != 0
    assert error["code"] == "no_provisional_binding"
    assert str(home / "ori_state.db") in error["detail"]
    assert str(elsewhere) not in error["detail"]


def test_a_store_beside_the_config_is_found_from_any_directory(
    tmp_path, monkeypatch, capsys
):
    """A present store stops the refusal, and no second store is created."""
    home = tmp_path / "data"
    config_path = _relative_store_config(home)
    store = sqlite3.connect(home / "ori_state.db")
    store.execute("CREATE TABLE present (x)")
    store.close()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    cli_bridge.main(["commissioning", "proof-export", "--path", str(config_path)])

    error = _read_stdout_json(capsys)["error"]
    assert "no state store" not in error["detail"]
    # Opening a store applies the DDL, so a store materialising here is the
    # command having built the runtime's durable state in the wrong place.
    assert not (elsewhere / "ori_state.db").exists()


async def _retain_own_binding(config_path: Path) -> None:
    """An in-force binding this device itself holds."""
    from ori.config import Config

    config = Config.load(str(config_path))
    store = StateStore(db_path=config.database_path)
    await store.open()
    try:
        await store.retain_commissioned_binding(
            binding_seq=3,
            canonical_hash="sha256:" + "b" * 64,
            device_id=config.device.id,
            inventory_generation=1,
            signer_id="commissioning-test",
            supersedes=None,
            canonical_json="{}",
            signature="ed25519:" + base64.b64encode(b"\x00" * 64).decode(),
            zones_json=json.dumps(
                [
                    {
                        **_legacy_zone(),
                        "control_proof_method": "commanded_and_observed",
                        "control_proof_performed_at_ms": 1800000000000,
                    }
                ]
            ),
        )
    finally:
        await store.close()


def test_inventory_reads_the_binding_beside_the_config_from_any_directory(
    tmp_path, monkeypatch, capsys
):
    """The baseline a producer chains onto cannot depend on the caller's cwd.

    Reporting no accepted binding when one is held invites a first-sequence
    document over a device that already holds one.
    """
    home = tmp_path / "data"
    config_path = _relative_store_config(home)
    asyncio.run(_retain_own_binding(config_path))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])

    result = _read_stdout_json(capsys)["result"]
    assert result["accepted_binding_seq"] == 3
    assert result["accepted_binding_hash"] == "sha256:" + "b" * 64


def test_cli_bridge_commissioning_inventory_reports_the_candidate_set(tmp_path, capsys):
    config_path = _commissioning_config(tmp_path)

    rc = cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])

    payload = _read_stdout_json(capsys)
    assert rc == 0
    result = payload["result"]
    assert result["device_id"] == "bench-01"
    assert result["sensor_ids"] == ["load-current"]
    assert result["actuators"] == [{"kind": "local_gpio", "identity": {"gpio_pin": 26}}]
    assert result["deployment_posture"] == "development"
    assert result["accepted_binding_seq"] == 0
    assert result["accepted_binding_hash"] is None


def test_cli_bridge_commissioning_inventory_omits_polarity(tmp_path, capsys):
    """Polarity is the question the ceremony asks, not one the device answers."""
    config_path = _commissioning_config(tmp_path)

    cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])

    result = _read_stdout_json(capsys)["result"]
    identity = result["actuators"][0]["identity"]
    assert identity == {"gpio_pin": 26}
    assert "active_high" not in identity
    # Nor a generation the runtime does not have to compare against.
    assert "inventory_generation" not in result


def test_cli_bridge_commissioning_inventory_reports_hardened_posture(
    tmp_path, monkeypatch, capsys
):
    config_path = _commissioning_config(
        tmp_path, hardened=True, monkeypatch=monkeypatch
    )

    cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])

    assert _read_stdout_json(capsys)["result"]["deployment_posture"] == "production"


def test_cli_bridge_commissioning_deliver_stages_an_accepted_binding(
    tmp_path, monkeypatch, capsys
):
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 0
    result = payload["result"]
    assert result["accepted"] is True
    assert result["installed"] is True
    assert result["binding_seq"] == 1
    # Staged, not live: the runtime reads it when it next starts.
    assert "next starts" in result["message"]
    assert result["state"] == "in_force" and result["unproven_zones"] == []
    staged = tmp_path / BINDING_RELATIVE_PATH
    assert json.loads(staged.read_text()) == json.loads(source.read_text())


def test_cli_bridge_commissioning_deliver_refuses_by_stage_and_writes_nothing(
    tmp_path, monkeypatch, capsys
):
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(tmp_path)
    # The anchor configured is not the key that signed the document.
    _anchor(monkeypatch, seed=_other_seed())
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    # A refused document is answered the way `config validate` answers an
    # invalid one: ok false, exit 2, and the verdict typed in the error.
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "unknown_signer"
    assert payload["error"]["stage"] == "key_selection"
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


_BENCH_SOURCE = {"protocol": "psutil", "battery_source_sensor_id": "battery_percent"}


def _independent_digest(mapping: dict) -> str:
    """A producer's digest, taken without the runtime's serialiser."""
    body = json.dumps(
        mapping, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


@pytest.mark.parametrize(
    ("mapping", "accepted"),
    [
        (_BENCH_SOURCE, True),
        (dict(_BENCH_SOURCE, battery_source_sensor_id="moved"), False),
        ({"protocol": "psutil"}, False),
    ],
    ids=["declared", "another_source", "default_left_out"],
)
def test_cli_bridge_commissioning_deliver_binds_the_declared_source(
    mapping, accepted, tmp_path, monkeypatch, capsys
):
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    envelope = _bench_envelope(source_sha256=_independent_digest(mapping))
    source.write_text(json.dumps(envelope), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    if accepted:
        assert rc == 0 and payload["result"]["accepted"] is True
        return
    assert rc == 2
    assert (payload["error"]["stage"], payload["error"]["code"]) == (
        "inventory",
        "unknown_hardware",
    )
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


def _deliver_refusal(tmp_path, monkeypatch, capsys) -> dict:
    config_path = _commissioning_config(tmp_path)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    return payload["error"]


@pytest.mark.parametrize("retired", [False, True])
def test_cli_bridge_commissioning_deliver_refuses_a_binding_older_than_one_retained(
    tmp_path, monkeypatch, capsys, retired
):
    """A legacy row is not in force, retired or not, and is still the newest
    binding the device retains, so a document no fresher than it is stale."""
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    asyncio.run(_retain_legacy_binding(config_path))
    if retired:
        asyncio.run(_retire_in_force(config_path))

    error = _deliver_refusal(tmp_path, monkeypatch, capsys)

    assert (error["stage"], error["code"]) == ("freshness", "stale")


def test_cli_bridge_commissioning_deliver_reads_freshness_per_device(
    tmp_path, monkeypatch, capsys
):
    """Another device's newer row is not this device's predecessor and does not
    hide this device's retired binding."""
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    asyncio.run(_retain_legacy_binding(config_path))
    asyncio.run(_retire_in_force(config_path))
    asyncio.run(_retain_foreign_binding(config_path))  # binding 7, another device

    error = _deliver_refusal(tmp_path, monkeypatch, capsys)

    assert (error["stage"], error["code"]) == ("freshness", "stale")


def test_cli_bridge_commissioning_deliver_refuses_when_the_newest_row_is_unreadable(
    tmp_path, monkeypatch, capsys
):
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    asyncio.run(_retain_legacy_binding(config_path, zones_json="not json"))
    asyncio.run(_retire_in_force(config_path))

    error = _deliver_refusal(tmp_path, monkeypatch, capsys)

    assert (error["stage"], error["code"]) == ("freshness", "stale")


async def _retire_in_force(config_path: Path) -> None:
    from ori.config import Config

    store = StateStore(db_path=Config.load(str(config_path)).database_path)
    await store.open()
    try:
        await store.retire_commissioned_binding_in_force()
    finally:
        await store.close()


def test_cli_bridge_commissioning_deliver_names_an_unconfigured_anchor(
    tmp_path, monkeypatch, capsys
):
    """An absent anchor keeps the contract's verdict and says where it lives.

    The stage and reason are what `commissioned-safety-binding/v1` requires
    when no key can be selected, so neither moves. An operator reading only
    `unknown_signer` would go looking at the signing key, when what is missing
    is the anchor this process never inherited.
    """
    from ori.security.commissioning.anchors import (
        COMMISSIONING_ANCHOR_ENV,
        COMMISSIONING_ANCHOR_PREVIOUS_ENV,
    )
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    monkeypatch.delenv(COMMISSIONING_ANCHOR_ENV, raising=False)
    monkeypatch.delenv(COMMISSIONING_ANCHOR_PREVIOUS_ENV, raising=False)

    error = _deliver_refusal(tmp_path, monkeypatch, capsys)

    assert error["code"] == "unknown_signer"
    assert error["stage"] == "key_selection"
    assert COMMISSIONING_ANCHOR_ENV in error["detail"]
    assert "/etc/ori/runtime.env" in error["detail"]
    assert "a shell does not inherit" in error["detail"]
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


def test_cli_bridge_commissioning_deliver_separates_an_absent_anchor_from_a_wrong_one(
    tmp_path, monkeypatch, capsys
):
    """One reason, two remedies; a detail that served both would name neither.

    Merging the two messages passes every assertion about the verdict, so the
    distinguishing property is asserted directly: the configured-but-wrong
    detail must not carry the guidance that only an absent anchor earns.
    """
    from ori.security.commissioning.anchors import (
        COMMISSIONING_ANCHOR_ENV,
        COMMISSIONING_ANCHOR_PREVIOUS_ENV,
    )

    monkeypatch.delenv(COMMISSIONING_ANCHOR_ENV, raising=False)
    monkeypatch.delenv(COMMISSIONING_ANCHOR_PREVIOUS_ENV, raising=False)
    absent = _deliver_refusal(tmp_path, monkeypatch, capsys)

    # The anchor configured is not the key that signed the document.
    _anchor(monkeypatch, seed=_other_seed())
    mismatched = _deliver_refusal(tmp_path, monkeypatch, capsys)

    assert absent["code"] == mismatched["code"] == "unknown_signer"
    assert absent["stage"] == mismatched["stage"] == "key_selection"
    assert absent["detail"] != mismatched["detail"]
    assert COMMISSIONING_ANCHOR_ENV not in mismatched["detail"]
    assert "runtime.env" not in mismatched["detail"]
    assert mismatched["detail"] == (
        "binding refused at key_selection; the binding in force is unchanged "
        "and nothing was written"
    )


def test_cli_bridge_commissioning_deliver_guidance_is_confined_to_unknown_signer(
    tmp_path, monkeypatch, capsys
):
    """Only the verdict an absent anchor causes earns the anchor's remedy.

    An unconfigured anchor is the state, not the verdict. Attaching the
    guidance to every refusal decided while it happens to be unset would send
    an operator to the environment file over a document that names the wrong
    device, which sourcing it would not fix.
    """
    from ori.security.commissioning.anchors import (
        COMMISSIONING_ANCHOR_ENV,
        COMMISSIONING_ANCHOR_PREVIOUS_ENV,
    )

    monkeypatch.delenv(COMMISSIONING_ANCHOR_ENV, raising=False)
    monkeypatch.delenv(COMMISSIONING_ANCHOR_PREVIOUS_ENV, raising=False)

    config_path = _commissioning_config(tmp_path)
    envelope = _bench_envelope()
    # `device_id` is decided before `key_selection`, so this refusal is reached
    # with the anchor still unconfigured.
    envelope["binding"]["device_id"] = "not-this-device"
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(envelope), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 2
    error = payload["error"]
    assert error["code"] == "wrong_device"
    assert error["stage"] == "device_id"
    assert COMMISSIONING_ANCHOR_ENV not in error["detail"]
    assert "runtime.env" not in error["detail"]


def test_commissioning_doc_says_the_ceremony_commands_need_their_own_anchor(tmp_path):
    """The remedy the refusal names must be written down where an installer looks."""
    doc = (
        Path(__file__).resolve().parents[1] / "docs" / "COMMISSIONING.md"
    ).read_text()

    assert "a shell does not inherit the anchor" in doc
    # The table of what an installation carries already names both paths, so
    # asserting those would pass with this guidance absent. What is new is the
    # remedy: reading out one variable and scoping it to one command.
    assert "sed -n 's/^ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64=//p'" in doc
    assert 'ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64="$anchor"' in doc
    assert "**Do not source that file.**" in doc
    assert "~/.config/ori/runtime.env" in doc


def test_the_anchor_remedy_never_tells_an_operator_to_source_the_env_file():
    """The service environment file carries secrets, so the remedy is one key.

    `set -a; . file` exports the gateway, custody and telemetry secrets into
    the operator's shell and every child it starts, to obtain a value that is
    a public key. It also reads a systemd environment file as shell, which is
    a different grammar. Asserted over both surfaces the remedy appears on,
    because fixing one and leaving the other is the shape of this defect.
    """
    from ori.security.commissioning.anchors import CommissioningAnchors

    doc = (
        Path(__file__).resolve().parents[1] / "docs" / "COMMISSIONING.md"
    ).read_text()
    remedy = cli_bridge._refused(
        "key_selection",
        "unknown_signer",
        anchors=CommissioningAnchors(current=None, previous=None),
    ).detail

    # The runnable form is what gets copied. The doc may name the
    # anti-pattern generically in order to warn against it, and does.
    for surface, text in (("doc", doc), ("refusal detail", remedy)):
        for runnable in (
            "set -a; . /etc/ori/runtime.env",
            "set -a; . ~/.config/ori/runtime.env",
            "source /etc/ori/runtime.env",
            "source ~/.config/ori/runtime.env",
        ):
            assert runnable not in text, f"{surface}: {runnable}"

    assert "Do not source the file" in remedy
    assert "gateway, custody and telemetry secrets" in remedy
    assert "**Do not source that file.**" in doc


def test_cli_bridge_commissioning_deliver_refuses_an_undemonstrated_zone_when_hardened(
    tmp_path, monkeypatch, capsys
):
    """The posture `inventory` reported is the posture `deliver` applies."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(
        tmp_path, hardened=True, monkeypatch=monkeypatch
    )
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(
        json.dumps(_bench_envelope(proof_method="undemonstrated")), encoding="utf-8"
    )

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    assert rc == 2
    error = _read_stdout_json(capsys)["error"]
    assert error["code"] == "undemonstrated_binding"
    assert error["stage"] == "activation_posture"
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


@pytest.mark.parametrize(
    "overrides",
    [
        {"control_proof_method": None},
        {"control_proof_method": "undemonstrated"},
    ],
    ids=["control_leg_absent", "control_leg_undemonstrated"],
)
def test_cli_bridge_commissioning_deliver_names_a_provisional_document(
    tmp_path, monkeypatch, capsys, overrides
):
    """Verification is not authority, and the installer is told which they got."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope(**overrides)), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    result = _read_stdout_json(capsys)["result"]
    assert rc == 0
    assert result["accepted"] is True and result["installed"] is True
    assert result["state"] == "provisional"
    assert result["unproven_zones"] == ["bench"]
    assert "will not connect the actuator" in result["message"]
    assert (tmp_path / BINDING_RELATIVE_PATH).exists()


def test_cli_bridge_commissioning_deliver_refuses_a_repeated_key_from_the_wire(
    tmp_path, monkeypatch, capsys
):
    """The bytes are read through the runtime's parser, not a lenient one."""
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    text = json.dumps(_bench_envelope(), indent=1)
    assert '"binding_seq": 1' in text
    source.write_text(
        text.replace('"binding_seq": 1', '"binding_seq": 5, "binding_seq": 1', 1),
        encoding="utf-8",
    )

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    assert rc == 2
    error = _read_stdout_json(capsys)["error"]
    assert (error["code"], error["stage"]) == ("malformed", "parses")


def test_cli_bridge_commissioning_deliver_will_not_replace_a_staged_document(
    tmp_path, monkeypatch, capsys
):
    """One installer does not silently discard another's staged binding."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    staged = tmp_path / BINDING_RELATIVE_PATH
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_text(json.dumps(_bench_envelope(binding_seq=9)), encoding="utf-8")
    before = staged.read_bytes()
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "binding_already_staged"
    assert staged.read_bytes() == before

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
            "--force",
        ]
    )
    assert rc == 0
    assert staged.read_bytes() != before


async def _retain_foreign_binding(config_path: Path) -> None:
    """Put a binding for a different device into this device's store."""
    from ori.config import Config

    config = Config.load(str(config_path))
    store = StateStore(db_path=config.database_path)
    await store.open()
    try:
        await store.retain_commissioned_binding(
            binding_seq=7,
            canonical_hash="sha256:" + "a" * 64,
            device_id="some-other-device",
            inventory_generation=1,
            signer_id="commissioning-test",
            supersedes=None,
            canonical_json="{}",
            signature="ed25519:" + base64.b64encode(b"\x00" * 64).decode(),
            zones_json=json.dumps(
                [
                    {
                        "kind": "local_gpio",
                        "proof_method": "actuate_and_observe",
                        "control_proof_method": "commanded_and_observed",
                    }
                ]
            ),
        )
    finally:
        await store.close()


def _legacy_zone() -> dict:
    """The retained shape before the control leg existed: no leg fields at all."""
    return {
        "zone_id": "bench",
        "sensor_id": "load-current",
        "quantity": "current",
        "unit": "ampere",
        "direction": "positive_is_load_draw",
        "range_min": 0.0,
        "range_max": 100.0,
        "noise_floor": 0.05,
        "calibration_ref": "bench",
        "rated_capacity_parameter": "rated_capacity_amps",
        "rated_capacity_value": 10.0,
        "kind": "local_gpio",
        "identity": {"gpio_pin": 26, "active_high": False},
        "mapping": {
            "open_protected_circuit": "de_energised",
            "close_protected_circuit": "energised",
            "de_energised_terminal_state": "open",
        },
        "proof_method": "actuate_and_observe",
        "proof_performed_at_ms": 1800000000000,
    }


async def _retain_legacy_binding(config_path: Path, zones_json: str = "") -> None:
    """A row written before the control leg existed, bypassing the store's guard."""
    from ori.config import Config

    config = Config.load(str(config_path))
    store = StateStore(db_path=config.database_path)
    await store.open()
    try:
        conn = store._conn
        assert conn is not None
        await store._run_write(
            lambda: (
                conn.execute(
                    "INSERT INTO commissioned_binding (binding_seq, canonical_hash, "
                    "device_id, inventory_generation, signer_id, supersedes, "
                    "canonical_json, signature, zones_json, accepted_at_ms, "
                    "retired_at_ms) VALUES (5, ?, ?, 1, 's', NULL, '{}', "
                    "'ed25519:x', ?, 1000, NULL)",
                    (
                        "sha256:" + "d" * 64,
                        "bench-01",
                        zones_json or json.dumps([_legacy_zone()]),
                    ),
                ),
                conn.commit(),
            )
        )
    finally:
        await store.close()


def test_cli_bridge_commissioning_reads_no_binding_whose_control_leg_is_unproven(
    tmp_path, capsys
):
    """A row the store's guard predates is still not a baseline to chain onto.

    The bridge reads the store before the runtime's next start, so it can see a
    row the loader has not yet retired, and reporting it would let a producer
    chain a revision onto a document that licenses nothing.
    """
    config_path = _commissioning_config(tmp_path)
    asyncio.run(_retain_legacy_binding(config_path))

    cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])
    result = _read_stdout_json(capsys)["result"]
    assert result["accepted_binding_seq"] == 0
    assert result["accepted_binding_hash"] is None


def test_cli_bridge_commissioning_reads_no_binding_held_for_another_device(
    tmp_path, monkeypatch, capsys
):
    """A retained binding for another device is not this device's baseline.

    Reporting its sequence would let a producer chain a revision onto a
    document this device never accepted, and `deliver` would then judge
    freshness against a hash it does not hold. The loader reads it the same
    way, which is why the two agree at startup.
    """
    config_path = _commissioning_config(tmp_path)
    asyncio.run(_retain_foreign_binding(config_path))

    cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])
    result = _read_stdout_json(capsys)["result"]
    assert result["accepted_binding_seq"] == 0
    assert result["accepted_binding_hash"] is None

    # And the first binding for this device is accepted against that baseline,
    # rather than refused as stale behind the foreign sequence of 7.
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")
    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )
    delivered = _read_stdout_json(capsys)["result"]
    assert rc == 0
    assert delivered["accepted"] is True
    assert delivered["binding_seq"] == 1


def test_cli_bridge_commissioning_deliver_agrees_with_the_loader_at_startup(
    tmp_path, monkeypatch, capsys
):
    """The verdict `deliver` gives is the verdict the runtime will give.

    This is the whole claim the command makes. It is checked by staging a
    document through the bridge and then running the loader over the same
    installation, which is what the runtime does at its next start: the
    binding that comes into force must be the one that was delivered.
    """
    from ori.config import Config
    from ori.security.commissioning.anchors import load_commissioning_anchors
    from ori.security.commissioning.loader import (
        DeclaredInventory,
        load_commissioning_state,
    )
    from ori.security.commissioning.profiles import load_shipped_profile_set

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )
    delivered = _read_stdout_json(capsys)["result"]
    assert rc == 0 and delivered["accepted"] is True

    async def _load():
        config = Config.load(str(config_path))
        store = StateStore(db_path=config.database_path)
        await store.open()
        try:
            return await load_commissioning_state(
                data_path=config_path.resolve().parent,
                device_id=str(config.device.id),
                anchors=load_commissioning_anchors(),
                provisioning_anchor=None,
                inventory=DeclaredInventory.from_config(config.sensor_sources, 26),
                posture="development",
                profiles=load_shipped_profile_set(),
                store=store,
            )
        finally:
            await store.close()

    state = asyncio.run(_load())
    assert state.in_force is not None
    assert state.in_force.binding_seq == delivered["binding_seq"]
    assert state.in_force.canonical_hash == delivered["binding_hash"]
    assert state.actuation_licensed is True
    # Narrowed rather than assumed: a `None` verdict here would otherwise fail
    # as an AttributeError deep in the assertion instead of saying that the
    # loader recorded nothing for the document the bridge staged.
    assert state.last_verdict is not None
    assert (state.last_verdict.stage, state.last_verdict.reason) == (
        "accepted",
        "accepted",
    )


def test_cli_bridge_commissioning_reads_create_no_state_database(tmp_path, capsys):
    """Asking a device a question must not build its durable state.

    Opening the store applies the DDL, so a read that opened it would leave a
    fully-formed database owned by whoever ran the query. On a system install
    that is the installer, not the service account, and the runtime would then
    be unable to open its own store — with nothing to connect the failure back
    to an inventory command run days earlier.
    """
    config_path = _commissioning_config(tmp_path)
    db_path = tmp_path / "ori_state.db"
    assert not db_path.exists()

    rc = cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])

    result = _read_stdout_json(capsys)["result"]
    assert rc == 0
    assert result["accepted_binding_seq"] == 0
    assert result["accepted_binding_hash"] is None
    assert not db_path.exists(), "the read created the state database"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ori.yaml"]


def test_cli_bridge_commissioning_deliver_works_before_the_first_start(
    tmp_path, monkeypatch, capsys
):
    """The first commissioning happens before the runtime has ever run."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    result = _read_stdout_json(capsys)["result"]
    assert rc == 0 and result["accepted"] is True
    assert (tmp_path / BINDING_RELATIVE_PATH).is_file()
    assert not (tmp_path / "ori_state.db").exists()


def test_cli_bridge_commissioning_deliver_reports_a_non_utf8_file_as_malformed(
    tmp_path, monkeypatch, capsys
):
    """A document that is not UTF-8 is malformed by the grammar, not a tool fault.

    Reading it through the generic error path would report the same class of
    defect as every other malformed document under a different name, and an
    operator could not tell a bad file from a broken tool.
    """
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_bytes(b'{"binding":"\xff","signature":"x"}')

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert (payload["error"]["code"], payload["error"]["stage"]) == (
        "malformed",
        "parses",
    )


def test_cli_bridge_errors_without_a_verdict_carry_no_stage(tmp_path, capsys):
    """Only a verdict has a stage; an unreadable file is not one."""
    config_path = _commissioning_config(tmp_path)

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(tmp_path / "absent.json"),
        ]
    )

    error = _read_stdout_json(capsys)["error"]
    assert rc == 2
    assert error["code"] == "binding_unreadable"
    assert "stage" not in error


def test_a_cancelled_command_still_emits_one_json_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ctrl-C reaches an asyncio runner as CancelledError, not an Exception.

    Without a handler for it the operator gets a traceback where every other
    path emits the single JSON object the bridge contract promises.
    """
    from ori import cli_bridge

    async def cancelled(*args: object, **kwargs: object) -> dict:
        raise asyncio.CancelledError

    monkeypatch.setattr(cli_bridge, "_commissioning_inventory", cancelled)
    rc, payload = cli_bridge.run_bridge(
        ["commissioning", "inventory", "--path", "ori.yaml"]
    )
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "cancelled"
    assert "CancelledError" in payload["error"]["detail"]


def test_an_exiting_command_is_not_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`SystemExit` carries its own status and must not become an envelope."""
    from ori import cli_bridge

    async def exiting(*args: object, **kwargs: object) -> dict:
        raise SystemExit(3)

    monkeypatch.setattr(cli_bridge, "_commissioning_inventory", exiting)
    with pytest.raises(SystemExit):
        cli_bridge.run_bridge(["commissioning", "inventory", "--path", "ori.yaml"])


def test_cli_bridge_commissioning_deliver_refuses_a_published_anchor(
    tmp_path, monkeypatch, capsys
):
    """`deliver` loads anchors on its own path, so it needs its own coverage.

    Nothing is staged: an operator who reached this refusal has an anchor whose
    private half anyone can read, and accepting the document would license
    actuation on a forgeable authority.
    """
    import base64

    from ori.security.commissioning.anchors import COMMISSIONING_ANCHOR_ENV
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH
    from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

    published = base64.b64encode(next(iter(PUBLISHED_TEST_KEYS))).decode("ascii")
    monkeypatch.setenv(COMMISSIONING_ANCHOR_ENV, published)

    config_path = _commissioning_config(tmp_path)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(_bench_envelope()), encoding="utf-8")

    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )
    payload = _read_stdout_json(capsys)

    assert rc == 2 and payload["ok"] is False
    # Configuration load refuses the anchor set before any binding is read.
    assert payload["error"]["code"] == "config_validation_error"
    assert "private seed is published" in payload["error"]["detail"]
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


def _community_skill_yaml(name: str) -> str:
    return textwrap.dedent(
        f"""
        name: {name}
        version: 0.1.0
        author: community
        signature: ed25519:AAAA
        sensors_required:
          - type: usb_power
        triggers:
          - name: warm
            condition: value > 1
            action_tier: A
        actions:
          available:
            - name: log_to_dashboard
              tier: A
          defaults:
            warm: [log_to_dashboard]
        """
    )


def test_cli_bridge_skills_list_attributes_one_anchor_fault_to_the_anchor(
    tmp_path, monkeypatch, capsys
):
    """One misconfiguration, not one faulty skill per community skill.

    A consumer counting `errors` on a device with N community skills would
    otherwise read one published anchor as N skills that need fixing.
    """
    import base64

    from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

    published = base64.b64encode(next(iter(PUBLISHED_TEST_KEYS))).decode("ascii")
    monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", published)

    skills_dir = tmp_path / "skills"
    for index in range(2):
        skill_dir = skills_dir / f"community-{index}"
        skill_dir.mkdir(parents=True)
        (skill_dir / "skill.yaml").write_text(
            _community_skill_yaml(f"community-{index}"), encoding="utf-8"
        )

    rc = cli_bridge.main(["skills", "list", "--skills-dir", str(skills_dir)])
    payload = _read_stdout_json(capsys)

    assert rc == 0
    result = payload["result"]
    assert result["community_anchor"]["usable"] is False
    assert "private seed is published" in result["community_anchor"]["detail"]
    assert {error["code"] for error in result["errors"]} == {"community_anchor_error"}


def test_cli_bridge_skills_list_reports_a_usable_anchor_as_usable(
    tmp_path, monkeypatch, capsys
):
    """`usable` is the deployment's answer, not a summary of what was found.

    A device with no community skills at all still reports whether it could
    admit one.
    """
    monkeypatch.setenv(
        "ORI_HUB_ROOT_PUBLIC_KEY_B64",
        base64.b64encode(
            Ed25519PrivateKey.from_private_bytes(secrets.token_bytes(32))
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        ).decode("ascii"),
    )
    skills_dir = tmp_path / "skills"
    skills_dir.mkdir()

    rc = cli_bridge.main(["skills", "list", "--skills-dir", str(skills_dir)])
    payload = _read_stdout_json(capsys)

    assert rc == 0
    assert payload["result"]["community_anchor"] == {"usable": True, "detail": None}


@pytest.mark.parametrize(
    "anchor", ["not-a-key", base64.b64encode(b"x" * 16).decode("ascii")]
)
def test_cli_bridge_skills_list_calls_a_malformed_anchor_unusable(
    tmp_path, monkeypatch, capsys, anchor
):
    """An anchor that decodes to nothing refuses every skill on the device.

    Reporting it usable beside those refusals puts the reassuring answer in
    the field automation branches on and the disqualifying one in a per-skill
    detail nobody aggregates.
    """
    monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", anchor)
    skills_dir = tmp_path / "skills"
    for index in range(2):
        skill_dir = skills_dir / f"community-{index}"
        skill_dir.mkdir(parents=True)
        (skill_dir / "skill.yaml").write_text(
            _community_skill_yaml(f"community-{index}"), encoding="utf-8"
        )

    rc = cli_bridge.main(["skills", "list", "--skills-dir", str(skills_dir)])
    payload = _read_stdout_json(capsys)

    assert rc == 0
    result = payload["result"]
    assert result["community_anchor"]["usable"] is False
    assert "ORI_HUB_ROOT_PUBLIC_KEY_B64" in result["community_anchor"]["detail"]
    assert {error["code"] for error in result["errors"]} == {"community_anchor_error"}


def _deliver_and_load(tmp_path, monkeypatch, capsys, envelope) -> Path:
    """Stage an envelope through the bridge, then start the way the runtime does."""
    from ori.config import Config
    from ori.security.commissioning.anchors import load_commissioning_anchors
    from ori.security.commissioning.loader import (
        DeclaredInventory,
        load_commissioning_state,
    )
    from ori.security.commissioning.profiles import load_shipped_profile_set

    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(json.dumps(envelope), encoding="utf-8")
    cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )
    capsys.readouterr()

    async def _load():
        from ori.config_set.location import record_directory
        from ori.config_set.start import accept_presented
        from ori.runtime._config_set_wiring import binding_commit

        # The start's configuration stage, then its commissioning stage, each
        # committing to the configuration record as the runtime does.
        await accept_presented(
            directory=record_directory(),
            config_path=str(config_path),
            runtime_state=(),
            hardened=False,
        )
        config = Config.load(str(config_path))
        store = StateStore(db_path=config.database_path)
        await store.open()
        try:
            await load_commissioning_state(
                data_path=config_path.resolve().parent,
                device_id=str(config.device.id),
                anchors=load_commissioning_anchors(),
                provisioning_anchor=None,
                inventory=DeclaredInventory.from_config(config.sensor_sources, 26),
                posture="development",
                profiles=load_shipped_profile_set(),
                store=store,
                commit=binding_commit(),
            )
        finally:
            await store.close()

    asyncio.run(_load())
    return config_path


def test_binding_export_returns_the_envelope_in_force(tmp_path, monkeypatch, capsys):
    """A revision starts from the document the device holds, verifiable offline."""
    from ori.security.commissioning.binding import canonical_bytes

    envelope = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, envelope)

    cli_bridge.main(["commissioning", "inventory", "--path", str(config_path)])
    inventory = _read_stdout_json(capsys)["result"]
    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )
    result = _read_stdout_json(capsys)["result"]

    assert rc == 0
    assert result["binding_seq"] == inventory["accepted_binding_seq"]
    assert result["binding_hash"] == inventory["accepted_binding_hash"]
    exported = json.loads(result["envelope_json"])
    assert exported == envelope
    # The string is the envelope's canonical form, byte for byte.
    assert result["envelope_json"].encode("utf-8") == canonical_bytes(exported)


def test_binding_export_never_exports_a_provisional_binding(
    tmp_path, monkeypatch, capsys
):
    """A revision chained onto a document never in force supersedes nothing."""
    config_path = _deliver_and_load(
        tmp_path,
        monkeypatch,
        capsys,
        _bench_envelope(control_proof_method="undemonstrated"),
    )

    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )

    payload = _read_stdout_json(capsys)
    assert rc == 2
    assert payload["ok"] is False
    assert payload["error"]["code"] == "no_binding_in_force"


def test_binding_export_creates_no_state_database(tmp_path, capsys):
    """A device never started has no binding in force and no store to build."""
    config_path = _commissioning_config(tmp_path)

    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )

    assert rc == 2
    assert _read_stdout_json(capsys)["error"]["code"] == "no_binding_in_force"
    assert not (tmp_path / "ori_state.db").exists()


def test_binding_export_refuses_a_retained_binding_that_does_not_reproduce(
    tmp_path, monkeypatch, capsys
):
    """A retained row whose bytes do not hash to its record is not exported."""
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, _bench_envelope())
    store = StateStore(db_path=str(tmp_path / "ori_state.db"))

    async def _tamper() -> None:
        await store.open()
        try:
            assert store._conn is not None
            store._conn.execute(
                "UPDATE commissioned_binding SET canonical_json = "
                "replace(canonical_json, 'bench-01', 'bench-02')"
            )
            store._conn.commit()
        finally:
            await store.close()

    asyncio.run(_tamper())
    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )

    assert rc == 2
    assert _read_stdout_json(capsys)["error"]["code"] == "retained_binding_mismatch"


def _carried_revision(first: dict, **changes) -> dict:
    """A revision of `first` carrying its proof legs unchanged."""
    from ori.security.commissioning.binding import canonical_hash
    from tests.commissioning.signing import (
        EPHEMERAL_SEED,
        local_gpio_binding,
        sign_envelope,
    )

    rename = changes.pop("zone_id", None)
    sensor_id = changes.pop("sensor_id", "load-current")
    binding = local_gpio_binding(
        device_id="bench-01",
        sensor_id=sensor_id,
        gpio_pin=26,
        binding_seq=2,
        supersedes=canonical_hash(first["binding"]),
        proof_method="actuate_and_observe",
        control_proof_method="commanded_and_observed",
        source_sha256=_bench_source_sha256(sensor_id),
        **{"active_high": False, **changes},
    )
    if rename is not None:
        binding["zones"][0]["zone_id"] = rename
    return sign_envelope(binding, EPHEMERAL_SEED)


def _deliver_revision(config_path, tmp_path, capsys, envelope) -> dict:
    source = tmp_path / "revision.json"
    source.write_text(json.dumps(envelope), encoding="utf-8")
    cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
            "--force",
        ]
    )
    return _read_stdout_json(capsys)


@pytest.mark.parametrize(
    "changes",
    [{"active_high": True, "zone_id": "bench-renamed"}, {"active_high": True}],
    ids=["renamed", "same-name"],
)
def test_a_polarity_flip_cannot_keep_its_proof_under_any_name(
    tmp_path, monkeypatch, capsys, changes
):
    """The retained zone is found by its actuator, not only by its name."""
    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)

    payload = _deliver_revision(
        config_path, tmp_path, capsys, _carried_revision(first, **changes)
    )

    assert payload["ok"] is False
    assert payload["error"]["code"] == "stale_proof", payload


def test_a_sensor_change_cannot_keep_its_proof(tmp_path, monkeypatch, capsys):
    """The sensor is part of what a proof establishes."""
    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    revision = _carried_revision(first)
    from tests.commissioning.signing import EPHEMERAL_SEED, sign_envelope

    binding = revision["binding"]
    binding["zones"][0]["sensor"]["noise_floor"] = 0.07
    payload = _deliver_revision(
        config_path, tmp_path, capsys, sign_envelope(binding, EPHEMERAL_SEED)
    )

    assert payload["ok"] is False
    assert payload["error"]["code"] == "stale_proof", payload


def test_binding_export_refuses_a_row_in_force_that_is_not_eligible(tmp_path, capsys):
    """A legacy row with an unproven leg is not the binding in force.

    Today's store refuses to write one; a store an older runtime wrote can hold
    it, so the row is inserted as that runtime would have.
    """
    config_path = _commissioning_config(tmp_path)

    async def _retain() -> None:
        from ori.config import Config

        config = Config.load(str(config_path))
        store = StateStore(db_path=config.database_path)
        await store.open()
        try:
            assert store._conn is not None
            store._conn.execute(
                "INSERT INTO commissioned_binding (binding_seq, canonical_hash, "
                "device_id, inventory_generation, signer_id, supersedes, "
                "canonical_json, signature, zones_json, accepted_at_ms) "
                "VALUES (3, ?, ?, 1, 'commissioning-test', NULL, '{}', ?, ?, 1)",
                (
                    "sha256:" + "b" * 64,
                    config.device.id,
                    "ed25519:" + base64.b64encode(b"\x00" * 64).decode(),
                    json.dumps([_legacy_zone()]),
                ),
            )
            store._conn.commit()
        finally:
            await store.close()

    asyncio.run(_retain())
    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )

    assert rc == 2
    assert _read_stdout_json(capsys)["error"]["code"] == "no_binding_in_force"


def test_binding_export_never_exports_another_devices_binding(tmp_path, capsys):
    config_path = _commissioning_config(tmp_path)
    asyncio.run(_retain_foreign_binding(config_path))

    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )

    assert rc == 2
    assert _read_stdout_json(capsys)["error"]["code"] == "no_binding_in_force"


_READ_COMMANDS = {
    "inventory": ["commissioning", "inventory"],
    "binding-export": ["commissioning", "binding-export"],
    "proof-export": ["commissioning", "proof-export"],
    "action-log": ["state", "action-log"],
    "history": ["state", "history", "sensor_id=load-current"],
}


def _files(directory: Path) -> dict[str, tuple[int, str]]:
    return {
        path.name: (path.stat().st_mode, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(directory.iterdir())
        if path.is_file()
    }


def _run_read(command: list[str], config_path: Path, capsys) -> dict:
    cli_bridge.main([*command[:2], "--path", str(config_path), *command[2:]])
    return _read_stdout_json(capsys)


@pytest.mark.parametrize("name", sorted(_READ_COMMANDS))
@pytest.mark.parametrize("legacy", [False, True], ids=["current", "legacy"])
def test_a_read_leaves_an_existing_store_exactly_as_it_found_it(
    tmp_path, monkeypatch, capsys, name, legacy
):
    """No migration, no WAL pragma, no permission change, no file created beside it.

    The legacy store lacks a table this release adds, which opening the store
    for writing would create.
    """
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, _bench_envelope())
    db_path = tmp_path / "ori_state.db"
    if legacy:
        conn = sqlite3.connect(db_path)
        conn.execute("DROP TABLE commissioned_binding")
        conn.commit()
        conn.close()
    os.chmod(db_path, 0o640)
    before = _files(tmp_path)

    payload = _run_read(_READ_COMMANDS[name], config_path, capsys)

    assert _files(tmp_path) == before, payload
    if legacy and name in {"inventory", "binding-export", "proof-export"}:
        assert payload["error"]["code"] == "state_migration_required", payload


@pytest.mark.parametrize("name", sorted(_READ_COMMANDS))
def test_a_read_beside_a_running_runtime_changes_nothing_it_owns(
    tmp_path, monkeypatch, capsys, name
):
    """With a writer holding the WAL, the reader writes neither the database nor its log.

    The store lacks a table this release adds, so a reader that migrated would
    write the DDL into the log. Only the shared-memory index, which every
    reader of a WAL database updates, may change.
    """
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, _bench_envelope())
    db_path = tmp_path / "ori_state.db"
    writer = sqlite3.connect(db_path)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("DROP TABLE commissioned_binding")
        writer.commit()
        before = {k: v for k, v in _files(tmp_path).items() if not k.endswith("-shm")}
        assert "ori_state.db-wal" in before

        payload = _run_read(_READ_COMMANDS[name], config_path, capsys)

        after = {k: v for k, v in _files(tmp_path).items() if not k.endswith("-shm")}
        assert after == before, payload
    finally:
        writer.close()


def test_a_locked_store_is_unavailable_not_older(tmp_path, monkeypatch, capsys):
    """Only a missing table or column says the store predates the release."""
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, _bench_envelope())

    async def locked(self) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(StateStore, "get_commissioned_binding_in_force", locked)
    payload = _run_read(_READ_COMMANDS["binding-export"], config_path, capsys)

    assert payload["error"]["code"] == "state_store_unavailable", payload


_EMPTY_STORE_ANSWER = {
    "inventory": None,
    "binding-export": "no_binding_in_force",
    "proof-export": "no_provisional_binding",
    "action-log": "state_store_unavailable",
    "history": "state_store_unavailable",
}


@pytest.mark.parametrize("name", sorted(_READ_COMMANDS))
@pytest.mark.parametrize(
    "content", [b"", b"not a database\n" * 64], ids=["empty", "not-a-database"]
)
def test_a_read_answers_a_file_it_cannot_read_without_touching_it(
    tmp_path, capsys, name, content
):
    """An empty file is no store; a file that is not a database is refused by name."""
    config_path = _commissioning_config(tmp_path)
    db_path = tmp_path / "ori_state.db"
    db_path.write_bytes(content)
    before = _files(tmp_path)

    rc = cli_bridge.main(
        [
            *_READ_COMMANDS[name][:2],
            "--path",
            str(config_path),
            *_READ_COMMANDS[name][2:],
        ]
    )
    payload = _read_stdout_json(capsys)

    assert _files(tmp_path) == before, payload
    expected = _EMPTY_STORE_ANSWER[name] if not content else "state_store_unavailable"
    if expected is None:
        assert rc == 0 and payload["result"]["accepted_binding_seq"] == 0, payload
    else:
        assert rc == 2 and payload["error"]["code"] == expected, payload


def _deliver_without_force(config_path, tmp_path, capsys, envelope) -> dict:
    source = tmp_path / "revision.json"
    source.write_text(json.dumps(envelope), encoding="utf-8")
    cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )
    return _read_stdout_json(capsys)


def _reasoned(envelope: dict, reason: str) -> dict:
    from tests.commissioning.signing import EPHEMERAL_SEED, sign_envelope

    binding = copy.deepcopy(envelope["binding"])
    binding["reason"] = reason
    return sign_envelope(binding, EPHEMERAL_SEED)


@pytest.mark.parametrize("spelling", ["as delivered", "re-encoded"])
def test_a_revision_replaces_the_staged_binding_in_force_without_force(
    tmp_path, monkeypatch, capsys, spelling
):
    """The binding in force stays staged and is retained; replacing it discards nothing.

    It is recognised by its signed content, not its file bytes, so a staged
    copy written with other whitespace is still the binding in force.
    """
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    staged = tmp_path / BINDING_RELATIVE_PATH
    if spelling == "re-encoded":
        staged.write_text(json.dumps(first, indent=4), encoding="utf-8")
    revision = _reasoned(_carried_revision(first), "clamp re-seated; nothing changed")

    payload = _deliver_without_force(config_path, tmp_path, capsys, revision)

    assert payload["ok"] is True, payload
    assert payload["result"]["installed"] is True
    assert json.loads(staged.read_text(encoding="utf-8")) == revision


@pytest.mark.parametrize(
    "staged_content",
    ["another revision", "not a document", "an older binding"],
)
def test_anything_else_staged_still_needs_force(
    tmp_path, monkeypatch, capsys, staged_content
):
    """A staged document that is not the binding in force may be someone else's work."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    staged = tmp_path / BINDING_RELATIVE_PATH
    revision = _carried_revision(first)
    if staged_content == "another revision":
        other = _reasoned(revision, "someone else's revision")
        assert _deliver_without_force(config_path, tmp_path, capsys, other)["ok"]
    elif staged_content == "not a document":
        staged.write_bytes(b"\xff not json")
    else:
        staged.write_text(json.dumps(_bench_envelope(binding_seq=9)), encoding="utf-8")
    before = staged.read_bytes()

    payload = _deliver_without_force(
        config_path, tmp_path, capsys, _reasoned(revision, "mine")
    )

    assert payload["error"]["code"] == "binding_already_staged", payload
    assert staged.read_bytes() == before


def test_a_directory_at_the_staged_path_is_refused_by_name(
    tmp_path, monkeypatch, capsys
):
    """Not an internal error: the staged path holds something that is not a binding."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    staged = tmp_path / BINDING_RELATIVE_PATH
    staged.unlink()
    staged.mkdir()

    payload = _deliver_without_force(
        config_path, tmp_path, capsys, _reasoned(_carried_revision(first), "mine")
    )

    assert payload["error"]["code"] == "binding_already_staged", payload
    assert staged.is_dir()


def test_a_delivery_is_refused_while_another_holds_the_device(
    tmp_path, monkeypatch, capsys
):
    """Admission is serialized: nothing is staged between another delivery's check and write."""
    import fcntl

    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    staged = tmp_path / BINDING_RELATIVE_PATH
    before = staged.read_bytes()
    held = os.open(config_path.resolve().parent, os.O_RDONLY)
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        payload = _deliver_without_force(
            config_path, tmp_path, capsys, _reasoned(_carried_revision(first), "mine")
        )
    finally:
        os.close(held)

    assert payload["error"]["code"] == "delivery_in_progress", payload
    assert staged.read_bytes() == before
    assert not list(staged.parent.glob("*.tmp"))


def test_a_retired_binding_staged_again_is_not_the_binding_in_force(
    tmp_path, monkeypatch, capsys
):
    """A former binding in force, retired by a revision, is someone's document now."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    revision = _reasoned(_carried_revision(first), "revision in force")
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    assert _deliver_without_force(config_path, tmp_path, capsys, revision)["ok"]
    _deliver_and_load(tmp_path, monkeypatch, capsys, revision)
    inventory = _run_read(["commissioning", "inventory"], config_path, capsys)
    assert inventory["result"]["accepted_binding_seq"] == 2, inventory
    staged = tmp_path / BINDING_RELATIVE_PATH
    staged.write_text(json.dumps(first), encoding="utf-8")
    before = staged.read_bytes()

    from ori.security.commissioning.binding import canonical_hash
    from tests.commissioning.signing import EPHEMERAL_SEED, sign_envelope

    later = copy.deepcopy(revision["binding"])
    later["binding_seq"] = 3
    later["supersedes"] = canonical_hash(revision["binding"])
    later["reason"] = "a later revision"
    later_envelope = sign_envelope(later, EPHEMERAL_SEED)
    payload = _deliver_without_force(config_path, tmp_path, capsys, later_envelope)

    assert payload["error"]["code"] == "binding_already_staged", payload
    assert staged.read_bytes() == before
    # The same revision over the binding in force is admitted, so the refusal
    # above was the retired document, not the revision.
    staged.write_text(json.dumps(revision), encoding="utf-8")
    assert _deliver_without_force(config_path, tmp_path, capsys, later_envelope)["ok"]


def test_a_directory_that_cannot_be_locked_refuses_the_delivery(
    tmp_path, monkeypatch, capsys
):
    """Unserialized admission is not admission: the delivery is refused by name."""
    import fcntl

    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    staged = tmp_path / BINDING_RELATIVE_PATH
    before = staged.read_bytes()

    def unsupported(*_args):
        raise OSError(95, "Operation not supported")

    monkeypatch.setattr(fcntl, "flock", unsupported)
    payload = _deliver_without_force(
        config_path, tmp_path, capsys, _reasoned(_carried_revision(first), "mine")
    )

    assert payload["error"]["code"] == "delivery_lock_unavailable", payload
    assert staged.read_bytes() == before


def _deliver_text(tmp_path, monkeypatch, capsys, text: str) -> tuple[int, dict]:
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    source = tmp_path / "binding.json"
    source.write_text(text, encoding="utf-8")
    rc = cli_bridge.main(
        [
            "commissioning",
            "deliver",
            "--path",
            str(config_path),
            "--binding",
            str(source),
        ]
    )
    return rc, _read_stdout_json(capsys)


@pytest.mark.parametrize("over", [0, 1], ids=["at-the-limit", "one-over"])
def test_deliver_reads_no_more_of_a_binding_than_the_loader_does(
    tmp_path, monkeypatch, capsys, over: int
):
    """A document the loader would not read whole is refused here, not staged."""
    from ori.security.commissioning.loader import BINDING_READ_LIMIT

    text = json.dumps(_bench_envelope())
    padded = text[:-1] + " " * (BINDING_READ_LIMIT - len(text) + over) + "}"
    assert len(padded.encode("utf-8")) == BINDING_READ_LIMIT + over
    rc, payload = _deliver_text(tmp_path, monkeypatch, capsys, padded)
    if over:
        assert rc == 2
        assert (payload["error"]["code"], payload["error"]["stage"]) == (
            "malformed",
            "parses",
        )
        assert not (tmp_path / "commissioning" / "binding.json").exists()
    else:
        assert rc == 0, payload
        assert payload["result"]["accepted"] is True


def test_deliver_refuses_a_v2_form_envelope_at_parses(tmp_path, monkeypatch, capsys):
    envelope = _bench_envelope()
    binding = envelope["binding"]
    v2 = {"binding": binding, "signature": envelope["signatures"][0]}
    rc, payload = _deliver_text(tmp_path, monkeypatch, capsys, json.dumps(v2))
    assert rc == 2
    assert (payload["error"]["code"], payload["error"]["stage"]) == (
        "malformed",
        "parses",
    )


def test_binding_export_keeps_a_v2_retained_bindings_own_form(
    tmp_path, monkeypatch, capsys
):
    """A binding a v2 runtime retained is exported as the document it is."""
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, _bench_envelope())
    store = StateStore(db_path=str(tmp_path / "ori_state.db"))
    v2_signature = "ed25519:" + base64.b64encode(bytes(64)).decode("ascii")

    async def _as_v2() -> None:
        await store.open()
        try:
            assert store._conn is not None
            store._conn.execute(
                "UPDATE commissioned_binding SET signature = ?", (v2_signature,)
            )
            store._conn.commit()
        finally:
            await store.close()

    asyncio.run(_as_v2())
    rc = cli_bridge.main(
        ["commissioning", "binding-export", "--path", str(config_path)]
    )
    exported = json.loads(_read_stdout_json(capsys)["result"]["envelope_json"])
    assert rc == 0
    assert set(exported) == {"binding", "signature"}
    assert exported["signature"] == v2_signature


def test_a_revision_replaces_a_v2_runtimes_staged_binding_without_force(
    tmp_path, monkeypatch, capsys
):
    """The v2 file a v2 runtime accepted is still the binding in force."""
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    first = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, first)
    v2_signature = first["signatures"][0]
    store = StateStore(db_path=str(tmp_path / "ori_state.db"))

    async def _as_v2() -> None:
        await store.open()
        try:
            assert store._conn is not None
            store._conn.execute(
                "UPDATE commissioned_binding SET signature = ?", (v2_signature,)
            )
            store._conn.commit()
        finally:
            await store.close()

    asyncio.run(_as_v2())
    staged = tmp_path / BINDING_RELATIVE_PATH
    staged.write_text(
        json.dumps({"binding": first["binding"], "signature": v2_signature}),
        encoding="utf-8",
    )
    revision = _reasoned(_carried_revision(first), "first v3 revision")

    payload = _deliver_without_force(config_path, tmp_path, capsys, revision)

    assert payload["ok"] is True, payload
    assert payload["result"]["installed"] is True
    assert json.loads(staged.read_text(encoding="utf-8")) == revision


def _record_holding(record) -> None:
    """Commit *record* where the running code keeps the configuration record."""
    from ori.config_set.location import record_directory
    from ori.config_set.record import RECORD_NAME, encode

    directory = record_directory()
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    (directory / RECORD_NAME).write_bytes(encode(record))


def _position(envelope: dict, *, seq: int | None = None, generation: int = 1):
    from ori.config_set.record import BindingPosition
    from ori.security.commissioning.binding import canonical_hash

    digest = canonical_hash(envelope["binding"]).removeprefix("sha256:")
    return BindingPosition(
        seq or envelope["binding"]["binding_seq"], digest, generation, None
    )


def _retained_v2_document(monkeypatch) -> None:
    """The next start retains the latched record's accepted v2 document.

    The bench configuration is a legacy document, which a latched record
    refuses; this stands in for the v2 document the latched set accepted.
    """
    from ori.security.commissioning import delivery

    monkeypatch.setattr(delivery, "presented_state", lambda held, _path: held)


def _deliver_fresh(tmp_path, monkeypatch, capsys, envelope) -> tuple[Path, dict]:
    config_path = _commissioning_config(tmp_path)
    _anchor(monkeypatch)
    return config_path, _deliver_without_force(config_path, tmp_path, capsys, envelope)


def test_a_binding_the_record_has_passed_is_refused_stale(
    tmp_path, monkeypatch, capsys
):
    """The predecessor comes from the record, even with no binding in the store."""
    from ori.config_set.record import Unlatched
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    newer = _bench_envelope(binding_seq=5)
    _record_holding(
        Unlatched("bench-01", legacy_document=True, accepted=_position(newer))
    )

    _config, payload = _deliver_fresh(
        tmp_path, monkeypatch, capsys, _bench_envelope(binding_seq=2)
    )

    assert (payload["error"]["stage"], payload["error"]["code"]) == (
        "freshness",
        "stale",
    ), payload
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


def test_a_binding_ahead_of_a_latched_inventory_is_staged_pending(
    tmp_path, monkeypatch, capsys
):
    from ori.config_set.record import AcceptedProvisioning, Latched

    _retained_v2_document(monkeypatch)

    _record_holding(Latched("bench-01", AcceptedProvisioning(1, "a" * 64)))

    _config, payload = _deliver_fresh(
        tmp_path, monkeypatch, capsys, _bench_envelope(inventory_generation=2)
    )

    assert payload["ok"] is True, payload
    assert payload["result"]["state"] == "pending"


def test_the_pending_binding_delivered_again_stays_pending(
    tmp_path, monkeypatch, capsys
):
    from ori.config_set.record import AcceptedProvisioning, Latched

    _retained_v2_document(monkeypatch)

    ahead = _bench_envelope(inventory_generation=2)
    _record_holding(
        Latched(
            "bench-01",
            AcceptedProvisioning(1, "a" * 64),
            pending=_position(ahead, generation=2),
        )
    )

    _config, payload = _deliver_fresh(tmp_path, monkeypatch, capsys, ahead)

    assert payload["ok"] is True, payload
    assert payload["result"]["state"] == "pending"


def test_a_binding_behind_a_latched_inventory_is_refused(tmp_path, monkeypatch, capsys):
    from ori.config_set.record import AcceptedProvisioning, Latched

    _retained_v2_document(monkeypatch)

    _record_holding(Latched("bench-01", AcceptedProvisioning(3, "a" * 64)))

    _config, payload = _deliver_fresh(
        tmp_path, monkeypatch, capsys, _bench_envelope(inventory_generation=2)
    )

    assert (payload["error"]["stage"], payload["error"]["code"]) == (
        "composition",
        "inventory_behind",
    ), payload


@pytest.mark.parametrize("record", ["corrupt", "another device's"])
def test_a_record_a_start_would_refuse_refuses_the_delivery(
    tmp_path, monkeypatch, capsys, record
):
    from ori.config_set.location import record_directory
    from ori.config_set.record import RECORD_NAME, Unlatched
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    if record == "corrupt":
        directory = record_directory()
        directory.mkdir(parents=True, mode=0o700)
        (directory / RECORD_NAME).write_bytes(b"{}")
    else:
        _record_holding(Unlatched("bench-02", legacy_document=True))

    _config, payload = _deliver_fresh(tmp_path, monkeypatch, capsys, _bench_envelope())

    assert payload["error"]["code"] == "config_record_refused", payload
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


def test_a_delivery_reads_the_record_and_never_writes_it(tmp_path, monkeypatch, capsys):
    from ori.config_set.location import record_directory
    from ori.config_set.record import RECORD_NAME

    _config, payload = _deliver_fresh(tmp_path, monkeypatch, capsys, _bench_envelope())

    assert payload["ok"] is True, payload
    # The next start records the legacy document, then accepts the binding.
    assert payload["result"]["state"] == "in_force", payload
    assert not (record_directory() / RECORD_NAME).exists()


def test_a_document_the_next_start_refuses_refuses_the_delivery(
    tmp_path, monkeypatch, capsys
):
    """The legacy bench document over a latched record: the start would refuse it."""
    from ori.config_set.record import AcceptedProvisioning, Latched
    from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

    _record_holding(Latched("bench-01", AcceptedProvisioning(1, "a" * 64)))

    _config, payload = _deliver_fresh(tmp_path, monkeypatch, capsys, _bench_envelope())

    assert payload["error"]["code"] == "config_record_refused", payload
    assert "legacy_refused" in payload["error"]["detail"]
    assert not (tmp_path / BINDING_RELATIVE_PATH).exists()


@pytest.mark.parametrize("withdrawn", [True, False])
def test_the_binding_in_force_delivered_again_reports_what_the_start_will_do(
    tmp_path, monkeypatch, capsys, withdrawn
):
    """Withdrawn by the latch, or named by no record position: the next start
    withholds it, so delivering it again is not reported in force."""
    from ori.config_set.location import record_directory
    from ori.config_set.record import RECORD_NAME, AcceptedProvisioning, Latched

    envelope = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, envelope)
    _record_holding(
        Latched(
            "bench-01",
            AcceptedProvisioning(1, "a" * 64),
            withdrawn=_position(envelope) if withdrawn else None,
        )
    )
    before = (record_directory() / RECORD_NAME).read_bytes()
    _retained_v2_document(monkeypatch)

    payload = _deliver_without_force(config_path, tmp_path, capsys, envelope)

    assert (payload["error"]["stage"], payload["error"]["code"]) == (
        "composition",
        "withdrawn" if withdrawn else "not_accepted",
    ), payload
    assert (record_directory() / RECORD_NAME).read_bytes() == before


def test_the_binding_in_force_the_record_accepts_is_reported_in_force(
    tmp_path, monkeypatch, capsys
):
    envelope = _bench_envelope()
    config_path = _deliver_and_load(tmp_path, monkeypatch, capsys, envelope)

    payload = _deliver_without_force(config_path, tmp_path, capsys, envelope)

    assert payload["ok"] is True, payload
    assert payload["result"]["already_in_force"] is True
    assert payload["result"]["state"] == "in_force"


def test_a_delivery_is_refused_while_the_record_is_held(tmp_path, monkeypatch, capsys):
    import fcntl
    import functools

    from ori.config_set.location import record_directory
    from ori.config_set.start import holding_set
    from ori.security.commissioning import delivery

    monkeypatch.setattr(
        delivery, "holding_set", functools.partial(holding_set, wait_s=0.05)
    )
    directory = record_directory()
    directory.mkdir(parents=True, mode=0o700)
    holder = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        _config, payload = _deliver_fresh(
            tmp_path, monkeypatch, capsys, _bench_envelope()
        )
    finally:
        os.close(holder)
    assert payload["error"]["code"] == "config_record_unavailable", payload
