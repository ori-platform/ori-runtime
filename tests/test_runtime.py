# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Tests for ori/runtime/, the event loop that ties the layers together.

All external dependencies (HAL adapters, WhatsApp, SMS, relay, LocalLLM)
are mocked.  No real hardware, credentials, or network calls are made.
"""

import asyncio
import base64
import json
import logging
import os
import shutil
import sys
import textwrap
import time
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from ori.actions.alert_delivery import (
    AlertDeliveryReceipt,
    AlertIntent,
    AlertSendReceipt,
)
from ori.actions.alert_failover import AlertFailoverSender
from ori.actions.executor_targets import (
    process_target_from_context as _process_target_from_context,
)
from ori.config import (
    Config,
    ConfigValidationError,
    GatewayConfig,
    TelemetryExportConfig,
    config_env_placeholders,
    requires_production_posture,
)
from ori.gateway.envelope_auth import (
    build_gateway_message_auth as _build_gateway_message_auth,
)
from ori.network.deduplicator import EventDeduplicator
from ori.network.event_bus import EventBus
from ori.network.events import OriEvent, SensorReading
from ori.policy.device_policy import DevicePolicy
from ori.policy.remote_fetch import FetchedRemotePolicy, RemotePolicyFetchError
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.elevator import SkillContext
from ori.runtime import OriRuntime
from ori.runtime._alert_text import count_active_triggers as _count_active_triggers
from ori.runtime._alert_text import message_from_context as _message_from_context
from ori.runtime._alert_text import (
    resolve_setup_notification_channels as _resolve_setup_notification_channels,
)
from ori.runtime._alert_text import setup_success_message as _setup_success_message
from ori.runtime._capabilities import _resolve_local_model_file
from ori.runtime._capabilities import build_local_llm as _build_local_llm
from ori.runtime._capabilities import (
    validate_required_runtime_capabilities as _validate_required_runtime_capabilities,
)
from ori.runtime._device_io import (
    coap_command_from_context as _coap_command_from_context,
)
from ori.runtime._gateway_wiring import (
    build_gateway_export_sealer as _build_gateway_export_sealer,
)
from ori.runtime._gateway_wiring import (
    build_gateway_reasoner as _build_gateway_reasoner,
)
from ori.runtime._gateway_wiring import (
    build_runtime_node_heartbeat_publisher as _build_runtime_node_heartbeat_publisher,
)
from ori.runtime._gateway_wiring import (
    refuse_unusable_export_secrets as _refuse_unusable_export_secrets,
)
from ori.runtime._main import _maybe_autoload_dotenv
from ori.runtime._remote_command_wiring import (
    build_remote_command_verifier as _build_remote_command_verifier,
)
from ori.runtime._remote_command_wiring import (
    warn_sms_webhook_security_posture as _warn_sms_webhook_security_posture,
)
from ori.security.evidence.authority_keys import ReleaseAuthorityKeys
from ori.security.gateway_export_encryption import export_key_id
from ori.security.gateway_messages import (
    GatewayMessageAuthConfig,
    GatewayMessageAuthenticator,
)
from ori.security.remote_commands.throttle import RemoteCommandThrottleDecision
from ori.skills.loader import (
    CommunitySkillAdmission,
    SkillLoader,
    SkillSelectionError,
    SkillValidationError,
)
from ori.state.store import StateStore
from ori.utils.time_utils import monotonic_ms, now_ms
from tests.commissioning.signing import commission_relay
from tests.conftest import (
    logged,
    run_runtime_full_startup,
    run_runtime_until,
)
from tests.device_policy_signing import SITE_ID, policy_payload, public_b64
from tests.empty_outbox import EmptyOutboxStore
from tests.gateway_auth_helpers import cache_for
from tests.package_layout import patch_runtime, patch_skill_loader, patched_runtime
from tests.skill_races import POINTS as RACE_POINTS
from tests.skill_races import swap_at as _swap_at
from tests.waiting import DEADLINE_S, settle, wait_until


async def _end_loop_once_warned(runtime, *, timeout: float = 15.0) -> None:
    """Let the staleness loop exit once it has emitted its warning.

    This test drives `_sensor_staleness_loop` directly and never starts the
    runtime, so the loop's own exit condition is the shutdown event rather
    than `stop()`. Waiting for the warning rather than for an interval is the
    same correction: the loop's check cadence is not a promise about when the
    alert lands.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while runtime._send_or_queue_alert.await_count == 0:
        if loop.time() > deadline:
            raise AssertionError("the staleness loop never emitted a warning")
        await asyncio.sleep(0.02)
    runtime._shutdown_event.set()


def _capability_config(
    *,
    profile: str = "production",
    deployment_type: str = "pi",
    enforce: bool = False,
    relay: dict[str, Any] | None = None,
    coap: dict[str, Any] | None = None,
    sensors: list[Any] | None = None,
    default_tier: str = "rule",
    local_model: str = "",
    model_path: str = "",
    status_signaling: dict[str, Any] | None = None,
    external_watchdog: dict[str, Any] | None = None,
) -> Any:
    return SimpleNamespace(
        device=SimpleNamespace(
            deployment_profile=profile,
            deployment_type=deployment_type,
        ),
        security={"enforce_production_posture": enforce},
        actions=SimpleNamespace(relay=relay or {}, coap=coap or {}),
        sensors=sensors or [],
        reasoning=SimpleNamespace(
            default_tier=default_tier,
            local_model=local_model,
            model_path=model_path,
        ),
        hal=SimpleNamespace(
            status_signaling=status_signaling or {},
            external_watchdog=external_watchdog or {},
        ),
    )


# ── Fixtures ──────────────────────────────────────────────────────────────────


def test_build_gateway_message_auth_uses_configured_env_secret(monkeypatch):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", "site-local-secret")
    config: Any = SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={
                "enabled": True,
                "shared_secret_env": "GATEWAY_SHARED_SECRET",
                "max_clock_skew_ms": 300_000,
                "replay_ttl_ms": 300_000,
            },
        )
    )

    auth = _build_gateway_message_auth(config)

    assert auth is not None


def test_remote_command_secret_env_names_are_not_logged(monkeypatch, caplog):
    monkeypatch.delenv("ORI_REMOTE_COMMAND_HMAC_SECRET", raising=False)
    config: Any = SimpleNamespace(
        device=SimpleNamespace(id="device-01"),
        security={
            "remote_commands": {
                "enabled": True,
                "hmac_secret_env": "ORI_REMOTE_COMMAND_HMAC_SECRET",
                "previous_hmac_secret_env": "ORI_REMOTE_COMMAND_PREVIOUS_SECRET",
            }
        },
    )

    with caplog.at_level(logging.WARNING):
        verifier = _build_remote_command_verifier(config)

    assert verifier is not None
    assert "ORI_REMOTE_COMMAND_HMAC_SECRET" not in caplog.text
    assert "ORI_REMOTE_COMMAND_PREVIOUS_SECRET" not in caplog.text
    assert "configured HMAC secret environment variable is not set" in caplog.text


def test_resolve_setup_notification_channels_deduplicates_primary():
    assert _resolve_setup_notification_channels(
        ["primary", "sms", "whatsapp", "primary"],
        "sms",
    ) == ["sms", "whatsapp"]


def test_setup_success_message_is_bounded_and_notification_only():
    config: Any = SimpleNamespace(
        device=SimpleNamespace(
            id="phone-01",
            location="Temidayo Site",
            deployment_type="phone",
        ),
        actions=SimpleNamespace(relay={"enabled": True, "gpio_pin": 26}),
    )

    message = _setup_success_message(
        config=config,
        connected_sensor_count=1,
        active_trigger_count=3,
    )

    assert message == (
        "Ori is online at Temidayo Site: 1 sensor connected and 3 rules active. "
        "Ori will notify you when it detects a configured risk. "
        "No safety cutoff is commissioned, so Ori can warn but cannot intervene."
    )
    assert len(message) <= 320
    assert "protecting" not in message
    assert "skills loaded" not in message
    assert "intervention armed" not in message
    assert "automatic protection" not in message
    assert "relay" not in message


@pytest.mark.parametrize("location", ["", "   ", "\n\t"])
def test_setup_success_message_falls_back_for_empty_location(location):
    config: Any = SimpleNamespace(device=SimpleNamespace(location=location))

    message = _setup_success_message(
        config=config,
        connected_sensor_count=0,
        active_trigger_count=0,
    )

    assert message.startswith("Ori is online at site: 0 sensors connected")
    assert message.endswith(
        "No safety cutoff is commissioned, so Ori can warn but cannot intervene."
    )


def test_setup_success_message_truncates_only_normalized_location():
    config: Any = SimpleNamespace(
        device=SimpleNamespace(location="  Abuja\n" + "very-long-site " * 100)
    )

    message = _setup_success_message(
        config=config,
        connected_sensor_count=12,
        active_trigger_count=34,
    )

    assert len(message) == 320
    assert "\n" not in message
    assert ": 12 sensors connected and 34 rules active." in message
    assert message.endswith(
        "No safety cutoff is commissioned, so Ori can warn but cannot intervene."
    )


def test_count_active_triggers_counts_each_rule_once():
    sensors = [
        SimpleNamespace(id="temperature-1", type="temperature"),
        SimpleNamespace(id="humidity-1", type="humidity"),
        SimpleNamespace(id="current-1", type="current"),
    ]
    skills = [
        SimpleNamespace(
            sensors_required=[
                {"type": "temperature"},
                {"type": "temperature"},
                {"type": "humidity"},
            ],
            triggers=[SimpleNamespace(name="hot"), SimpleNamespace(name="humid")],
        ),
        SimpleNamespace(
            sensors_required=[{"type": "humidity"}],
            triggers=[SimpleNamespace(name="condensation")],
        ),
    ]

    count = _count_active_triggers(
        configured_sensors=sensors,
        connected_sensor_ids={"temperature-1", "humidity-1"},
        loaded_skills=skills,
    )

    assert count == 3


def test_count_active_triggers_excludes_unconnected_unrelated_and_wildcard_skills():
    sensors = [
        SimpleNamespace(id="temperature-1", type="temperature"),
        SimpleNamespace(id="current-1", type="current"),
    ]
    skills = [
        SimpleNamespace(
            sensors_required=[{"type": "temperature"}],
            triggers=[SimpleNamespace(name="hot")],
        ),
        SimpleNamespace(
            sensors_required=[{"type": "voltage"}],
            triggers=[SimpleNamespace(name="sag")],
        ),
        SimpleNamespace(
            sensors_required=[],
            triggers=[SimpleNamespace(name="wildcard")],
        ),
    ]

    count = _count_active_triggers(
        configured_sensors=sensors,
        connected_sensor_ids={"current-1"},
        loaded_skills=skills,
    )

    assert count == 0


def test_count_active_triggers_uses_exact_event_bus_sensor_type():
    count = _count_active_triggers(
        configured_sensors=[SimpleNamespace(id="temperature-1", type=" temperature ")],
        connected_sensor_ids={"temperature-1"},
        loaded_skills=[
            SimpleNamespace(
                sensors_required=[{"type": "temperature"}],
                triggers=[SimpleNamespace(name="hot")],
            )
        ],
    )

    assert count == 0


@pytest.mark.asyncio
async def test_setup_success_notification_sends_enabled_channels():
    class FakeAlertSender:
        def __init__(self):
            self.calls = []

        async def send(self, *, alert, to_number, preferred_channel=None):
            raise AssertionError("setup notifications must use exact-channel send")

        async def send_exact(self, *, alert, to_number, channel):
            self.calls.append(
                {
                    "alert": alert,
                    "to_number": to_number,
                    "channel": channel,
                }
            )
            return AlertSendReceipt.accepted_without_provider_receipt(channel=channel)

    runtime = OriRuntime()
    runtime._operator_contact = "+2348000000000"
    runtime._connected_sensor_ids = {"phone-main-power"}
    runtime._loaded_skills = [
        SimpleNamespace(
            name="energy-anomaly-detector",
            sensors_required=[{"type": "usb_power"}],
            triggers=[SimpleNamespace(name="high_draw")],
        )
    ]
    runtime._last_alert_timestamps_by_channel = {}
    runtime._last_alert_timestamps_by_trigger = {}
    runtime._runtime_started_at_ms = 1_700_000_000_000
    sender = FakeAlertSender()
    config: Any = SimpleNamespace(
        device=SimpleNamespace(
            id="phone-01",
            location="Temidayo Site",
            deployment_type="phone",
        ),
        sensors=[SimpleNamespace(id="phone-main-power", type="usb_power")],
        actions=SimpleNamespace(
            setup_notifications={"enabled": True, "channels": ["sms", "whatsapp"]},
            primary_alert_channel="sms",
            sms={"enabled": True},
            whatsapp={"enabled": True},
        ),
    )

    await runtime._send_setup_success_notifications(config, cast(Any, sender))

    assert [call["channel"] for call in sender.calls] == ["sms", "whatsapp"]
    assert all(call["to_number"] == "+2348000000000" for call in sender.calls)
    assert all(
        "1 sensor connected and 1 rule active" in call["alert"].sms_body
        for call in sender.calls
    )
    assert all(call["alert"].intent is AlertIntent.STARTUP for call in sender.calls)
    assert all("cannot intervene" in call["alert"].sms_body for call in sender.calls)
    assert runtime._last_alert_timestamps_by_trigger["runtime_setup_complete"] > 0


@pytest.mark.asyncio
async def test_setup_success_notification_queues_failed_delivery():
    class FailingAlertSender:
        async def send(self, *, alert, to_number, preferred_channel=None):
            raise AssertionError("setup notifications must use exact-channel send")

        async def send_exact(self, *, alert, to_number, channel):
            return AlertSendReceipt.refused(channel=channel)

    runtime: Any = OriRuntime()
    runtime._operator_contact = "+2348000000000"
    runtime._connected_sensor_ids = {"temperature-1"}
    runtime._loaded_skills = [
        SimpleNamespace(
            sensors_required=[{"type": "temperature"}],
            triggers=[SimpleNamespace(name="overheat")],
        )
    ]
    runtime._last_alert_timestamps_by_channel = {}
    runtime._last_alert_timestamps_by_trigger = {}
    runtime._runtime_started_at_ms = 1_700_000_000_000
    runtime._state_store = SimpleNamespace(
        enqueue_alert=AsyncMock(return_value=True),
        get_skill_state=AsyncMock(return_value=None),
        set_skill_state=AsyncMock(return_value=None),
    )
    config: Any = SimpleNamespace(
        device=SimpleNamespace(location="Abuja"),
        sensors=[SimpleNamespace(id="temperature-1", type="temperature")],
        actions=SimpleNamespace(
            setup_notifications={"enabled": True, "channels": ["sms"]},
            primary_alert_channel="sms",
            sms={"enabled": True},
            whatsapp={"enabled": False},
        ),
    )

    await runtime._send_setup_success_notifications(config, FailingAlertSender())

    runtime._state_store.enqueue_alert.assert_awaited_once()
    queued = runtime._state_store.enqueue_alert.await_args.kwargs  # type: ignore[union-attr]
    assert queued["channel"] == "sms"
    assert queued["action_tier"] == "A"
    assert queued["trigger_name"] == "runtime_setup_complete"
    assert "1 sensor connected and 1 rule active" in queued["message"]
    assert "cannot intervene" in queued["message"]


@pytest.mark.asyncio
async def test_start_telemetry_export_subscribes_wildcard_handler(monkeypatch):
    served = asyncio.Event()

    class FakeExporter:
        def __init__(self, *, device_id, config, policy_version_in_force):
            self.device_id = device_id
            self.config = config

        async def handle_event(self, event):
            return None

        async def serve_until(self, shutdown_event):
            served.set()
            await shutdown_event.wait()

    patch_runtime(monkeypatch, "HttpTelemetryExporter", FakeExporter)
    runtime = OriRuntime()
    event_bus = EventBus()
    config: Any = SimpleNamespace(
        device=SimpleNamespace(id="phone-01"),
        telemetry_export=TelemetryExportConfig(
            enabled=True,
            endpoint="https://api.example.test/runtime/telemetry",
            api_key_env="ORI_DEVICE_API_KEY",
        ),
    )

    task = runtime._start_telemetry_export_if_enabled(config, event_bus)

    try:
        assert task is not None
        assert event_bus.subscriber_count("*") == 1
    finally:
        runtime._shutdown_event.set()
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def _sms_webhook_posture_config(
    *,
    host: str,
    signature_mode: str = "token_only",
    allowed_source_cidrs: list[str] | None = None,
) -> Any:
    return SimpleNamespace(
        actions=SimpleNamespace(
            sms={
                "incoming_webhook": {
                    "enabled": True,
                    "host": host,
                    "allowed_source_cidrs": allowed_source_cidrs or [],
                    "signature": {"mode": signature_mode},
                }
            }
        )
    )


def test_sms_webhook_security_posture_warns_for_public_token_only(caplog):
    config = _sms_webhook_posture_config(host="0.0.0.0")

    with caplog.at_level(logging.WARNING):
        _warn_sms_webhook_security_posture(config)

    assert "signature.mode=token_only" in caplog.text
    assert "allowed_source_cidrs is empty" in caplog.text


def test_sms_webhook_security_posture_accepts_loopback_token_only(caplog):
    config = _sms_webhook_posture_config(host="127.0.0.1")

    with caplog.at_level(logging.WARNING):
        _warn_sms_webhook_security_posture(config)

    assert "SMS_WEBHOOK" not in caplog.text


def test_sms_webhook_security_posture_accepts_public_signed_allowlisted(caplog):
    config = _sms_webhook_posture_config(
        host="192.0.2.10",
        signature_mode="token_and_hmac",
        allowed_source_cidrs=["203.0.113.0/24"],
    )

    with caplog.at_level(logging.WARNING):
        _warn_sms_webhook_security_posture(config)

    assert "SMS_WEBHOOK" not in caplog.text


def test_build_gateway_message_auth_accepts_previous_env_secret(monkeypatch):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", "current-secret")
    monkeypatch.setenv("GATEWAY_PREVIOUS_SHARED_SECRET", "previous-secret")
    config: Any = SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={
                "enabled": True,
                "shared_secret_env": "GATEWAY_SHARED_SECRET",
                "previous_shared_secret_env": "GATEWAY_PREVIOUS_SHARED_SECRET",
                "max_clock_skew_ms": 300_000,
                "replay_ttl_ms": 300_000,
            },
        )
    )
    previous_auth = GatewayMessageAuthenticator(
        GatewayMessageAuthConfig(shared_secret="previous-secret"),
        replay_cache=cache_for(
            GatewayMessageAuthConfig(shared_secret="previous-secret")
        ),
    )
    payload = {
        "request_id": "req-1",
        "device_id": "dev-01",
        "export_type": "health",
    }
    signed = previous_auth.sign(
        payload,
        message_type="export_response",
        signed_at_ms=1_000,
    )

    # The receiver starts at the test's clock, so its start floor admits it.
    monkeypatch.setattr("ori.security.gateway_messages.now_ms", lambda: 1_000)
    auth = _build_gateway_message_auth(config)

    assert auth is not None
    assert (
        auth.verify(
            signed,
            message_type="export_response",
            expected_device_id="dev-01",
            expected_request_id="req-1",
            now_ms_value=1_000,
        )
        == payload
    )


def test_build_gateway_message_auth_rejects_missing_env_secret(monkeypatch):
    monkeypatch.delenv("GATEWAY_SHARED_SECRET", raising=False)
    config: Any = SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={
                "enabled": True,
                "shared_secret_env": "GATEWAY_SHARED_SECRET",
                "max_clock_skew_ms": 300_000,
                "replay_ttl_ms": 300_000,
            },
        )
    )

    with pytest.raises(ValueError) as excinfo:
        _build_gateway_message_auth(config)
    assert "GATEWAY_SHARED_SECRET" not in str(excinfo.value)
    assert "configured shared-secret environment variable is empty" in str(
        excinfo.value
    )


def test_build_gateway_message_auth_redacts_previous_env_secret(monkeypatch, caplog):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", "current-secret")
    monkeypatch.delenv("GATEWAY_PREVIOUS_SHARED_SECRET", raising=False)
    config: Any = SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={
                "enabled": True,
                "shared_secret_env": "GATEWAY_SHARED_SECRET",
                "previous_shared_secret_env": "GATEWAY_PREVIOUS_SHARED_SECRET",
                "max_clock_skew_ms": 300_000,
                "replay_ttl_ms": 300_000,
            },
        )
    )

    with caplog.at_level(logging.WARNING):
        auth = _build_gateway_message_auth(config)

    assert auth is not None
    assert "GATEWAY_PREVIOUS_SHARED_SECRET" not in caplog.text
    assert "previous shared-secret environment variable is configured but empty" in (
        caplog.text
    )


def test_build_remote_command_verifier_passes_previous_env_secret(monkeypatch):
    monkeypatch.setenv("ORI_REMOTE_COMMAND_HMAC_SECRET", "current-secret")
    monkeypatch.setenv("ORI_REMOTE_COMMAND_PREVIOUS_HMAC_SECRET", "previous-secret")
    config: Any = SimpleNamespace(
        device=SimpleNamespace(id="dev-01"),
        security={
            "remote_commands": {
                "enabled": True,
                "hmac_secret_env": "ORI_REMOTE_COMMAND_HMAC_SECRET",
                "previous_hmac_secret_env": "ORI_REMOTE_COMMAND_PREVIOUS_HMAC_SECRET",
                "max_skew_seconds": 300,
                "allowed_senders": {"sms": ["+2348012345678"]},
                "allow_unlisted_senders": False,
            }
        },
    )

    verifier = _build_remote_command_verifier(config)

    assert verifier is not None


def _encryption_config(**auth: Any) -> Any:
    return SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={
                "enabled": True,
                "shared_secret_env": "GATEWAY_SHARED_SECRET",
                **auth,
            },
            encryption={"enabled": True},
        )
    )


_LONG_SECRET = "site-local-secret-0123456789abcdef"


def test_build_gateway_export_sealer_uses_gateway_secret(monkeypatch):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", _LONG_SECRET)

    sealer = _build_gateway_export_sealer(_encryption_config())

    assert sealer is not None
    assert sealer.key_id == export_key_id(_LONG_SECRET)


def test_build_gateway_export_sealer_seals_under_the_current_secret_only(monkeypatch):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", _LONG_SECRET)
    monkeypatch.setenv("GATEWAY_PREVIOUS_SECRET", _LONG_SECRET[::-1])
    config = _encryption_config(previous_shared_secret_env="GATEWAY_PREVIOUS_SECRET")

    sealer = _build_gateway_export_sealer(config)

    assert sealer is not None
    assert sealer.key_id == export_key_id(_LONG_SECRET)


def test_build_gateway_export_sealer_refuses_a_missing_secret(monkeypatch):
    monkeypatch.delenv("GATEWAY_SHARED_SECRET", raising=False)

    with pytest.raises(ValueError) as excinfo:
        _build_gateway_export_sealer(_encryption_config())
    assert "GATEWAY_SHARED_SECRET" not in str(excinfo.value)


def test_build_gateway_export_sealer_requires_auth_enabled():
    config: Any = SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={"enabled": False},
            encryption={"enabled": True},
        )
    )

    with pytest.raises(ValueError, match="gateway auth"):
        _build_gateway_export_sealer(config)


@pytest.mark.parametrize(
    ("current", "previous", "refused"),
    [
        (_LONG_SECRET, "", None),
        ("short-secret", "", "gateway.auth.shared_secret_env"),
        ("", "", "gateway.auth.shared_secret_env"),
        (_LONG_SECRET, "short-previous", "gateway.auth.previous_shared_secret_env"),
        (_LONG_SECRET + "\x1f", "", "gateway.auth.shared_secret_env"),
        (_LONG_SECRET, " \t\u3000", None),
        (_LONG_SECRET, _LONG_SECRET[::-1] + "\x1c", "previous_shared_secret_env"),
    ],
)
def test_an_unusable_export_secret_refuses_the_start(
    monkeypatch, current, previous, refused
):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", current)
    monkeypatch.setenv("GATEWAY_PREVIOUS_SECRET", previous)
    config = _encryption_config(previous_shared_secret_env="GATEWAY_PREVIOUS_SECRET")

    if refused is None:
        _refuse_unusable_export_secrets(config)
        return
    with pytest.raises(ConfigValidationError, match=refused) as excinfo:
        _refuse_unusable_export_secrets(config)
    assert "GATEWAY_" not in str(excinfo.value)


def test_export_secrets_are_not_checked_when_encryption_is_off(monkeypatch):
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", "short")
    config: Any = SimpleNamespace(
        gateway=GatewayConfig(
            enabled=True,
            broker_url="mqtt://broker.local",
            auth={"enabled": True, "shared_secret_env": "GATEWAY_SHARED_SECRET"},
            encryption={"enabled": False},
        )
    )

    _refuse_unusable_export_secrets(config)


async def _stop_and_join(runtime, start_task: asyncio.Task) -> None:
    """Shut a started runtime down and join its task.

    The join asserts the task actually stopped: a runtime that hangs on
    shutdown would otherwise leave the test to time out somewhere less
    informative.
    """
    await runtime.stop()
    start_task.cancel()
    # `asyncio.wait` joins without re-raising the task's CancelledError, and
    # returns what is still pending — so the teardown asserts the runtime task
    # actually stopped rather than discarding an awaited value.
    await settle({start_task}, what="the runtime task to stop")


@pytest.mark.asyncio
async def test_a_failed_sensor_connect_does_not_take_the_runtime_down(
    minimal_config, monkeypatch
) -> Any:
    """A sensor that cannot connect is skipped; the runtime keeps running.

    This is the boundary a hardened refusal was briefly placed at, and the
    reason it was withdrawn. Aborting startup on any unconnectable sensor lets
    an unrelated network-backed sensor take the whole runtime down, and with it
    every protection the device does have — Tier D included. A safety runtime
    that will not start is not failing closed; it has removed the agent.

    The sensor is still not silently fine: it is absent from the connected set
    and reported disconnected on the health surface.
    """
    from ori.hal.base import AdapterConnectionError
    from ori.hal.psutil_adapter import PsutilAdapter

    attempts: list[str] = []

    async def _refuse(self, config):
        attempts.append(config.get("sensor_id", "?"))
        raise AdapterConnectionError("simulated: device does not answer")

    monkeypatch.setattr(PsutilAdapter, "connect", _refuse)

    runtime = OriRuntime(config_path=str(minimal_config))
    start_task = asyncio.create_task(runtime.start())
    try:
        # Wait for the sensor loop, not merely for the event bus: the bus is
        # built well before any adapter is connected, so breaking on it would
        # assert against a runtime that had not reached the boundary yet.
        await wait_until(
            lambda: attempts or start_task.done(),
            what="a connect attempt, or startup to end",
        )

        # The runtime came up rather than aborting.
        assert not start_task.done(), (
            "startup aborted on an unconnectable sensor: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
        assert runtime._event_bus is not None
        # And the sensor is absent, not quietly counted as present.
        assert "cpu-sensor" not in runtime._connected_sensor_ids
        # Without this the test passes whether or not the refusal ever fired:
        # any exception from connect() produces the same skip.
        assert attempts, "connect() was never attempted, so nothing was proven"
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_connected_sensor_with_no_reading_has_no_last_seen(
    minimal_config, monkeypatch
) -> None:
    """Connecting records when silence starts, never a reading (runtime-health/v4)."""
    from ori.hal.base import AdapterReadError
    from ori.hal.psutil_adapter import PsutilAdapter

    reads: list[str] = []

    async def _connect(self, config):
        return None

    async def _starved(self, sensor_id):
        reads.append(sensor_id)
        raise AdapterReadError("simulated: no data delivered yet")

    monkeypatch.setattr(PsutilAdapter, "connect", _connect)
    monkeypatch.setattr(PsutilAdapter, "read", _starved)

    runtime = OriRuntime(config_path=str(minimal_config))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: reads or start_task.done(), what="a read, or startup to end"
        )
        assert not start_task.done()
        assert "cpu-sensor" in runtime._connected_sensor_ids
        # Stamped on the monotonic clock, not the wall: within a minute of it.
        heard = runtime._sensor_heard_at_monotonic_ms["cpu-sensor"]
        assert abs(monotonic_ms() - heard) < 60_000
        assert "cpu-sensor" not in runtime._sensor_last_seen_ms
        snapshot = await runtime._build_health_snapshot()
        (sensor,) = [s for s in snapshot["sensors"] if s["id"] == "cpu-sensor"]
        assert sensor["last_seen_ms"] is None
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_sensor_that_never_connects_reaches_the_operator(
    minimal_config, monkeypatch
):
    """Skipped is not the same as silent, and not the same as attempted.

    The staleness watch cannot cover this one: it runs from the poll intervals
    of sensors that connected, so a sensor that never did is not late, it is
    absent. Health reports it, and on a headless device nothing carries a log
    line to anyone.

    Driven with DevicePolicy refusing every external alert, and asserted on
    the sender rather than on the call. A notice that a measurement is not
    being taken must not be suppressed by an entitlement cap: an operator who
    does not receive it believes something is being watched that is not.
    """
    from ori.hal.base import AdapterConnectionError
    from ori.hal.psutil_adapter import PsutilAdapter

    _patch_external(monkeypatch)
    config = Config.load(str(minimal_config))
    config.actions.operator_contact = "+2348000000000"
    monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)

    async def _refuse(self, config):
        raise AdapterConnectionError("simulated: device does not answer")

    monkeypatch.setattr(PsutilAdapter, "connect", _refuse)

    # Every policy-governed alert is denied. The structural path must not
    # consult this at all.
    policy_calls: list[str] = []

    async def _deny(self, **kwargs):
        policy_calls.append(str(kwargs.get("trigger_name", "")))
        return False

    monkeypatch.setattr(OriRuntime, "_policy_permits_external_alert", _deny)

    sent: list[dict] = []

    async def _send(self, *, alert, to_number, preferred_channel=None, **kwargs):
        sent.append({"message": alert.sms_body, "to_number": to_number})
        return AlertSendReceipt.accepted_without_provider_receipt(
            channel=preferred_channel or "sms"
        )

    monkeypatch.setattr(AlertFailoverSender, "send", _send)

    runtime = OriRuntime(config_path=str(minimal_config))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: sent or start_task.done(),
            what="an alert to be sent, or startup to end",
        )

        assert not start_task.done(), (
            "startup aborted rather than reporting: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
        # Delivered, not merely attempted, and not suppressed by the denial.
        assert sent, "the sensor was skipped without the notice reaching a sender"
        assert "cpu-sensor" in sent[0]["message"]
        assert sent[0]["to_number"] == "+2348000000000"
        assert not policy_calls, (
            "the notice was routed through the policy-governed path and would "
            f"have been suppressed: {policy_calls}"
        )

        # And the runtime says it is degraded rather than healthy.
        assert runtime._unconnected_sensors == {"cpu-sensor"}
        snapshot = await runtime._build_health_snapshot()
        assert snapshot["status"] == "degraded"
        cpu = next(s for s in snapshot["sensors"] if s["id"] == "cpu-sensor")
        assert cpu["connected"] is False
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_failed_connect_reaches_the_pair_that_depends_on_it(
    minimal_config, monkeypatch
):
    """The registry must not wait out its loss bound for a fact already known.

    Its measurement-loss watch infers unavailability from absent readings, so
    the earliest it can conclude anything is its bound — at least the
    documented floor. Through that window an active pair would carry no record
    that its required measurement is unavailable, and once the actuator seam
    can report drivability the same window would read as `protected`.
    """
    from ori.hal.base import AdapterConnectionError
    from ori.hal.psutil_adapter import PsutilAdapter
    from ori.security.commissioning.profiles import load_profile_set

    _patch_external(monkeypatch)
    ratified = load_profile_set(
        [
            {
                "v": 1,
                "id": "fixture.overcurrent.v1",
                "status": "ratified",
                "observes": {"quantity": "current", "unit": "ampere"},
                "condition": {
                    "kind": "upper_capacity_multiplier",
                    "capacity_parameter": "rated_capacity_amps",
                    "multiplier": 2.0,
                },
                "outcome": "open_protected_circuit",
            }
        ]
    )
    patch_runtime(monkeypatch, "load_shipped_profile_set", lambda: ratified)
    commission_relay(
        minimal_config,
        monkeypatch,
        device_id="test-device-01",
        sensor_id="cpu-sensor",
        proof_method="actuate_and_observe",
    )
    config = Config.load(str(minimal_config))
    # The binding names a local-GPIO actuator, so the config has to declare
    # that pin or no zone reaches in force and there is no pair to bind.
    config.actions.relay = {"enabled": False, "gpio_pin": 26}
    config.actions.operator_contact = "+2348000000000"
    monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
    patch_runtime(monkeypatch, "gpio_backend_importable", lambda: True)
    patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: True)

    async def _refuse(self, config):
        raise AdapterConnectionError("simulated: device does not answer")

    monkeypatch.setattr(PsutilAdapter, "connect", _refuse)

    sent: list[str] = []

    async def _send(self, *, alert, to_number, preferred_channel=None, **kwargs):
        sent.append(alert.sms_body)
        return AlertSendReceipt.accepted_without_provider_receipt(
            channel=preferred_channel or "sms"
        )

    monkeypatch.setattr(AlertFailoverSender, "send", _send)

    runtime = OriRuntime(config_path=str(minimal_config))
    start_task = asyncio.create_task(runtime.start())
    try:
        # Wait for the notice, not for a proxy set before it. The sensor id
        # lands in `_unconnected_sensors` *before* the pair is told, so a loop
        # that stops at the flag can reach the assertion below while the notice
        # is still in flight — passing on an idle machine and failing under
        # load. Waiting for the thing being asserted removes the race rather
        # than widening the window it hides in.
        await wait_until(
            lambda: (
                any("measurement_loss" in message for message in sent)
                or start_task.done()
            ),
            what="a measurement_loss notice, or startup to end",
        )
        assert not start_task.done(), (
            f"startup aborted: {start_task.exception() if start_task.done() else ''}"
        )
        assert runtime._unconnected_sensors, "the sensor never failed to connect"

        snapshot = await runtime._build_health_snapshot()
        zones = snapshot.get("safety_zones")
        assert zones, "no eligible pair was reported, so nothing was proven"
        entry = next(z for z in zones if z["zone_id"])
        assert entry["activation"] == "active", entry
        # Immediately, without the loss bound having elapsed.
        assert entry["measurement_degraded"] is True, entry
        assert entry["protection_claim"] == "unprotected", entry

        # One event, one notice. The pair notice already names the sensor,
        # the zone and the profile, so the runtime-wide one would be a second
        # message saying less, and one more again per additional pair.
        assert any("measurement_loss" in m for m in sent), sent
        assert not any("could not be connected at startup" in m for m in sent), sent
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_an_unconnected_sensor_notice_is_queued_when_delivery_fails(
    minimal_config, monkeypatch
):
    """Delivery or durable queue: the notice is never simply dropped."""
    from ori.hal.base import AdapterConnectionError
    from ori.hal.psutil_adapter import PsutilAdapter

    _patch_external(monkeypatch)
    config = Config.load(str(minimal_config))
    config.actions.operator_contact = "+2348000000000"
    monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)

    async def _refuse(self, config):
        raise AdapterConnectionError("simulated: device does not answer")

    monkeypatch.setattr(PsutilAdapter, "connect", _refuse)

    async def _fail(self, *, message, to_number, preferred_channel=None, **kwargs):
        return False

    monkeypatch.setattr(AlertFailoverSender, "send", _fail)

    runtime = OriRuntime(config_path=str(minimal_config))
    start_task = asyncio.create_task(runtime.start())
    try:
        # Not queried until the connect has actually failed. `_state_store` is
        # assigned before `open()` creates the schema, so polling the outbox
        # from the first iteration reads a store that has no tables yet, and
        # on a slow machine that window is wide enough to hit. The connect
        # loop runs long after `open()`, so this is the point from which the
        # outbox can be asked at all.
        queued: list = []

        async def queued_or_ended() -> bool:
            nonlocal queued
            if start_task.done():
                return True
            if runtime._unconnected_sensors and runtime._state_store is not None:
                queued = await runtime._state_store.get_retryable_alerts(limit=10)
            return bool(queued)

        await wait_until(queued_or_ended, what="a queued alert, or startup to end")

        assert not start_task.done(), "startup aborted rather than queueing"
        assert queued, "delivery failed and nothing was durably queued"
        assert any("cpu-sensor" in str(row) for row in queued), queued
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_failed_sensor_connect_is_non_fatal_under_hardened_posture_too(
    minimal_config, monkeypatch
):
    """The same boundary, with `enforce_production_posture` on.

    The development case alone does not guard the regression it exists for:
    reinstating a hardened-only refusal leaves it green, because development
    never refuses. This is the posture where the withdrawn behaviour would
    fire, so it is the one that has to hold.

    Aborting here would let any unconnectable sensor — a network-backed one on
    a slow broker, say — take down a runtime that is protecting something else
    entirely. A safety runtime that will not start has removed the agent, which
    is not the same as failing closed.
    """
    import base64

    import yaml
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ori.hal.base import AdapterConnectionError
    from ori.hal.psutil_adapter import PsutilAdapter
    from ori.security.config_signatures import (
        CONFIG_SIGNATURE_SCHEMA,
        canonical_config_signature_payload,
    )

    # A genuinely hardened config, not a stubbed posture: production posture
    # demands signed skills, signed config and an encrypted state path, and
    # none of those relate to the sensor boundary under test. Satisfying them
    # is what makes `requires_production_posture` true at the sensor loop,
    # which is the only reason this test differs from its development twin.
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    raw = yaml.safe_load(minimal_config.read_text(encoding="utf-8"))
    assert "security" not in raw, "fixture now sets security; merge rather than assign"
    raw["security"] = {
        "enforce_production_posture": True,
        "skills": {"require_signed": True},
        "config_signature": {"require_signed": True},
    }
    # Local reasoning is a host capability the hardened gate also checks, and it
    # is nothing to do with this boundary; turn it off rather than ship a model.
    raw.setdefault("reasoning", {})["default_tier"] = "rule"
    raw["state"] = {
        "encryption": {
            "mode": "filesystem_required",
            "encrypted_path_prefixes": [str(minimal_config.parent)],
        }
    }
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

    hardened = minimal_config.parent / "ori-hardened.yaml"
    hardened.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    # The anchor is delivered out of band, as the signing contract requires.
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)

    attempts: list[str] = []

    async def _refuse(self, config):
        attempts.append(config.get("sensor_id", "?"))
        raise AdapterConnectionError("simulated: device does not answer")

    monkeypatch.setattr(PsutilAdapter, "connect", _refuse)

    runtime = OriRuntime(config_path=str(hardened))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: attempts or start_task.done(),
            what="a connect attempt, or startup to end",
        )

        assert attempts, "connect() was never attempted, so nothing was proven"
        # Without this the test would pass on a config that silently stayed in
        # development, which is the posture it exists to exclude.
        assert runtime._config is not None
        assert requires_production_posture(
            device=runtime._config.device,
            security=runtime._config.security,
        ), "the hardened posture did not take; this test proves nothing"
        assert not start_task.done(), (
            "hardened startup aborted on an unconnectable sensor: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
        assert runtime._event_bus is not None
        assert "cpu-sensor" not in runtime._connected_sensor_ids
    finally:
        await _stop_and_join(runtime, start_task)


def _shutdown_log(runtime: OriRuntime, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record each stop's entry and end, and the store's close."""
    from ori.state.store import StateStore

    log: list[str] = []
    real_close = StateStore.close

    async def closing(self: StateStore) -> None:
        log.append("store_closed")
        await real_close(self)

    monkeypatch.setattr(StateStore, "close", closing)
    real_stop = runtime.stop

    async def stop() -> None:
        log.append("stop")
        try:
            await real_stop()
            log.append("stop_done")
        except asyncio.CancelledError:
            log.append("stop_cancelled")
            raise

    monkeypatch.setattr(runtime, "stop", stop)
    return log


@pytest.mark.parametrize("signals", ["one", "two_at_once", "two_during_the_flush"])
def test_a_signal_stop_finishes_under_asyncio_run(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch, signals: str
) -> None:
    """Run as `_main` runs it: the stop has one owner, and `start()` holds the
    loop until it has finished, so the runner never cancels the shutdown."""
    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)
    flushing = asyncio.Event()
    if signals == "two_during_the_flush":
        real_flush = runtime._issue_shutdown_checkpoint

        async def flush() -> None:
            flushing.set()
            await real_flush()

        monkeypatch.setattr(runtime, "_issue_shutdown_checkpoint", flush)

    async def main() -> None:
        start = asyncio.ensure_future(runtime.start())
        await wait_until(
            lambda: runtime._startup_complete or start.done(), what="startup"
        )
        assert not start.done()
        runtime._request_stop()
        if signals == "two_during_the_flush":
            await asyncio.wait_for(flushing.wait(), DEADLINE_S)
        if signals != "one":
            runtime._request_stop()
        await start

    asyncio.run(main())
    assert log == ["stop", "store_closed", "stop_done"]


def test_a_second_signal_during_startup_stops_once_and_finishes(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second signal's stop is the one the next checkpoint waits for."""
    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)
    real_stage = runtime._stage_health_and_reconciliation

    async def stage(context: Any) -> None:
        await real_stage(context)
        runtime._request_stop()
        runtime._request_stop()

    monkeypatch.setattr(runtime, "_stage_health_and_reconciliation", stage)
    asyncio.run(runtime.start())
    assert log == ["stop", "store_closed", "stop_done"]


def test_signals_after_the_last_checkpoint_stop_once_and_finish(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Signals during the announce are honoured there, by the one stop."""
    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)
    real_notify = runtime._send_setup_success_notifications

    async def notify(*args: Any) -> None:
        await real_notify(*args)
        runtime._request_stop()
        runtime._request_stop()

    monkeypatch.setattr(runtime, "_send_setup_success_notifications", notify)
    asyncio.run(runtime.start())
    assert log == ["stop", "store_closed", "stop_done"]


def test_a_stage_that_fails_after_a_second_signal_lets_the_stop_finish(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage that fails under the stop a second signal began ends startup
    without raising, and `start()` outlives that stop."""
    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)

    async def stage(context: Any) -> None:
        runtime._request_stop()
        runtime._request_stop()
        await asyncio.sleep(0)
        raise RuntimeError("stage failed under the stop")

    monkeypatch.setattr(runtime, "_stage_operator_services", stage)
    asyncio.run(runtime.start())
    assert log == ["stop", "store_closed", "stop_done"]


def test_shutdown_ends_the_coordinator_s_work_before_the_store_closes(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dispatch the coordinator scheduled is cancelled and ends inside the stop,
    before the records and the store close, not at the runner's teardown."""
    from ori.reasoning.dispatch_coordinator import DispatchCoordinator

    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)
    held: list[str] = []

    async def dispatch_event(self: DispatchCoordinator, event: OriEvent) -> None:
        held.append(str(event.event_id))
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            log.append("dispatch_ended")
            raise

    monkeypatch.setattr(DispatchCoordinator, "dispatch_event", dispatch_event)
    reading = SensorReading(
        sensor_id="held",
        sensor_type="cpu_percent",
        value=1.0,
        unit="percent",
        timestamp=1_000,
        quality=1.0,
    )
    event = OriEvent.from_reading(reading, "test-device")

    async def main() -> None:
        start = asyncio.ensure_future(runtime.start())
        await wait_until(
            lambda: runtime._startup_complete or start.done(), what="startup"
        )
        coordinator = runtime._dispatch_coordinator
        assert coordinator is not None
        await coordinator.handle_event(event)
        await wait_until(lambda: str(event.event_id) in held, what="the dispatch")
        runtime._request_stop()
        await start
        assert not coordinator._tasks

    asyncio.run(main())
    assert "dispatch_ended" in log
    last_dispatch = max(i for i, entry in enumerate(log) if entry == "dispatch_ended")
    assert last_dispatch < log.index("store_closed")
    assert [e for e in log if e != "dispatch_ended"] == [
        "stop",
        "store_closed",
        "stop_done",
    ]


async def test_cancel_scheduled_ends_work_scheduled_while_it_cancels() -> None:
    """Work a cancelled task schedules on its way out is cancelled too."""
    from ori.reasoning.dispatch_coordinator import DispatchCoordinator

    coordinator = object.__new__(DispatchCoordinator)
    coordinator._tasks = set()
    ended: list[str] = []

    def schedule(coro: Any) -> None:
        task = asyncio.ensure_future(coro)
        coordinator._tasks.add(task)
        task.add_done_callback(coordinator._tasks.discard)

    async def late() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            ended.append("late")

    async def first() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            schedule(late())
            ended.append("first")

    schedule(first())
    await asyncio.sleep(0)
    await asyncio.wait_for(coordinator.cancel_scheduled(), DEADLINE_S)
    assert ended == ["first", "late"]
    assert not coordinator._tasks


def test_an_event_delivered_after_the_cancel_is_not_dispatched(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ingress that outlives its source, such as a firmware callback released
    after its subscriber closed, cannot start an act once the records close."""
    from ori.reasoning.action_dispatcher import ActionDispatcher
    from ori.reasoning.dispatch_coordinator import DispatchCoordinator

    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)
    dispatched: list[str] = []

    async def dispatch_event(self: DispatchCoordinator, event: OriEvent) -> None:
        dispatched.append(str(event.event_id))

    monkeypatch.setattr(DispatchCoordinator, "dispatch_event", dispatch_event)
    reading = SensorReading(
        sensor_id="late",
        sensor_type="cpu_percent",
        value=1.0,
        unit="percent",
        timestamp=1_000,
        quality=1.0,
    )
    late = OriEvent.from_reading(reading, "test-device")
    real_close = ActionDispatcher.close_open_proposals

    async def close_open_proposals(
        self: ActionDispatcher, *args: Any, **kwargs: Any
    ) -> int:
        coordinator = runtime._dispatch_coordinator
        assert coordinator is not None
        # Every skill handler funnels into this call; the fixture's skill is
        # unsigned and never subscribes, so the bus would deliver to no one.
        await coordinator.handle_event(late)
        log.append("late_delivered")
        return await real_close(self, *args, **kwargs)

    monkeypatch.setattr(ActionDispatcher, "close_open_proposals", close_open_proposals)

    async def main() -> None:
        start = asyncio.ensure_future(runtime.start())
        await wait_until(
            lambda: runtime._startup_complete or start.done(), what="startup"
        )
        runtime._request_stop()
        await start

    asyncio.run(main())
    assert "late_delivered" in log
    assert str(late.event_id) not in dispatched
    assert [e for e in log if e != "late_delivered"] == [
        "stop",
        "store_closed",
        "stop_done",
    ]


@pytest.mark.parametrize("signalled", ["after_startup", "at_a_checkpoint"])
def test_cancelling_start_leaves_the_signal_s_stop_to_finish(
    minimal_config: Path, monkeypatch: pytest.MonkeyPatch, signalled: str
) -> None:
    """A cancellation of `start()` is not passed on to the stop it waits for;
    the stop still finishes while the loop runs."""
    from ori.state.store import StateStore

    runtime = OriRuntime(config_path=str(minimal_config))
    log = _shutdown_log(runtime, monkeypatch)
    logged_close = StateStore.close
    if signalled == "at_a_checkpoint":
        real_stage = runtime._stage_health_and_reconciliation

        async def stage(context: Any) -> None:
            await real_stage(context)
            runtime._request_stop()

        monkeypatch.setattr(runtime, "_stage_health_and_reconciliation", stage)

    async def main() -> None:
        closing, release = asyncio.Event(), asyncio.Event()

        async def held_close(self: StateStore) -> None:
            closing.set()
            await release.wait()
            await logged_close(self)

        monkeypatch.setattr(StateStore, "close", held_close)
        start = asyncio.ensure_future(runtime.start())
        if signalled == "after_startup":
            await wait_until(
                lambda: runtime._startup_complete or start.done(), what="startup"
            )
            runtime._request_stop()
        await asyncio.wait_for(closing.wait(), DEADLINE_S)
        start.cancel()
        await asyncio.sleep(0)
        release.set()
        assert runtime._stop_task is not None
        await settle({start, runtime._stop_task}, what="start and the stop")
        assert start.cancelled()

    asyncio.run(main())
    assert log == ["stop", "store_closed", "stop_done"]


@pytest.fixture
def minimal_config(tmp_path: Path) -> Path:
    """Write a minimal valid ori.yaml that uses only the psutil adapter."""
    skill_dir = tmp_path / "skills" / "test-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "skill.yaml").write_text(
        textwrap.dedent("""\
            name: test-skill
            version: 0.1.0
            author: test
            sensors_required:
              - type: cpu_percent
            triggers:
              - name: high_cpu
                condition: "value > 90"
                action_tier: A
                cooldown_seconds: 0
                escalate_to: local_slm
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                high_cpu: [alert_whatsapp]
        """),
        encoding="utf-8",
    )

    cfg = tmp_path / "ori.yaml"
    cfg.write_text(
        textwrap.dedent(f"""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab

            sensors:
              - id: cpu-sensor
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 100

            skills:
              - name: test-skill
                version: "0.1.0"

            reasoning:
              default_tier: local
              local_model: ""
              model_path: ""

            gateway:
              enabled: false
              broker_url: ""

            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
              relay:
                enabled: false

            skills_dir: {str(tmp_path / "skills")}
        """),
        encoding="utf-8",
    )
    return cfg


@pytest.mark.asyncio
async def test_the_runtime_opens_the_store_beside_its_config(tmp_path, monkeypatch):
    """The runtime and the commissioning bridge must open the same store.

    A relative path is what every generated configuration declares, so a
    runtime resolving it against its working directory would build its durable
    state somewhere the ceremony commands do not read.
    """
    _patch_external(monkeypatch)
    home = tmp_path / "data"
    (home / "skills").mkdir(parents=True)
    (home / "ori.yaml").write_text(
        textwrap.dedent(f"""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors:
              - id: cpu-sensor
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 100
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
              relay:
                enabled: false
            skills_dir: {str(home / "skills")}
        """),
        encoding="utf-8",
    )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    runtime = OriRuntime(config_path=str(home / "ori.yaml"))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: (home / "ori_state.db").exists() or start_task.done(),
            what="the store beside the configuration, or startup to end",
        )
        assert (home / "ori_state.db").exists(), (
            "the runtime never opened a store beside its configuration: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
        assert not (elsewhere / "ori_state.db").exists()
    finally:
        await _stop_and_join(runtime, start_task)


def _config_naming_skills(home: Path, skills_block: str) -> Path:
    """An installed layout: the deployment's skills directory is empty."""
    (home / "skills").mkdir(parents=True)
    path = home / "ori.yaml"
    path.write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors:
              - id: cpu-sensor
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 100
            skills:
            {skills}
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
              relay:
                enabled: false
        """).format(skills=skills_block),
        encoding="utf-8",
    )
    return path


@pytest.mark.asyncio
async def test_a_listed_packaged_skill_loads_without_skills_dir(tmp_path, monkeypatch):
    """Installed, the packaged skills are not beside ori.yaml; naming one loads it."""
    _patch_external(monkeypatch)
    path = _config_naming_skills(tmp_path / "data", "  - name: pc-system-health")
    runtime = OriRuntime(config_path=str(path))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: bool(runtime._loaded_skills) or start_task.done(),
            what="the listed skill to load, or startup to end",
        )
        assert [skill.name for skill in runtime._loaded_skills] == [
            "pc-system-health"
        ], f"{start_task.exception() if start_task.done() else ''}"
        assert runtime._loaded_skills[0].first_party
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_listed_packaged_skill_that_does_not_load_refuses_the_start(
    tmp_path, monkeypatch
):
    _patch_external(monkeypatch)
    original = SkillLoader.load_one

    def refuse_one(self, skill_dir, **kwargs):
        if Path(skill_dir).name == "pc-system-health":
            raise SkillValidationError("broken in the package")
        return original(self, skill_dir, **kwargs)

    monkeypatch.setattr(SkillLoader, "load_one", refuse_one)
    path = _config_naming_skills(tmp_path / "data", "  - name: pc-system-health")
    runtime = OriRuntime(config_path=str(path))
    start_task = asyncio.create_task(runtime.start())
    try:
        await settle({start_task}, what="startup to refuse")
        with pytest.raises(SkillSelectionError, match="'pc-system-health' ships"):
            start_task.result()
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_reload_that_cannot_resolve_keeps_the_running_skills(
    tmp_path, monkeypatch
):
    _patch_external(monkeypatch)
    path = _config_naming_skills(tmp_path / "data", "  - name: pc-system-health")
    runtime = OriRuntime(config_path=str(path))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: bool(runtime._loaded_skills) or start_task.done(),
            what="the listed skill to load, or startup to end",
        )
        running = list(runtime._skill_subscriptions)
        assert running
        runtime._skill_selection = (("no-such-skill", ""),)
        assert await runtime.reload_skills() is False
        assert runtime._skill_subscriptions == running
        assert [skill.name for skill in runtime._loaded_skills] == ["pc-system-health"]
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
@pytest.mark.parametrize("swap_point", RACE_POINTS)
async def test_a_reload_raced_out_of_a_packaged_skill_keeps_the_running_graph(
    tmp_path, monkeypatch, swap_point
):
    """A packaged directory swapped mid-reload is refused, never degraded."""
    _patch_external(monkeypatch)
    shipped = Path(__file__).resolve().parents[1] / "skills"
    root = tmp_path / "packaged"
    for name in ("energy-anomaly-detector", "pc-system-health"):
        shutil.copytree(shipped / name, root / name)
    external = tmp_path / "external" / "energy-anomaly-detector"
    shutil.copytree(shipped / "energy-anomaly-detector", external)
    patch_skill_loader(
        monkeypatch, "first_party_skill_roots", lambda: (root.resolve(),)
    )
    path = _config_naming_skills(
        tmp_path / "data",
        "  - name: energy-anomaly-detector\n  - name: pc-system-health",
    )
    runtime = OriRuntime(config_path=str(path))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: len(runtime._loaded_skills) == 2 or start_task.done(),
            what="both packaged skills to load, or startup to end",
        )
        running = list(runtime._skill_subscriptions)

        def swap() -> None:
            target = root / "energy-anomaly-detector"
            if not target.is_symlink():
                shutil.rmtree(target)
                target.symlink_to(external, target_is_directory=True)

        _swap_at(monkeypatch, swap_point, swap)
        assert await runtime.reload_skills() is False
        assert runtime._skill_subscriptions == running
        assert {skill.name for skill in runtime._loaded_skills} == {
            "energy-anomaly-detector",
            "pc-system-health",
        }
        assert any(
            trigger.action_tier == "D"
            for skill in runtime._loaded_skills
            for trigger in skill.triggers
        )
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_listed_skill_that_does_not_exist_refuses_the_start(
    tmp_path, monkeypatch
):
    """A missing skill can be missing Tier D coverage; it is never a quiet start."""
    _patch_external(monkeypatch)
    path = _config_naming_skills(tmp_path / "data", "  - name: no-such-skill")
    runtime = OriRuntime(config_path=str(path))
    start_task = asyncio.create_task(runtime.start())
    try:
        await settle({start_task}, what="startup to refuse")
        with pytest.raises(SkillSelectionError, match="'no-such-skill'"):
            start_task.result()
        assert runtime._loaded_skills == []
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_relative_skills_dir_survives_a_runtime_working_directory(
    tmp_path, monkeypatch
):
    """Skills that vanish take their triggers with them.

    The unit points the working directory at a runtime directory systemd
    empties on every stop, so a relative skills_dir resolved there would find
    nothing and report a healthy runtime with no coverage.
    """
    _patch_external(monkeypatch)
    home = tmp_path / "data"
    skill_dir = home / "skills" / "test-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "skill.yaml").write_text(
        textwrap.dedent("""\
            name: test-skill
            version: 0.1.0
            author: test
            sensors_required:
              - type: cpu_percent
            triggers:
              - name: high_cpu
                condition: "value > 90"
                action_tier: A
                cooldown_seconds: 0
                escalate_to: rule
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                high_cpu: [alert_whatsapp]
        """),
        encoding="utf-8",
    )
    (home / "ori.yaml").write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors:
              - id: cpu-sensor
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 100
            skills:
              - name: test-skill
                version: "0.1.0"
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
              relay:
                enabled: false
            skills_dir: skills
        """),
        encoding="utf-8",
    )
    elsewhere = tmp_path / "runtime-dir"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    runtime = OriRuntime(config_path=str(home / "ori.yaml"))
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: runtime._skills_dir is not None or start_task.done(),
            what="a resolved skills directory, or startup to end",
        )
        # The directory the loader was handed, taken from the running runtime
        # rather than from the parsed configuration, because the seam that
        # broke is between the two.
        skills_dir = runtime._skills_dir
        assert skills_dir is not None, (
            "the runtime never resolved a skills directory: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
        assert skills_dir == str(home / "skills")
        assert Path(skills_dir).is_dir()
        assert (Path(skills_dir) / "test-skill" / "skill.yaml").is_file()
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_startup_refuses_a_dotenv_loaded_before_a_hardened_document(
    tmp_path, monkeypatch
):
    """The autoload decides before the document that settles it can be read.

    A document can declare development, be replaced, and load as hardened; or
    it can declare a posture that only expansion resolves. Either way the trust
    was widened before the answer existed, so startup confirms it afterwards
    rather than assuming the earlier answer held.
    """
    _patch_external(monkeypatch)
    home = tmp_path / "data"
    home.mkdir()
    (home / "ori.yaml").write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
        """),
        encoding="utf-8",
    )
    patch_runtime(monkeypatch, "requires_production_posture", lambda **_kwargs: True)

    runtime = OriRuntime(
        config_path=str(home / "ori.yaml"), dotenv_variables=frozenset()
    )
    start_task = asyncio.create_task(runtime.start())
    try:
        # Bounded: a startup that does not refuse runs its loop forever, and an
        # unbounded await would hang rather than report the missing refusal.
        with pytest.raises(ConfigValidationError, match="ORI_AUTOLOAD_DOTENV"):
            await asyncio.wait_for(start_task, timeout=10.0)
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("current", "previous", "refused"),
    [
        ("short-secret", "", "gateway.auth.shared_secret_env"),
        (_LONG_SECRET, "short-previous", "gateway.auth.previous_shared_secret_env"),
    ],
)
async def test_startup_refuses_an_unusable_export_secret(
    tmp_path, monkeypatch, current, previous, refused
):
    """Export encryption's secret floor refuses the start itself, in development
    too, not only the export responder that the services stage would skip."""
    _patch_external(monkeypatch)
    monkeypatch.setenv("GATEWAY_SHARED_SECRET", current)
    monkeypatch.setenv("GATEWAY_PREVIOUS_SECRET", previous)
    home = tmp_path / "data"
    home.mkdir()
    (home / "ori.yaml").write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
              auth:
                enabled: true
                shared_secret_env: GATEWAY_SHARED_SECRET
                previous_shared_secret_env: GATEWAY_PREVIOUS_SECRET
              encryption:
                enabled: true
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
        """),
        encoding="utf-8",
    )

    runtime = OriRuntime(
        config_path=str(home / "ori.yaml"), dotenv_variables=frozenset()
    )
    start_task = asyncio.create_task(runtime.start())
    try:
        with pytest.raises(ConfigValidationError, match=refused):
            await asyncio.wait_for(start_task, timeout=10.0)
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_startup_accepts_a_dotenv_under_a_document_that_stays_development(
    tmp_path, monkeypatch
):
    """The confirmation must not refuse the deployments the toggle is for."""
    _patch_external(monkeypatch)
    home = tmp_path / "data"
    home.mkdir()
    (home / "ori.yaml").write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
        """),
        encoding="utf-8",
    )
    runtime = OriRuntime(
        config_path=str(home / "ori.yaml"), dotenv_variables=frozenset()
    )
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: runtime._config is not None or start_task.done(),
            what="a loaded configuration, or startup to end",
        )
        assert runtime._config is not None, (
            "startup refused a development document: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_a_hardened_document_without_a_dotenv_still_starts(tmp_path, monkeypatch):
    """The confirmation is about the .env, not about being hardened.

    Refusing every hardened startup would make the check a posture gate, which
    is not what it is for.
    """
    _patch_external(monkeypatch)
    home = tmp_path / "data"
    home.mkdir()
    (home / "ori.yaml").write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: Test Lab
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
        """),
        encoding="utf-8",
    )
    patch_runtime(monkeypatch, "requires_production_posture", lambda **_kwargs: True)

    runtime = OriRuntime(config_path=str(home / "ori.yaml"), dotenv_variables=None)
    start_task = asyncio.create_task(runtime.start())
    try:
        await wait_until(
            lambda: runtime._config is not None or start_task.done(),
            what="a loaded configuration, or startup to end",
        )
        assert runtime._config is not None, (
            "startup refused a hardened document that loaded no .env: "
            f"{start_task.exception() if start_task.done() else ''}"
        )
    finally:
        await _stop_and_join(runtime, start_task)


@pytest.mark.asyncio
async def test_startup_reads_the_documents_placeholders_and_escapes_its_banner(
    tmp_path, monkeypatch, caplog
):
    """Two things startup owes the report, neither provable from a snapshot.

    The placeholder scan is what tells the config-authority report whether a
    loaded `.env` decided anything, so a startup that never populates it makes
    every such report conservative for the wrong reason. And the banner prints
    three configuration-supplied names, each of which reaches an operator's
    terminal through whatever `${VAR}` expanded into it.
    """
    _patch_external(monkeypatch)
    monkeypatch.setenv("ORI_BANNER_SITE", "Ikeja\x1b[2K")
    home = tmp_path / "data"
    home.mkdir()
    (home / "ori.yaml").write_text(
        textwrap.dedent("""\
            device:
              id: test-device-01
              name: Test Device
              location: "${ORI_BANNER_SITE}"
            sensors: []
            skills: []
            reasoning:
              default_tier: rule
            gateway:
              enabled: false
              broker_url: ""
            actions:
              primary_alert_channel: sms
              whatsapp:
                enabled: false
              sms:
                enabled: false
        """),
        encoding="utf-8",
    )

    runtime = OriRuntime(config_path=str(home / "ori.yaml"))
    with caplog.at_level("INFO"):
        start_task = asyncio.create_task(runtime.start())
        try:
            await wait_until(
                lambda: runtime._config is not None or start_task.done(),
                what="a loaded configuration, or startup to end",
            )
            assert runtime._config is not None
        finally:
            await _stop_and_join(runtime, start_task)

    assert runtime._config_env_placeholders == frozenset({"ORI_BANNER_SITE"})
    banner = [
        record.getMessage()
        for record in caplog.records
        if "config loaded" in record.getMessage()
    ]
    assert banner, "startup did not log the banner this test is about"
    assert "\x1b" not in banner[0]
    assert "\\x1b[2K" in banner[0]


def test_main_carries_the_autoload_result_into_the_runtime(monkeypatch):
    """The confirmation is only reachable if the entry point wires it through.

    A default of False on the constructor means a caller that forgets it gets
    a runtime that never confirms, and nothing else would say so.
    """
    from ori import runtime as runtime_module

    captured: dict[str, object] = {}

    class _Runtime:
        def __init__(
            self,
            config_path: str,
            *,
            dotenv_variables: frozenset[str] | None = None,
        ) -> None:
            captured["config_path"] = config_path
            captured["dotenv_variables"] = dotenv_variables

        async def start(self) -> None:
            return None

    patch_runtime(monkeypatch, "OriRuntime", _Runtime)
    patch_runtime(
        monkeypatch, "_maybe_autoload_dotenv", lambda _path: frozenset({"SEEN"})
    )
    monkeypatch.setattr(sys, "argv", ["ori-runtime", "--config", "/tmp/ori.yaml"])

    runtime_module.main()

    assert captured == {
        "config_path": "/tmp/ori.yaml",
        "dotenv_variables": frozenset({"SEEN"}),
    }


def _patch_external(monkeypatch):
    """Patch all external I/O so tests run without hardware or credentials."""
    monkeypatch.setattr(
        "ori.actions.whatsapp.TwilioProvider.send_template",
        AsyncMock(
            return_value=AlertSendReceipt.accepted_without_provider_receipt(
                channel="whatsapp"
            )
        ),
    )
    monkeypatch.setattr(
        "ori.actions.sms.SMSAction.submit",
        AsyncMock(
            return_value=AlertSendReceipt.accepted_without_provider_receipt(
                channel="sms"
            )
        ),
    )


def _treat_scratch_skills_as_packaged(monkeypatch):
    """Let skills written to a scratch directory load as first-party.

    Skills are trusted because they ship inside the package; anything else
    must carry a verified signature. Tests that exercise runtime wiring write
    their skills to ``tmp_path``, so they say explicitly that the scratch
    directory stands in for the packaged one rather than relying on unsigned
    content loading by default.
    """
    monkeypatch.setattr(
        "ori.skills.loader.SkillLoader._is_core_bundled_skill",
        lambda self, skill_dir: True,
    )


# ── Tests ─────────────────────────────────────────────────────────────────────


def _store_mock() -> AsyncMock:
    """A store double whose history admission is synchronous, like the store's."""
    store = AsyncMock()
    store.admit_history = MagicMock(return_value=True)
    return store


class TestRequiredRuntimeCapabilities:
    def test_development_keeps_optional_degradation(self, monkeypatch, tmp_path):
        config = _capability_config(
            profile="development",
            relay={"gpio_pin": 26},
            coap={"enabled": True},
            sensors=[SimpleNamespace(protocol="coap")],
            default_tier="local",
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)
        patch_runtime(monkeypatch, "coap_backend_available", lambda: False)
        patch_runtime(monkeypatch, "local_llm_backend_available", lambda: False)

        _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    @pytest.mark.parametrize("profile", ["staging", "production"])
    def test_hardened_gpio_relay_requires_gpiozero(
        self, profile, monkeypatch, tmp_path
    ):
        config = _capability_config(
            profile=profile,
            relay={"enabled": False, "gpio_pin": 26},
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)

        with pytest.raises(ConfigValidationError, match="gpiozero.*relay control"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_status_signaling_requires_gpiozero(self, monkeypatch, tmp_path):
        config = _capability_config(status_signaling={"enabled": True})
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)

        with pytest.raises(ConfigValidationError, match="gpiozero.*status signaling"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    @pytest.mark.parametrize("profile", ["staging", "production"])
    def test_hardened_external_watchdog_requires_gpiozero(
        self, profile, monkeypatch, tmp_path
    ):
        config = _capability_config(
            profile=profile, external_watchdog={"enabled": True, "gpio_pin": 17}
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)

        with pytest.raises(
            ConfigValidationError, match="gpiozero.*the external watchdog"
        ):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_start_names_every_gpio_requester(self, monkeypatch, tmp_path):
        config = _capability_config(
            relay={"gpio_pin": 26},
            status_signaling={"enabled": True},
            external_watchdog={"enabled": True},
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)

        with pytest.raises(
            ConfigValidationError,
            match="relay control, status signaling and the external watchdog are configured",
        ):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    @pytest.mark.parametrize(
        ("deployment_type", "watchdog"),
        [("pi", {"enabled": False}), ("phone", {"enabled": True})],
        ids=["disabled", "phone"],
    )
    def test_an_unrequested_external_watchdog_needs_no_gpio(
        self, deployment_type, watchdog, monkeypatch, tmp_path
    ):
        config = _capability_config(
            deployment_type=deployment_type, external_watchdog=watchdog
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)

        _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    @pytest.mark.parametrize("profile", ["staging", "production"])
    def test_hardened_gpio_refuses_an_unarbitrated_backend(
        self, profile, monkeypatch, tmp_path
    ):
        """gpiozero present and pins moving is not the same as pins owned.

        The fallback drives /dev/gpiomem directly and claims no line, so the
        kernel refuses no second writer. Measured on a Pi 4: a claimed line
        reports `consumer="lg"` and an unclaimed one still reads as an input
        while it is being held high.

        The import check cannot see the difference -- it passes either way --
        which is what made this reachable.
        """
        config = _capability_config(
            profile=profile,
            relay={"enabled": True, "gpio_pin": 26},
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: True)
        patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: False)
        patch_runtime(monkeypatch, "resolved_pin_factory_name", lambda: "NativeFactory")

        with pytest.raises(ConfigValidationError, match="NativeFactory"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_external_watchdog_refuses_an_unarbitrated_backend(
        self, monkeypatch, tmp_path
    ):
        config = _capability_config(external_watchdog={"enabled": True})
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: True)
        patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: False)
        patch_runtime(monkeypatch, "resolved_pin_factory_name", lambda: "NativeFactory")

        with pytest.raises(
            ConfigValidationError,
            match="the external watchdog is configured but .*NativeFactory",
        ):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_gpio_accepts_an_arbitrated_backend(self, monkeypatch, tmp_path):
        config = _capability_config(
            profile="production",
            relay={"enabled": True, "gpio_pin": 26},
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: True)
        patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: True)

        _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_a_missing_dependency_is_reported_as_such_not_as_a_bad_factory(
        self, monkeypatch, tmp_path
    ):
        """The two failures need different fixes, so they must read differently.

        One means install a package; the other means the package is installed
        and the platform cannot back it.
        """
        config = _capability_config(
            profile="production",
            relay={"enabled": True, "gpio_pin": 26},
        )
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)
        patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: False)

        with pytest.raises(ConfigValidationError, match="gpiozero is unavailable"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_unwired_relay_without_gpio_pin_needs_no_gpiozero(
        self, monkeypatch, tmp_path
    ):
        config = _capability_config(relay={"enabled": False})
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: False)

        _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_coap_action_requires_aiocoap(self, monkeypatch, tmp_path):
        config = _capability_config(coap={"enabled": True})
        patch_runtime(monkeypatch, "coap_backend_available", lambda: False)

        with pytest.raises(ConfigValidationError, match="aiocoap.*CoAP action"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_local_reasoning_requires_backend(self, monkeypatch, tmp_path):
        model = tmp_path / "model.gguf"
        model.write_bytes(b"model")
        config = _capability_config(
            default_tier="local",
            local_model=str(model),
        )
        patch_runtime(monkeypatch, "local_llm_backend_available", lambda: False)

        with pytest.raises(ConfigValidationError, match="llama-cpp-python"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_hardened_local_reasoning_requires_model(self, monkeypatch, tmp_path):
        config = _capability_config(default_tier="local")
        patch_runtime(monkeypatch, "local_llm_backend_available", lambda: True)

        with pytest.raises(ConfigValidationError, match="GGUF model"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    @pytest.mark.parametrize(
        ("local_model", "model_path"),
        [
            ("", ""),
            ("leftover-template-model", ""),
            ("", "/leftover/template/models"),
            ("leftover-template-model", "/leftover/template/models"),
        ],
    )
    def test_hardened_rule_only_does_not_require_llama(
        self, local_model, model_path, monkeypatch, tmp_path
    ):
        config = _capability_config(
            default_tier="rule",
            local_model=local_model,
            model_path=model_path,
        )
        patch_runtime(monkeypatch, "local_llm_backend_available", lambda: False)

        _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    def test_explicit_enforcement_hardens_development(self, monkeypatch, tmp_path):
        config = _capability_config(
            profile="development",
            enforce=True,
            coap={"enabled": True},
        )
        patch_runtime(monkeypatch, "coap_backend_available", lambda: False)

        with pytest.raises(ConfigValidationError, match="aiocoap"):
            _validate_required_runtime_capabilities(config, str(tmp_path / "ori.yaml"))

    async def test_startup_refuses_before_state_store_open(self, monkeypatch, tmp_path):
        config = _capability_config(coap={"enabled": True})
        presented = tmp_path / "ori.yaml"
        presented.write_text("device: {id: test-device}\n", encoding="utf-8")
        runtime = OriRuntime(config_path=str(presented))
        opened = AsyncMock(side_effect=AssertionError("state store must not open"))
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        patch_runtime(monkeypatch, "coap_backend_available", lambda: False)
        monkeypatch.setattr("ori.state.store.StateStore.open", opened)

        with pytest.raises(ConfigValidationError, match="aiocoap"):
            await runtime.start()

        opened.assert_not_awaited()

    async def test_hardened_relay_initialization_failure_aborts_startup(
        self, minimal_config, monkeypatch
    ):
        _patch_external(monkeypatch)
        config = Config.load(str(minimal_config))
        config.device.deployment_profile = "production"
        config.reasoning.default_tier = "rule"
        config.reasoning.local_model = ""
        config.reasoning.model_path = ""
        config.actions.relay = {"enabled": True, "gpio_pin": 26}
        # A hardened relay must be commissioned before it is driven, so the
        # binding is in place and the refusal under test is the backend's.
        commission_relay(
            minimal_config,
            monkeypatch,
            device_id="test-device-01",
            sensor_id="cpu-sensor",
            proof_method="actuate_and_observe",
        )
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        patch_runtime(monkeypatch, "gpio_backend_importable", lambda: True)
        # The posture check now also asks which factory resolved, so reaching
        # relay initialisation means claiming an arbitrated backend as well.
        patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: True)
        connect = AsyncMock(side_effect=RuntimeError("GPIO chip unavailable"))
        monkeypatch.setattr("ori.actions.relay.RelayAction.connect", connect)
        runtime = OriRuntime(config_path=str(minimal_config))

        try:
            with pytest.raises(
                ConfigValidationError,
                match="requires configured GPIO relay control to initialise",
            ):
                await runtime.start()
        finally:
            await runtime.stop()

        connect.assert_awaited_once_with(
            gpio_pin=26, active_high=False, tolerate_missing_backend=False
        )


class TestLocalSLMWiring:
    def test_resolve_local_model_from_directory_and_basename(self, tmp_path: Path):
        model_dir = tmp_path / "models"
        model_dir.mkdir()
        model_file = model_dir / "qwen2.5-0.5b-instruct-q4_k_m.gguf"
        model_file.write_bytes(b"fake")

        cfg_path = tmp_path / "ori.yaml"
        cfg_path.write_text("device: {}\n", encoding="utf-8")

        resolved = _resolve_local_model_file(
            local_model="qwen2.5-0.5b-instruct-q4_k_m",
            model_path=str(model_dir),
            config_path=str(cfg_path),
        )
        assert resolved == str(model_file.resolve())

    def test_resolve_local_model_from_absolute_file(self, tmp_path: Path):
        model_file = tmp_path / "model.gguf"
        model_file.write_bytes(b"fake")

        cfg_path = tmp_path / "ori.yaml"
        cfg_path.write_text("device: {}\n", encoding="utf-8")

        resolved = _resolve_local_model_file(
            local_model=str(model_file),
            model_path="",
            config_path=str(cfg_path),
        )
        assert resolved == str(model_file.resolve())

    def test_build_local_llm_returns_none_when_model_missing(self, tmp_path: Path):
        cfg_path = tmp_path / "ori.yaml"
        cfg_path.write_text("device: {}\n", encoding="utf-8")
        reasoning_cfg: Any = SimpleNamespace(
            local_model="missing-model",
            model_path=str(tmp_path / "models"),
            local_context_window=2048,
        )

        llm = _build_local_llm(reasoning_cfg, str(cfg_path))
        assert llm is None

    def test_build_local_llm_constructs_with_resolved_model(
        self, tmp_path, monkeypatch
    ):
        model_dir = tmp_path / "models"
        model_dir.mkdir()
        model_file = model_dir / "qwen2.5-0.5b-instruct-q4_k_m.gguf"
        model_file.write_bytes(b"fake")

        cfg_path = tmp_path / "ori.yaml"
        cfg_path.write_text("device: {}\n", encoding="utf-8")
        reasoning_cfg: Any = SimpleNamespace(
            local_model="qwen2.5-0.5b-instruct-q4_k_m",
            model_path=str(model_dir),
            local_context_window=4096,
        )

        calls = {}

        class _FakeLocalLLM:
            def __init__(self, model_path: str, context_window: int = 2048) -> None:
                calls["model_path"] = model_path
                calls["context_window"] = context_window

            @property
            def is_available(self) -> bool:
                return True

        patch_runtime(monkeypatch, "LocalLLM", _FakeLocalLLM)

        llm = _build_local_llm(reasoning_cfg, str(cfg_path))
        assert isinstance(llm, _FakeLocalLLM)
        assert calls["model_path"] == str(model_file.resolve())
        assert calls["context_window"] == 4096

    async def test_runtime_passes_built_local_llm_to_elevator(
        self, minimal_config, monkeypatch
    ):
        _patch_external(monkeypatch)
        sentinel = object()
        captured = {}

        from ori.reasoning.elevator import IntelligenceElevator as _RealElevator

        patch_runtime(monkeypatch, "build_local_llm", lambda *_, **_kwargs: sentinel)

        def _elevator_factory(
            local_llm=None, gateway_reasoner=None, config=None, **_kw
        ):
            captured["local_llm"] = local_llm
            captured["gateway_reasoner"] = gateway_reasoner
            return _RealElevator(local_llm=local_llm, config=config)

        patch_runtime(monkeypatch, "IntelligenceElevator", _elevator_factory)

        runtime = OriRuntime(config_path=str(minimal_config))

        await run_runtime_until(
            runtime,
            lambda: "local_llm" in captured,
            description="building the elevator",
        )
        assert captured["local_llm"] is sentinel
        assert captured["gateway_reasoner"] is None

    def test_build_gateway_reasoner_returns_none_when_gateway_disabled(self):
        cfg: Any = SimpleNamespace(
            gateway=SimpleNamespace(enabled=False, broker_url="", reasoning={}),
            device=SimpleNamespace(id="test-device-01"),
        )

        assert _build_gateway_reasoner(cfg) is None

    def test_build_gateway_reasoner_constructs_when_enabled(self, monkeypatch):
        captured = {}

        class _FakeGatewayReasoner:
            def __init__(
                self,
                *,
                broker_url,
                device_id,
                timeout_ms,
                tls_config=None,
                message_auth=None,
            ):
                captured["broker_url"] = broker_url
                captured["device_id"] = device_id
                captured["timeout_ms"] = timeout_ms
                captured["tls_config"] = tls_config
                captured["message_auth"] = message_auth

        auth = object()
        patch_runtime(monkeypatch, "MqttGatewayReasoner", _FakeGatewayReasoner)
        patch_runtime(monkeypatch, "_build_gateway_message_auth", lambda *_: auth)
        cfg: Any = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=True,
                broker_url="mqtt://broker.local:1884",
                reasoning={"enabled": True, "timeout_ms": 2500},
                tls={},
                auth={"enabled": True},
            ),
            device=SimpleNamespace(id="test-device-01"),
        )

        reasoner = _build_gateway_reasoner(cfg)

        assert isinstance(reasoner, _FakeGatewayReasoner)
        assert captured == {
            "broker_url": "mqtt://broker.local:1884",
            "device_id": "test-device-01",
            "timeout_ms": 2500,
            "tls_config": {},
            "message_auth": auth,
        }

    @pytest.mark.parametrize("auth", [{}, {"enabled": False}, None])
    def test_build_gateway_reasoner_returns_none_without_gateway_auth(
        self, monkeypatch, auth
    ):
        """reasoning-authority/v1: only an authenticated response is a gateway
        answer, so a deployment without gateway auth has no gateway tier."""
        built = []
        patch_runtime(monkeypatch, "MqttGatewayReasoner", lambda **kw: built.append(kw))
        cfg: Any = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=True,
                broker_url="mqtt://broker.local:1884",
                reasoning={"enabled": True},
                tls={},
                auth=auth,
            ),
            device=SimpleNamespace(id="test-device-01"),
        )

        assert _build_gateway_reasoner(cfg) is None
        assert built == []

    def test_build_runtime_node_heartbeat_returns_none_when_gateway_disabled(self):
        cfg: Any = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=False,
                broker_url="",
                node_heartbeat={"enabled": True, "interval_seconds": 30},
            ),
            device=SimpleNamespace(id="test-device-01"),
        )

        assert _build_runtime_node_heartbeat_publisher(cfg, lambda: {}) is None

    def test_build_runtime_node_heartbeat_returns_none_when_disabled(self):
        cfg: Any = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=True,
                broker_url="mqtt://broker.local",
                node_heartbeat={"enabled": False, "interval_seconds": 30},
            ),
            device=SimpleNamespace(id="test-device-01"),
        )

        assert _build_runtime_node_heartbeat_publisher(cfg, lambda: {}) is None

    def test_build_runtime_node_heartbeat_constructs_when_enabled(self, monkeypatch):
        captured = {}

        class _FakePublisher:
            def __init__(
                self,
                *,
                broker_url,
                device_id,
                health_snapshot_provider,
                interval_seconds,
                tls_config=None,
                authenticator=None,
            ):
                captured["broker_url"] = broker_url
                captured["device_id"] = device_id
                captured["health_snapshot_provider"] = health_snapshot_provider
                captured["interval_seconds"] = interval_seconds
                captured["tls_config"] = tls_config
                captured["authenticator"] = authenticator

        patch_runtime(monkeypatch, "MqttRuntimeNodeHeartbeatPublisher", _FakePublisher)

        def provider():
            return {"status": "healthy"}

        cfg: Any = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=True,
                broker_url="mqtt://broker.local:1884",
                node_heartbeat={"enabled": True, "interval_seconds": 15},
                auth={"enabled": False},
                tls={},
            ),
            device=SimpleNamespace(id="test-device-01"),
        )

        publisher = _build_runtime_node_heartbeat_publisher(cfg, provider)

        assert isinstance(publisher, _FakePublisher)
        assert captured == {
            "broker_url": "mqtt://broker.local:1884",
            "device_id": "test-device-01",
            "health_snapshot_provider": provider,
            "interval_seconds": 15.0,
            "tls_config": {},
            "authenticator": None,
        }


class TestDotenvAutoload:
    def test_disabled_does_not_load_dotenv(self, tmp_path: Path, monkeypatch):
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("device: {}\n", encoding="utf-8")
        env_path = tmp_path / ".env"
        env_path.write_text("ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8")

        monkeypatch.delenv("ORI_AUTOLOAD_DOTENV", raising=False)
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))
        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_enabled_loads_config_dir_dotenv(self, tmp_path: Path, monkeypatch):
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("device: {}\n", encoding="utf-8")
        env_path = tmp_path / ".env"
        env_path.write_text("ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8")

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))
        assert os.environ.get("ORI_AUTOLOAD_SMOKE") == "from_dotenv"

    def test_enabled_does_not_override_existing_env(self, tmp_path: Path, monkeypatch):
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("device: {}\n", encoding="utf-8")
        env_path = tmp_path / ".env"
        env_path.write_text("ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8")

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.setenv("ORI_AUTOLOAD_SMOKE", "already_set")

        _maybe_autoload_dotenv(str(cfg))
        assert os.environ.get("ORI_AUTOLOAD_SMOKE") == "already_set"

    def test_a_dotenv_in_the_working_directory_is_ignored(
        self, tmp_path: Path, monkeypatch
    ):
        """The unit works in a runtime directory systemd empties on every stop.

        These values are expanded into the configuration the runtime then
        trusts, so a file found beside the process rather than beside the
        configuration is not this installation's environment.
        """
        home = tmp_path / "data"
        home.mkdir()
        cfg = home / "ori.yaml"
        cfg.write_text("device: {}\n", encoding="utf-8")
        elsewhere = tmp_path / "runtime-dir"
        elsewhere.mkdir()
        (elsewhere / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_the_working_directory\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)
        monkeypatch.chdir(elsewhere)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    @pytest.mark.parametrize(
        "posture",
        [
            "  deployment_profile: production\n",
            "  deployment_profile: staging\n",
        ],
    )
    def test_a_hardened_document_refuses_the_autoload(
        self, posture: str, tmp_path: Path, monkeypatch
    ):
        """A signature covers the document before the values are substituted.

        A file the service can write would otherwise decide what a signed
        `${VAR}` field holds, and the signature would still verify.
        """
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("device:\n" + posture, encoding="utf-8")
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_an_opted_in_development_document_refuses_it_too(
        self, tmp_path: Path, monkeypatch
    ):
        """`enforce_production_posture` is how a development box opts in."""
        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            "device:\n  deployment_profile: development\n"
            "security:\n  enforce_production_posture: true\n",
            encoding="utf-8",
        )
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_a_document_that_is_not_a_mapping_refuses_it(
        self, tmp_path: Path, monkeypatch
    ):
        """It parses, so nothing raises, and it still declares no posture."""
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("- not\n- a mapping\n", encoding="utf-8")
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_a_document_that_cannot_be_read_refuses_it(
        self, tmp_path: Path, monkeypatch
    ):
        """An unreadable answer is not a reason to widen what is trusted."""
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("device: [not, a, mapping\n", encoding="utf-8")
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_an_expanded_posture_field_refuses_the_autoload(
        self, tmp_path: Path, monkeypatch
    ):
        """Read unexpanded, `${ORI_POSTURE}` is neither staging nor production.

        It would answer no to the question it decides, and the `.env` would
        then be what supplies production.
        """
        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            "device:\n  deployment_profile: ${ORI_POSTURE}\n", encoding="utf-8"
        )
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\nORI_POSTURE=production\n",
            encoding="utf-8",
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_an_expanded_enforcement_flag_refuses_the_autoload(
        self, tmp_path: Path, monkeypatch
    ):
        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            "device:\n  deployment_profile: development\n"
            "security:\n  enforce_production_posture: ${ORI_ENFORCE}\n",
            encoding="utf-8",
        )
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        _maybe_autoload_dotenv(str(cfg))

        assert os.environ.get("ORI_AUTOLOAD_SMOKE") is None

    def test_a_development_document_still_loads_it(self, tmp_path: Path, monkeypatch):
        """The refusals must not have made the toggle useless."""
        cfg = tmp_path / "ori.yaml"
        cfg.write_text("device:\n  deployment_profile: development\n", encoding="utf-8")
        (tmp_path / ".env").write_text(
            "ORI_AUTOLOAD_SMOKE=from_dotenv\n", encoding="utf-8"
        )

        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        monkeypatch.delenv("ORI_AUTOLOAD_SMOKE", raising=False)

        # What it returns is what the file introduced, not that it existed:
        # `override=False` decides nothing the environment already carried.
        assert _maybe_autoload_dotenv(str(cfg)) == frozenset({"ORI_AUTOLOAD_SMOKE"})
        assert os.environ.get("ORI_AUTOLOAD_SMOKE") == "from_dotenv"
        # The return value is what startup confirms against the posture the
        # document turns out to declare; nothing is left in the environment.
        assert "_ORI_DOTENV_AUTOLOADED" not in os.environ


class TestAdapterProtocol:
    async def test_unknown_protocol_raises_config_error(
        self, tmp_path: Path, monkeypatch
    ):
        """A sensor with an unknown protocol must raise ConfigValidationError
        immediately at startup — never silently substitute a wrong adapter."""
        from ori.config import ConfigValidationError

        skill_dir = tmp_path / "skills" / "s"
        skill_dir.mkdir(parents=True)
        (skill_dir / "skill.yaml").write_text(
            "name: s\nversion: 0.1.0\nauthor: t\ntriggers: []\nactions: {}\n",
            encoding="utf-8",
        )
        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            textwrap.dedent(f"""\
                device:
                  id: dev-01
                  name: Dev
                  location: Lab
                sensors:
                  - id: inv-current
                    type: current
                    protocol: unknown_proto
                    poll_interval_ms: 1000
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
                  whatsapp:
                    enabled: false
                  sms:
                    enabled: false
                  relay:
                    enabled: false
                skills_dir: {str(tmp_path / "skills")}
            """),
            encoding="utf-8",
        )

        runtime = OriRuntime(config_path=str(cfg))

        # No state to wait for: `start()` is expected to raise before it
        # reaches any of it. A start that unexpectedly succeeds never returns,
        # and the bound turns that into a TimeoutError the raises block rejects.
        with pytest.raises(ConfigValidationError, match="unknown_proto"):
            await asyncio.wait_for(runtime.start(), timeout=DEADLINE_S)


class TestLifecycle:
    @pytest.mark.parametrize("stopped_by", ["stop", "second_signal"])
    async def test_no_stage_runs_once_shutdown_has_begun(
        self, minimal_config, monkeypatch, stopped_by
    ):
        """A stop during startup, called directly or by a second signal, ends
        startup: no later stage runs."""
        from ori.startup_stages import STARTUP_STAGES

        _patch_external(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))
        names = [stage.name for stage in STARTUP_STAGES]
        later = names[names.index("skills") + 1 :]
        ran: list[str] = []
        skills = OriRuntime._stage_skills

        async def skills_then_stop(self, context):
            await skills(self, context)
            if stopped_by == "stop":
                await self.stop()
            else:
                self._request_stop()
                self._request_stop()

        def recorder(name):
            async def stage(self, context):
                ran.append(name)

            return stage

        monkeypatch.setattr(OriRuntime, "_stage_skills", skills_then_stop)
        for name in later:
            monkeypatch.setattr(OriRuntime, f"_stage_{name}", recorder(name))

        await asyncio.wait_for(runtime.start(), 15)

        assert ran == []
        assert runtime._shutdown_event.is_set()

    @pytest.mark.parametrize("under_shutdown", [True, False])
    async def test_a_stage_overtaken_by_the_teardown_ends_startup_quietly(
        self, minimal_config, monkeypatch, under_shutdown
    ):
        """A stage a second signal's teardown overtook ends startup without
        raising; the same failure with no stop under way still raises."""
        _patch_external(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))
        skills = OriRuntime._stage_skills

        async def skills_then_fail(self, context):
            await skills(self, context)
            if under_shutdown:
                self._request_stop()
                self._request_stop()
                await asyncio.shield(self._stop_task)
            await self._state_store._run_read(lambda conn: 1)
            raise RuntimeError("a stage failed")

        monkeypatch.setattr(OriRuntime, "_stage_skills", skills_then_fail)
        if under_shutdown:
            await asyncio.wait_for(runtime.start(), 15)
            assert runtime._shutdown_event.is_set()
        else:
            with pytest.raises(RuntimeError, match="a stage failed"):
                await asyncio.wait_for(runtime.start(), 15)
            await runtime.stop()

    async def test_runtime_starts_and_stops_cleanly(self, minimal_config, monkeypatch):
        """OriRuntime starts, stop() fires after 0.1 s, no error, all tasks cancelled."""
        _patch_external(monkeypatch)

        runtime = OriRuntime(config_path=str(minimal_config))

        await run_runtime_full_startup(runtime)
        # If we reach here, start() returned cleanly after stop()

    async def test_stop_is_idempotent(self, minimal_config, monkeypatch):
        """Calling stop() twice must not raise."""
        _patch_external(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))

        await run_runtime_full_startup(runtime)
        # Second call, after startup has finished and the first stop returned.
        await runtime.stop()  # must be a no-op

    async def test_start_does_not_duplicate_rotating_file_handler(
        self, minimal_config, monkeypatch
    ):
        """Restarting in-process should keep a single RotatingFileHandler per file."""
        from logging.handlers import RotatingFileHandler

        _patch_external(monkeypatch)
        cfg_path = Path(minimal_config)
        custom_log = cfg_path.parent / "runtime-test.log"
        cfg_path.write_text(
            cfg_path.read_text(encoding="utf-8")
            + textwrap.dedent(
                f"""
                logging:
                  file: "{custom_log}"
                  level: INFO
                """
            ),
            encoding="utf-8",
        )

        runtime1 = OriRuntime(config_path=str(cfg_path))
        runtime2 = OriRuntime(config_path=str(cfg_path))

        def _handler_installed() -> bool:
            return any(
                isinstance(h, RotatingFileHandler)
                and Path(getattr(h, "baseFilename", "")).resolve()
                == custom_log.resolve()
                for h in logging.getLogger().handlers
            )

        async def _run_once(runtime: OriRuntime):
            await run_runtime_until(
                runtime,
                _handler_installed,
                description="installing the rotating file handler",
            )

        await _run_once(runtime1)
        await _run_once(runtime2)

        root = logging.getLogger()
        target = str(custom_log.resolve())
        matches = [
            h
            for h in root.handlers
            if isinstance(h, RotatingFileHandler)
            and Path(getattr(h, "baseFilename", "")).resolve().as_posix()
            == Path(target).as_posix()
        ]
        assert len(matches) == 1

        # Keep global logger state clean for subsequent tests.
        for h in matches:
            root.removeHandler(h)
            h.close()

    async def test_phone_deployment_skips_relay_init(
        self, tmp_path: Path, monkeypatch, caplog
    ):
        _patch_external(monkeypatch)
        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            textwrap.dedent("""\
                device:
                  id: phone-dev-01
                  name: Phone Gateway
                  location: Lagos
                  deployment_type: phone
                sensors:
                  - id: cpu-sensor
                    type: cpu_percent
                    protocol: psutil
                    poll_interval_ms: 200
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
                  whatsapp:
                    enabled: false
                  sms:
                    enabled: false
                  relay:
                    enabled: true
                    gpio_pin: 26
            """),
            encoding="utf-8",
        )
        runtime = OriRuntime(config_path=str(cfg))
        mocked_connect = AsyncMock(
            side_effect=AssertionError("relay should not connect")
        )
        monkeypatch.setattr("ori.actions.relay.RelayAction.connect", mocked_connect)

        with caplog.at_level(logging.WARNING):
            await run_runtime_until(
                runtime,
                lambda: logged(caplog, "deployment_type=phone with relay configured"),
                description="logging that the phone deployment skipped the relay",
            )

        assert mocked_connect.await_count == 0
        assert any(
            "deployment_type=phone with relay configured" in r.message
            for r in caplog.records
        )

    async def test_runtime_registers_close_gas_valve_as_relay_backed_tier_d_action(
        self, minimal_config, monkeypatch
    ):
        _patch_external(monkeypatch)
        cfg_path = Path(minimal_config)
        config_text = cfg_path.read_text(encoding="utf-8")
        relay_disabled = "  relay:\n    enabled: false\n"
        assert relay_disabled in config_text
        cfg_path.write_text(
            config_text.replace(
                relay_disabled,
                "  relay:\n    enabled: true\n    gpio_pin: 26\n",
            ),
            encoding="utf-8",
        )
        # The fixture already declares `database:`; appending a second block
        # relied on YAML keeping the last of two duplicate keys, which the
        # loader now refuses.
        # Commissioned so that isolating the load energises the coil: the test
        # then observes the outcome reaching the relay as `trigger`.
        commission_relay(
            cfg_path,
            monkeypatch,
            device_id="test-device-01",
            sensor_id="cpu-sensor",
            open_outcome="energised",
            terminal_state="closed",
        )
        connect = AsyncMock(return_value=None)
        trigger = AsyncMock(return_value=True)
        monkeypatch.setattr("ori.actions.relay.RelayAction.connect", connect)
        monkeypatch.setattr("ori.actions.relay.RelayAction.trigger", trigger)

        runtime = OriRuntime(config_path=str(cfg_path))

        async def _stop():
            # Wait for the executor this test drives rather than for a fixed
            # interval. Startup retains the commissioned binding through the
            # state store, so a stop that lands first closes the store out from
            # under it and the failure surfaces as an assertion deep inside
            # `retain_commissioned_binding`, nowhere near this test.
            deadline = asyncio.get_running_loop().time() + 15.0
            while (
                runtime._dispatcher is None
                or "close_gas_valve" not in runtime._dispatcher._executors
            ):
                if asyncio.get_running_loop().time() > deadline:
                    raise AssertionError(
                        "the relay executors were not registered in time"
                    )
                await asyncio.sleep(0.02)
            await runtime.stop()

        await asyncio.gather(runtime.start(), _stop())

        assert runtime._dispatcher is not None
        close_gas_valve = runtime._dispatcher._executors["close_gas_valve"]
        trip_relay = runtime._dispatcher._executors["trip_relay"]
        assert close_gas_valve is trip_relay

        await close_gas_valve("close_gas_valve", SimpleNamespace())

        connect.assert_awaited_once_with(
            gpio_pin=26, active_high=False, tolerate_missing_backend=True
        )
        trigger.assert_awaited_once_with(duration_seconds=None)


@pytest.mark.asyncio
async def test_stop_closes_the_adapters_through_the_concurrent_close(
    minimal_config: Path, monkeypatch
):
    """Closed one after another, adapters mid-connect add their waits."""
    _patch_external(monkeypatch)
    _treat_scratch_skills_as_packaged(monkeypatch)
    handed: list[list[Any]] = []
    from ori.sensor_connection import close_adapters as real

    async def spy(adapters):
        handed.append(list(adapters))
        await real(adapters)

    patch_runtime(monkeypatch, "close_adapters", spy)
    runtime = OriRuntime(config_path=str(minimal_config))
    start_task = asyncio.create_task(runtime.start())
    await wait_until(
        lambda: bool(runtime._adapters) or start_task.done(),
        what="an adapter to connect, or startup to end",
    )
    adapters = list(runtime._adapters)
    await _stop_and_join(runtime, start_task)
    assert adapters and handed == [adapters]


class TestStartupLogs:
    async def test_startup_logs_skill_tiers(self, minimal_config, monkeypatch, caplog):
        """After start(), caplog must contain '[skill]' with trigger + tier."""
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))

        with caplog.at_level(logging.INFO):
            await run_runtime_until(
                runtime,
                lambda: logged(caplog, "[skill]"),
                description="logging the loaded skills",
            )

        skill_lines = [r.message for r in caplog.records if "[skill]" in r.message]
        assert any("test-skill" in line for line in skill_lines), (
            f"Expected '[skill] test-skill' in log. Got: {skill_lines}"
        )
        trigger_lines = [r.message for r in caplog.records if "high_cpu" in r.message]
        assert any("Tier A" in line for line in trigger_lines), (
            f"Expected 'Tier A' in trigger log. Got: {trigger_lines}"
        )

    async def test_runtime_logs_event_loop_ready(
        self, minimal_config, monkeypatch, caplog
    ):
        """Log must contain '[runtime] event loop ready' after startup."""
        _patch_external(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))

        with caplog.at_level(logging.INFO):
            await run_runtime_until(
                runtime,
                lambda: logged(caplog, "event loop ready"),
                description="logging that the event loop is ready",
            )

        messages = [r.message for r in caplog.records]
        assert any("event loop ready" in m for m in messages), (
            f"'event loop ready' not found in log. Messages: {messages}"
        )


class TestSkillReload:
    async def test_repeated_reloads_do_not_exhaust_the_subscription_budget(
        self, minimal_config: Path, monkeypatch
    ):
        """Drive the real reload path far past the former exhaustion point.

        The subscription budget counts active handlers. When the counter only
        rose, a runtime replacing the same handlers exhausted it after
        ``budget / cost`` reloads and then failed to register replacements —
        after the previous graph had already been removed. That is the worst
        possible moment to fail, because a partial graph can be missing Tier D
        coverage while the runtime still looks healthy.

        The skill here costs 64 handlers per reload (8 triggers × 8 sensor
        types), so the monotonic counter failed on cycle 16 of the 1,024
        budget. This runs 60 cycles and checks, every cycle, that the handler
        count is stable, that the loader's accounting matches the live bus,
        that the Tier D trigger is still registered, and that no partial graph
        appears.
        """
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)

        sensor_types = ["cpu_percent" if i == 0 else f"sensor_{i}" for i in range(8)]
        sensors_block = "".join(f"  - type: {t}\n" for t in sensor_types)
        # One Tier D trigger, so safety coverage is observable across reloads.
        triggers_block = (
            '  - name: dangerous\n    condition: "value > 999"\n'
            "    action_tier: D\n    bypass_llm: true\n    cooldown_seconds: 0\n"
        )
        triggers_block += "".join(
            f'  - name: t{i}\n    condition: "value > {90 + i}"\n'
            "    action_tier: A\n    cooldown_seconds: 0\n"
            for i in range(7)
        )
        defaults_block = "    dangerous: [alert_whatsapp]\n" + "".join(
            f"    t{i}: [alert_whatsapp]\n" for i in range(7)
        )
        skills_root = Path(minimal_config).parent / "skills"
        heavy = skills_root / "test-skill"
        (heavy / "skill.yaml").write_text(
            "name: test-skill\nversion: 0.1.0\nauthor: test\n"
            f"sensors_required:\n{sensors_block}"
            f"triggers:\n{triggers_block}"
            "actions:\n  available:\n    - name: alert_whatsapp\n      tier: A\n"
            f"  defaults:\n{defaults_block}",
            encoding="utf-8",
        )

        runtime = OriRuntime(config_path=str(minimal_config))
        start_task = asyncio.create_task(runtime.start())
        try:
            await wait_until(
                lambda: (
                    runtime._event_bus is not None
                    and runtime._event_bus.subscriber_count("cpu_percent") >= 1
                ),
                what="the skill's handler on the event bus",
            )

            assert runtime._event_bus is not None
            loader = runtime._skill_loader
            assert loader is not None
            expected = len(runtime._skill_subscriptions)
            assert expected == 64, f"expected 8 x 8 handlers, got {expected}"

            def _tier_d_registered() -> bool:
                return any(
                    trigger.action_tier == "D"
                    for skill in runtime._loaded_skills
                    for trigger in skill.triggers
                )

            assert _tier_d_registered(), "Tier D trigger missing before reloads"

            for cycle in range(60):
                assert await runtime.reload_skills() is True, (
                    f"reload failed on cycle {cycle} — the budget leaked"
                )
                live = len(runtime._skill_subscriptions)
                assert live == expected, (
                    f"cycle {cycle}: handler count drifted to {live}"
                )
                assert loader.active_subscriptions == live, (
                    f"cycle {cycle}: loader accounts {loader.active_subscriptions} "
                    f"handlers but {live} are live"
                )
                assert _tier_d_registered(), f"cycle {cycle}: Tier D coverage lost"
                assert runtime._event_bus.subscriber_count("cpu_percent") == 8, (
                    f"cycle {cycle}: partial graph on the bus"
                )
        finally:
            await runtime.stop()
            await asyncio.wait_for(start_task, timeout=10)

    async def test_reload_refreshes_the_listed_skills_and_loads_no_other(
        self, minimal_config: Path, monkeypatch
    ):
        """A reload re-reads what ``skills:`` named at start, and nothing else.

        The list is read once, with the rest of ori.yaml and its signature; a
        directory dropped in beside the listed ones is not loaded.
        """
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))

        start_task = asyncio.create_task(runtime.start())
        try:
            await wait_until(
                lambda: (
                    runtime._event_bus is not None
                    and runtime._event_bus.subscriber_count("cpu_percent") >= 1
                ),
                what="the skill's handler on the event bus",
            )
            assert runtime._event_bus is not None
            assert runtime._event_bus.subscriber_count("cpu_percent") == 1

            skills_root = Path(minimal_config).parent / "skills"
            skill_dir = skills_root / "second-skill"
            skill_dir.mkdir(parents=True, exist_ok=True)
            (skill_dir / "skill.yaml").write_text(
                textwrap.dedent("""\
                    name: second-skill
                    version: 0.1.0
                    author: test
                    sensors_required:
                      - type: cpu_percent
                    triggers:
                      - name: high_cpu_secondary
                        condition: "value > 95"
                        action_tier: A
                        cooldown_seconds: 0
                        escalate_to: local_slm
                    actions:
                      available:
                        - name: alert_whatsapp
                          tier: A
                      defaults:
                        high_cpu_secondary: [alert_whatsapp]
                """),
                encoding="utf-8",
            )

            assert await runtime.reload_skills() is True
            assert runtime._event_bus.subscriber_count("cpu_percent") == 1
            assert [skill.name for skill in runtime._loaded_skills] == ["test-skill"]

            (skills_root / "test-skill" / "skill.yaml").write_text(
                (skill_dir / "skill.yaml")
                .read_text(encoding="utf-8")
                .replace("name: second-skill", "name: test-skill")
                .replace("high_cpu_secondary", "replaced_trigger"),
                encoding="utf-8",
            )
            assert await runtime.reload_skills() is True
            assert [trigger.name for trigger in runtime._loaded_skills[0].triggers] == [
                "replaced_trigger"
            ]
        finally:
            await runtime.stop()
            await start_task

    async def test_reload_skills_keeps_existing_on_empty_result(
        self, minimal_config: Path, monkeypatch
    ):
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))

        start_task = asyncio.create_task(runtime.start())
        try:
            await wait_until(
                lambda: (
                    runtime._event_bus is not None
                    and runtime._event_bus.subscriber_count("cpu_percent") >= 1
                ),
                what="the skill's handler on the event bus",
            )
            assert runtime._event_bus is not None
            before = runtime._event_bus.subscriber_count("cpu_percent")
            assert before == 1

            runtime._skills_dir = str(Path(minimal_config).parent / "missing-skills")
            ok = await runtime.reload_skills()
            assert ok is False
            assert runtime._event_bus.subscriber_count("cpu_percent") == before
        finally:
            await runtime.stop()
            await start_task


class TestShutdown:
    async def test_shutdown_drains_tier_d_tasks(self, minimal_config, monkeypatch):
        """Runtime must await dispatcher-tracked Tier D tasks before shutdown."""
        _patch_external(monkeypatch)
        runtime: Any = OriRuntime(config_path=str(minimal_config))
        completed: list[bool] = []

        async def _tier_d_work():
            await asyncio.sleep(0.2)
            completed.append(True)

        async def _inject_and_stop():
            # Injected once startup has a dispatcher to replace, rather than
            # after a guessed interval: replacing it earlier races the
            # construction this test depends on.
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while runtime._dispatcher is None:
                if loop.time() > deadline:
                    raise AssertionError("startup never built a dispatcher")
                await asyncio.sleep(0.02)

            tier_d_task = asyncio.create_task(_tier_d_work())

            class _FakeDispatcher:
                def get_inflight_tier_d_tasks(self):
                    return {tier_d_task} if not tier_d_task.done() else set()

            runtime._dispatcher = _FakeDispatcher()
            await runtime.stop()
            # `stop()` drains the task rather than abandoning it, so awaiting
            # it here observes the drain rather than waiting out its duration.
            # Bounded, so a drain that never happens fails as a timeout rather
            # than hanging the suite.
            await asyncio.wait_for(tier_d_task, timeout=5.0)

        await asyncio.gather(runtime.start(), _inject_and_stop())
        assert completed == [True], "Tier D task was abandoned before completion"

    async def test_shutdown_writes_the_record_of_a_completed_trip(
        self, minimal_config, monkeypatch
    ):
        """A trip's record is kept off its path, so stop must wait for it."""
        from ori.network.events import ReasoningResult

        _patch_external(monkeypatch)
        runtime: Any = OriRuntime(config_path=str(minimal_config))
        written: list[str] = []
        release = asyncio.Event()

        class _SlowStore:
            async def log_action_for_event(self, result, **_kwargs):
                await release.wait()
                written.append(result.action_name)
                return len(written)

        async def _inject_and_stop():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while runtime._dispatcher is None:
                if loop.time() > deadline:
                    raise AssertionError("startup never built a dispatcher")
                await asyncio.sleep(0.02)

            dispatcher = ActionDispatcher(state_store=_SlowStore())

            async def _trip(*_args):
                return True

            dispatcher.register_executor("trip_relay", _trip)
            skill = SimpleNamespace(
                name="protector", first_party=True, actions={}, config={}
            )
            reading = SensorReading(
                sensor_id="load-current",
                sensor_type="current_clamp",
                value=5.0,
                unit="ampere",
                timestamp=int(time.time() * 1000),
                quality=1.0,
            )
            context = SkillContext(
                skill=skill,
                event=OriEvent.from_reading(reading, "test-device"),
                state_store=None,
                trigger_name="t",
            )
            outcome = await dispatcher.dispatch(
                action="trip_relay",
                tier="D",
                context=context,
                result=ReasoningResult(
                    text="",
                    tier="rule",
                    reasoning_source="rule",
                    model="m",
                    tokens_used=0,
                    latency_ms=0,
                ),
            )
            assert outcome.executed is True and written == []
            runtime._dispatcher = dispatcher
            loop.call_later(0.2, release.set)
            await runtime.stop()
            assert written == ["trip_relay"], "stop returned before the record"

        await asyncio.gather(runtime.start(), _inject_and_stop())

    async def test_a_lost_action_record_degrades_health(
        self, minimal_config, monkeypatch
    ):
        """A record the store never took is gone from the action log; health says so.

        The health contract defines no row for the record queue, so the loss is
        reported through the aggregate status and the log, not a new field.
        """
        _patch_external(monkeypatch)
        # No skills: the fixture's community skill has no trust anchor and is
        # refused at load, which is itself degraded. The baseline here is a
        # runtime at rest with nothing wrong.
        no_skills = minimal_config.with_name("no-skills.yaml")
        empty_dir = minimal_config.with_name("no-skills")
        empty_dir.mkdir()
        lines = minimal_config.read_text().splitlines(keepends=True)
        kept: list[str] = []
        skipping = False
        for line in lines:
            if line.startswith("skills:"):
                kept.append("skills: []\n")
                skipping = True
                continue
            if skipping and line.strip() and not line.startswith(" "):
                skipping = False
            if skipping:
                continue
            if line.startswith("skills_dir:"):
                line = f"skills_dir: {empty_dir}\n"
            kept.append(line)
        no_skills.write_text("".join(kept))
        runtime: Any = OriRuntime(config_path=str(no_skills))
        observed: dict[str, Any] = {}

        async def _observe_then_stop():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            # The baseline is the runtime at rest, not a startup step caught
            # half-way.
            while runtime._dispatcher is None or not runtime._startup_complete:
                if loop.time() > deadline:
                    raise AssertionError("startup never completed")
                await asyncio.sleep(0.02)
            observed["before"] = await runtime._build_health_snapshot()
            runtime._dispatcher._records.lose("test", report=True, why="test")
            observed["after"] = await runtime._build_health_snapshot()
            # An operator's decision the store never took is critical, not
            # degraded: the decision is what the record exists to keep.
            runtime._dispatcher._note_decision_lost()
            observed["decision"] = await runtime._build_health_snapshot()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())
        assert observed["before"].get("status") != "degraded", json.dumps(
            observed["before"], indent=1, default=str
        )
        assert "record_writes" not in observed["before"]
        assert observed["after"]["status"] == "degraded"
        assert observed["decision"]["status"] == "critical"


class TestTierCProposalsAcrossTheProcess:
    """The runtime settles proposals at start and closes them at a graceful stop."""

    @staticmethod
    async def _seed_proposal(db_path, state: str) -> None:
        from tests.config_record import record_a_previous_start

        record_a_previous_start("test-device-01")
        from ori.reasoning import tier_c_admission as adm
        from ori.state.store import StateStore
        from tests.approvers_seed import admitting, seed_sms_approver

        store = StateStore(str(db_path))
        await store.open()
        try:
            seeded = await seed_sms_approver(store)
            assert (
                await store.create_tier_c_proposal(
                    registry=seeded.registry,
                    proposal_id="P1",
                    device_id="test-device-01",
                    action="trip_relay",
                    target="relay-gpio-26",
                    zone_id="zone-a",
                    outcome="open_protected_circuit",
                    safe_default_action="log_to_dashboard",
                    binding_digest="sha256:" + "b" * 64,
                    authority_json="{}",
                    created_at_ms=1,
                    expires_at_ms=2,
                )
                == "committed"
            )
            if state != adm.PROPOSED:
                assert (
                    await store.admit_tier_c_approval(
                        "P1",
                        binding_digest="sha256:" + "b" * 64,
                        authority_json="{}",
                        reservation_ceiling=64,
                        **admitting(seeded),
                    )
                    == "committed"
                )
        finally:
            await store.close()

    @staticmethod
    async def _state(db_path) -> str:
        from ori.state.store import StateStore

        store = StateStore(str(db_path))
        await store.open()
        try:
            row = await store.get_tier_c_proposal("P1")
            return str(row["decision_state"]) if row else "missing"
        finally:
            await store.close()

    async def test_start_settles_what_a_previous_process_left(
        self, minimal_config, monkeypatch, tmp_path
    ):
        """An open proposal closes; an approval without an outcome is not proven."""
        from ori.reasoning import tier_c_admission as adm

        _patch_external(monkeypatch)
        db_path = tmp_path / "ori_state.db"
        await self._seed_proposal(db_path, adm.APPROVED_PENDING_DISPATCH)
        runtime: Any = OriRuntime(config_path=str(minimal_config))

        async def _observe_then_stop():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while not runtime._startup_complete:
                if loop.time() > deadline:
                    raise AssertionError("startup never completed")
                await asyncio.sleep(0.02)
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())
        assert await self._state(db_path) == adm.DISPATCH_NOT_PROVEN

    async def test_an_open_proposal_closed_at_start_runs_its_alert_safe_default(
        self, minimal_config, monkeypatch, tmp_path
    ):
        """Recovery runs after every executor is registered, so an alert default runs."""
        from ori.reasoning import tier_c_admission as adm
        from ori.state.store import StateStore

        _patch_external(monkeypatch)
        submitted: list[str] = []

        async def _submit(self, alert, to_number):
            submitted.append(str(alert.sms_body))
            return AlertSendReceipt.accepted_without_provider_receipt(channel="sms")

        monkeypatch.setattr("ori.actions.sms.SMSAction.submit", _submit)
        from tests.config_record import record_a_previous_start

        record_a_previous_start("test-device-01")
        db_path = tmp_path / "ori_state.db"
        store = StateStore(str(db_path))
        await store.open()
        try:
            assert (
                await store.create_tier_c_proposal(
                    proposal_id="P1",
                    device_id="test-device-01",
                    action="trip_relay",
                    target="relay-gpio-26",
                    zone_id="zone-a",
                    outcome="open_protected_circuit",
                    safe_default_action="alert_sms",
                    binding_digest="sha256:" + "b" * 64,
                    authority_json="{}",
                    created_at_ms=1,
                    expires_at_ms=2,
                )
                == "committed"
            )
        finally:
            await store.close()
        # The alert reaches the outbox only through a configured channel and
        # an operator to send it to; the fixture has neither.
        import yaml

        raw = yaml.safe_load(minimal_config.read_text(encoding="utf-8"))
        raw["actions"]["sms"] = {
            "enabled": True,
            "transport": "ip",
            "AT_API_KEY": "test-key",
            "AT_USERNAME": "sandbox",
            "to_number": "+2348000000000",
        }
        raw["actions"]["operator_contact"] = "+2348000000000"
        alerting = minimal_config.parent / "ori-alerting.yaml"
        alerting.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        runtime: Any = OriRuntime(config_path=str(alerting))

        async def _observe_then_stop():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while not runtime._startup_complete:
                if loop.time() > deadline:
                    raise AssertionError("startup never completed")
                await asyncio.sleep(0.02)
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())
        store = StateStore(str(db_path))
        await store.open()
        try:
            row = await store.get_tier_c_proposal("P1")
            intents = await store.get_tier_c_safe_default_intents("P1")
        finally:
            await store.close()
        assert row is not None
        assert row["decision_state"] == adm.PROPOSAL_ABORTED_RESTART
        assert [(i["action"], i["outcome"]) for i in intents] == [
            ("alert_sms", "executed")
        ]
        # The provider was handed the notice, and it names the proposal.
        assert any("P1" in body for body in submitted), submitted

    async def test_a_failing_recovery_refuses_tier_c_and_lets_the_start_finish(
        self, minimal_config, monkeypatch, tmp_path
    ):
        """Tier C fails closed on its own; Tier D and the sensor loops still start."""
        from ori.state.store import StateStore

        _patch_external(monkeypatch)

        async def _unreadable(self, *states):
            raise RuntimeError("tier_c_proposals unreadable")

        monkeypatch.setattr(StateStore, "get_tier_c_proposals", _unreadable)
        runtime: Any = OriRuntime(config_path=str(minimal_config))
        seen: dict[str, Any] = {}

        async def _observe_then_stop():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while not runtime._startup_complete:
                if loop.time() > deadline:
                    raise AssertionError("startup never completed")
                await asyncio.sleep(0.02)
            dispatcher = runtime._dispatcher
            seen["failed"] = dispatcher._tier_c_recovery_failed
            seen["degraded"] = dispatcher.action_records_degrade_health()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())
        assert seen["failed"].startswith("RuntimeError")
        assert seen["degraded"] is True

    async def test_a_graceful_stop_closes_an_open_proposal(
        self, minimal_config, monkeypatch, tmp_path
    ):
        from ori.reasoning import tier_c_admission as adm
        from ori.state.store import StateStore

        _patch_external(monkeypatch)
        db_path = tmp_path / "ori_state.db"
        runtime: Any = OriRuntime(config_path=str(minimal_config))

        async def _open_then_stop():
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while not runtime._startup_complete:
                if loop.time() > deadline:
                    raise AssertionError("startup never completed")
                await asyncio.sleep(0.02)
            store = runtime._state_store
            assert isinstance(store, StateStore)
            assert (
                await store.create_tier_c_proposal(
                    proposal_id="P1",
                    device_id="test-device-01",
                    action="trip_relay",
                    target="relay-gpio-26",
                    zone_id="zone-a",
                    outcome="open_protected_circuit",
                    safe_default_action="log_to_dashboard",
                    binding_digest="sha256:" + "b" * 64,
                    authority_json="{}",
                    created_at_ms=1,
                    expires_at_ms=2,
                )
                == "committed"
            )
            await runtime.stop()

        await asyncio.gather(runtime.start(), _open_then_stop())
        store = StateStore(str(db_path))
        await store.open()
        try:
            row = await store.get_tier_c_proposal("P1")
            intents = await store.get_tier_c_safe_default_intents("P1")
        finally:
            await store.close()
        assert row is not None
        assert row["decision_state"] == adm.PROPOSAL_ABORTED_RESTART
        assert row["state_reason"] == "graceful_shutdown"
        assert [i["proposal_id"] for i in intents] == ["P1"]


class TestWatchdog:
    async def test_watchdog_skipped_gracefully_without_device(
        self, minimal_config, monkeypatch, caplog
    ):
        """/dev/watchdog absent → warning logged, runtime continues normally."""
        _patch_external(monkeypatch)
        monkeypatch.setattr("os.path.exists", lambda p: False)

        runtime = OriRuntime(config_path=str(minimal_config))

        with caplog.at_level(logging.WARNING):
            await run_runtime_until(
                runtime,
                lambda: logged(caplog, "watchdog"),
                description="warning that the watchdog device is absent",
            )

        watchdog_warnings = [r.message for r in caplog.records]
        assert watchdog_warnings, "Expected watchdog 'not found' warning in logs"

    async def test_watchdog_writes_magic_v_on_shutdown(
        self, minimal_config, monkeypatch, caplog
    ):
        """/dev/watchdog open/write are called, magic V written on shutdown."""
        import builtins
        from unittest.mock import mock_open

        _patch_external(monkeypatch)
        monkeypatch.setattr("os.path.exists", lambda p: True)

        m_open = mock_open()
        real_open = builtins.open

        def _smart_open(file, *args, **kwargs):
            if file == "/dev/watchdog":
                return m_open(file, *args, **kwargs)
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _smart_open)

        runtime = OriRuntime(config_path=str(minimal_config))

        with caplog.at_level(logging.INFO):
            await run_runtime_until(
                runtime,
                lambda: m_open.call_args is not None,
                description="opening the watchdog device",
            )

        # Assert watchdog device was opened for writing
        m_open.assert_called_with("/dev/watchdog", "wb", buffering=0)

        # Assert magical 'V' was written during shutdown
        handle = m_open()
        writes = [c.args[0] for c in handle.write.call_args_list if c.args]
        assert b"V" in writes, "Expected magic 'V' to be written to watchdog"

        # Check logs for clean shutdown line
        v_log = [r.message for r in caplog.records if "magic V written" in r.message]
        assert v_log, "Expected magic V log message"


class TestSensorPolling:
    async def test_poll_sensor_returns_when_state_store_missing(self, caplog):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = None
        runtime._shutdown_event = asyncio.Event()

        class _NeverCalledAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                raise AssertionError("read() should not be called")

        _nevercalledadapter: Any = _NeverCalledAdapter

        bus = AsyncMock()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)
        with caplog.at_level(logging.ERROR):
            await runtime._poll_sensor(_nevercalledadapter(), sensor_cfg, bus, "dev-01")
        assert "state_store unavailable for sensor poll task" in caplog.text

    async def test_stop_settles_measurement_writes_before_closing_the_store(
        self, minimal_config, monkeypatch
    ):
        """A measurement write never runs against a closed store."""
        from ori.state.store import StateStore

        _patch_external(monkeypatch)
        order: list[str] = []
        runtime = OriRuntime(config_path=str(minimal_config))
        settle = runtime._close_measurement_writer

        async def recorded_settle(*args: Any, **kwargs: Any) -> None:
            order.append("measurement-writer")
            await settle(*args, **kwargs)

        runtime._close_measurement_writer = recorded_settle  # type: ignore[method-assign]
        close = StateStore.close

        async def recorded_close(self: StateStore) -> None:
            order.append("store")
            await close(self)

        monkeypatch.setattr(StateStore, "close", recorded_close)

        await run_runtime_until(
            runtime,
            lambda: runtime._state_store is not None,
            description="an open state store",
        )

        assert order[:2] == ["measurement-writer", "store"]
        assert runtime._measurement_writer.closed

    async def test_sensor_read_error_does_not_crash_runtime(
        self, minimal_config, monkeypatch, caplog
    ):
        """AdapterReadError during polling must log a warning, not crash."""
        from ori.hal.base import AdapterReadError

        _patch_external(monkeypatch)

        read_count = 0

        async def _failing_read(*_: Any):
            nonlocal read_count
            read_count += 1
            raise AdapterReadError("sensor timeout")

        monkeypatch.setattr("ori.hal.psutil_adapter.PsutilAdapter.read", _failing_read)

        runtime = OriRuntime(config_path=str(minimal_config))

        with caplog.at_level(logging.WARNING):
            await run_runtime_until(
                runtime, lambda: read_count >= 2, description="two poll attempts"
            )

        assert read_count >= 2, "Expected at least 2 poll attempts"
        warning_msgs = [r.message for r in caplog.records if "read failed" in r.message]
        assert warning_msgs, "Expected 'read failed' warning log"

    async def test_a_refused_measurement_reaches_the_outbox_and_survives_restart(
        self, tmp_path
    ):
        """The production path with a real store and the real alert call.

        An earlier version of this test replaced `_send_or_queue_alert` and
        claimed in its own docstring to be exercising it. It proved poll-loop
        classification and nothing about delivery or durability. Here only the
        transport is stubbed: the StateStore is real, the alert path is real,
        and the assertions are about what ended up on disk.
        """
        from ori.hal.base import MeasurementRefusedError
        from ori.runtime import MEASUREMENT_REFUSALS_BEFORE_DEGRADED
        from ori.state.store import StateStore

        store = StateStore(str(tmp_path / "state.db"))
        await store.open()

        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = store
        runtime._shutdown_event = asyncio.Event()
        runtime._operator_contact = "+2340000000000"
        runtime._primary_alert_channel = "sms"
        runtime._measurement_refusals = {}
        runtime._measurement_valid_streak = {}
        runtime._measurement_refusal_reason = {}
        runtime._measurement_degraded = set()
        runtime._measurement_unnotified = set()
        runtime._measurement_notify_attempts = {}

        # The transport refuses, so the alert must be durably queued instead.
        sender = AsyncMock()
        sender.send_exact = AsyncMock(return_value=False)
        sender.send = AsyncMock(return_value=False)
        runtime._alert_sender = sender

        attempts = 0

        class _RefusingAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                nonlocal attempts
                attempts += 1
                if attempts >= MEASUREMENT_REFUSALS_BEFORE_DEGRADED:
                    runtime._shutdown_event.set()
                raise MeasurementRefusedError(
                    f"I2CAdapter: refused a current window on '{sensor_id}': clipped"
                )

        sensor_cfg: Any = SimpleNamespace(id="load-current", poll_interval_ms=1)
        await runtime._poll_sensor(
            cast(Any, _RefusingAdapter()), sensor_cfg, AsyncMock(), "dev-01"
        )

        assert "load-current" in runtime._measurement_degraded

        queued = await store.get_retryable_alerts(limit=10)
        matching = [
            row for row in queued if "load-current" in str(row.get("message", ""))
        ]
        assert matching, f"the warning was not durably queued: {queued}"
        assert matching[0]["action_tier"] == "A"

        # Degraded on disk, and marked as reported because queueing succeeded.
        restored = await store.get_measurement_degradation()
        assert restored == {"load-current": True}

        # A restart restores it, and stays quiet rather than re-alerting.
        successor = OriRuntime(config_path="ori.yaml")
        successor._state_store = store
        state = await store.get_measurement_degradation()
        successor._measurement_degraded = set(state)
        successor._measurement_unnotified = {
            name for name, notified in state.items() if not notified
        }
        assert successor._measurement_degraded == {"load-current"}
        assert successor._measurement_unnotified == set()

        await store.close()

    @pytest.mark.parametrize(
        "unusable",
        [
            pytest.param({"value": float("nan")}, id="nan-value"),
            pytest.param({"timestamp": 2**63}, id="timestamp-past-sqlite-integer"),
            pytest.param({"value": 10**400}, id="integer-past-float-range"),
        ],
    )
    async def test_an_unusable_reading_is_refused_before_the_sensor_counts_as_seen(
        self, tmp_path, unusable
    ):
        """One unusable reading is a refused measurement, never a live sensor.

        Counting it as seen first would keep the staleness watch quiet while
        every poll then failed before any skill evaluated a reading.
        """
        from ori.state.store import StateStore

        store = StateStore(str(tmp_path / "state.db"))
        await store.open()
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = store
        runtime._shutdown_event = asyncio.Event()
        runtime._measurement_refusals = {}
        runtime._measurement_valid_streak = {}
        runtime._measurement_refusal_reason = {}
        runtime._measurement_degraded = set()
        runtime._measurement_unnotified = set()
        runtime._measurement_notify_attempts = {}

        def _reading(**overrides: Any) -> SensorReading:
            fields: dict[str, Any] = {
                "sensor_id": "load-current",
                "sensor_type": "current",
                "value": 8.2,
                "unit": "ampere",
                "timestamp": int(time.time() * 1000),
                "quality": 0.95,
            }
            fields.update(overrides)
            return SensorReading(**fields)

        seen_before_valid: list[bool] = []
        refused_before_valid: list[str] = []

        class _Adapter:
            reads = 0

            async def read(self, sensor_id: str) -> SensorReading:
                self.reads += 1
                if self.reads == 1:
                    return _reading(**unusable)
                seen_before_valid.append(sensor_id in runtime._sensor_last_seen_ms)
                refused_before_valid.append(
                    runtime._measurement_refusal_reason.get(sensor_id, "")
                )
                runtime._shutdown_event.set()
                return _reading()

        bus = EventBus()
        delivered: list[OriEvent] = []

        async def _handler(event: OriEvent) -> None:
            delivered.append(event)

        bus.subscribe("current", _handler)
        sensor_cfg: Any = SimpleNamespace(id="load-current", poll_interval_ms=1)
        await runtime._poll_sensor(cast(Any, _Adapter()), sensor_cfg, bus, "dev-01")

        assert seen_before_valid == [False], "the unusable reading counted as seen"
        assert len(refused_before_valid) == 1 and refused_before_valid[0], (
            "the unusable reading was not noted as a refused measurement"
        )
        assert [event.reading.value for event in delivered if event.reading] == [8.2]
        await store.history_admission.drain(5.0)
        assert [row.value for row in await store.get_history("load-current")] == [8.2]
        assert "load-current" in runtime._sensor_last_seen_ms
        await store.close()

    async def test_a_warning_that_never_reached_anyone_is_still_owed(self, tmp_path):
        """The failure this durability exists to prevent, from the other side.

        With no operator contact the warning cannot be sent or queued. Recording
        that as reported would mean the crash or misconfiguration that stopped
        the alert becomes the reason it is never sent again.
        """
        from ori.hal.base import MeasurementRefusedError
        from ori.runtime import MEASUREMENT_REFUSALS_BEFORE_DEGRADED
        from ori.state.store import StateStore

        store = StateStore(str(tmp_path / "state.db"))
        await store.open()

        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = store
        runtime._shutdown_event = asyncio.Event()
        runtime._operator_contact = ""
        runtime._primary_alert_channel = "sms"
        runtime._alert_sender = AsyncMock()
        runtime._measurement_refusals = {}
        runtime._measurement_valid_streak = {}
        runtime._measurement_refusal_reason = {}
        runtime._measurement_degraded = set()
        runtime._measurement_unnotified = set()
        runtime._measurement_notify_attempts = {}

        attempts = 0

        class _RefusingAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                nonlocal attempts
                attempts += 1
                if attempts >= MEASUREMENT_REFUSALS_BEFORE_DEGRADED:
                    runtime._shutdown_event.set()
                raise MeasurementRefusedError("refused a current window: clipped")

        sensor_cfg: Any = SimpleNamespace(id="load-current", poll_interval_ms=1)
        await runtime._poll_sensor(
            cast(Any, _RefusingAdapter()), sensor_cfg, AsyncMock(), "dev-01"
        )

        assert await store.get_measurement_degradation() == {"load-current": False}
        assert runtime._measurement_unnotified == {"load-current"}
        await store.close()

    async def test_a_store_failure_does_not_stop_polling(self, tmp_path):
        """Persistence runs inside an `except` clause.

        An exception raised there is not caught by the handler that follows it,
        so it would escape `_poll_sensor` and end polling for the sensor — the
        measurement-loss guard taking the sensor down with it.
        """
        from ori.hal.base import MeasurementRefusedError
        from ori.runtime import MEASUREMENT_REFUSALS_BEFORE_DEGRADED

        runtime = OriRuntime(config_path="ori.yaml")
        broken = AsyncMock()
        broken.set_measurement_degraded = AsyncMock(side_effect=OSError("disk gone"))
        runtime._state_store = broken
        runtime._shutdown_event = asyncio.Event()
        runtime._operator_contact = "+2340000000000"
        runtime._primary_alert_channel = "sms"
        runtime._alert_sender = AsyncMock()
        runtime._measurement_refusals = {}
        runtime._measurement_valid_streak = {}
        runtime._measurement_refusal_reason = {}
        runtime._measurement_degraded = set()
        runtime._measurement_unnotified = set()
        runtime._measurement_notify_attempts = {}

        attempts = 0

        class _RefusingAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                nonlocal attempts
                attempts += 1
                if attempts >= MEASUREMENT_REFUSALS_BEFORE_DEGRADED + 2:
                    runtime._shutdown_event.set()
                raise MeasurementRefusedError("refused a current window: clipped")

        sensor_cfg: Any = SimpleNamespace(id="load-current", poll_interval_ms=1)
        # Must return normally rather than propagating the store failure.
        await runtime._poll_sensor(
            cast(Any, _RefusingAdapter()), sensor_cfg, AsyncMock(), "dev-01"
        )
        assert attempts >= MEASUREMENT_REFUSALS_BEFORE_DEGRADED + 2, (
            "polling stopped when persistence failed"
        )
        assert "load-current" in runtime._measurement_degraded

    async def test_recovery_that_cannot_be_persisted_stays_degraded(self):
        """Persist recovery first, then clear memory — not the other way round.

        The other order leaves a sensor healthy in memory and degraded on disk,
        so the next restart resurrects a fault that was already resolved and
        warns about it again.
        """
        from ori.runtime import (
            MEASUREMENT_REFUSALS_BEFORE_DEGRADED,
            MEASUREMENT_WINDOWS_TO_RECOVER,
        )

        runtime = OriRuntime(config_path="ori.yaml")
        store = AsyncMock()
        store.clear_measurement_degraded = AsyncMock(side_effect=OSError("disk gone"))
        runtime._state_store = store
        runtime._operator_contact = "+2340000000000"
        runtime._primary_alert_channel = "sms"
        runtime._alert_sender = AsyncMock()
        runtime._measurement_refusals = {}
        runtime._measurement_valid_streak = {}
        runtime._measurement_refusal_reason = {}
        runtime._measurement_degraded = set()
        runtime._measurement_unnotified = set()
        runtime._measurement_notify_attempts = {}

        async def _sent(**_kwargs):
            return True

        runtime._send_or_queue_alert = _sent  # type: ignore[method-assign]

        for _ in range(MEASUREMENT_REFUSALS_BEFORE_DEGRADED):
            await runtime._note_measurement_refusal(
                sensor_id="load-current", detail="clipped"
            )
        assert runtime._measurement_degraded == {"load-current"}

        for _ in range(MEASUREMENT_WINDOWS_TO_RECOVER + 3):
            await runtime._note_measurement_accepted("load-current")

        assert runtime._measurement_degraded == {"load-current"}, (
            "memory diverged from disk when the recovery write failed"
        )

    async def test_a_bus_failure_is_not_treated_as_a_refused_measurement(self):
        """A read that failed is a different condition from one that was refused.

        The sensor did not answer, so there is nothing to say about whether it
        is still measuring. Counting it toward degradation would fire the wrong
        alert for a wiring fault the circuit breaker already handles.
        """
        from ori.hal.base import AdapterReadError

        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = _store_mock()
        runtime._shutdown_event = asyncio.Event()
        runtime._measurement_refusals = {}
        runtime._measurement_valid_streak = {}
        runtime._measurement_refusal_reason = {}
        runtime._measurement_degraded = set()

        attempts = 0

        class _FailingAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                nonlocal attempts
                attempts += 1
                if attempts >= 5:
                    runtime._shutdown_event.set()
                raise AdapterReadError("I2CAdapter: bus read failed")

        _failingadapter: Any = _FailingAdapter

        sensor_cfg: Any = SimpleNamespace(id="load-current", poll_interval_ms=1)
        await runtime._poll_sensor(_failingadapter(), sensor_cfg, AsyncMock(), "dev-01")

        assert runtime._measurement_degraded == set()
        assert runtime._measurement_refusals == {}

    async def test_poll_sensor_sets_non_empty_fingerprint(self):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = _store_mock()
        runtime._shutdown_event = asyncio.Event()

        reading = SensorReading(
            sensor_id="cpu-sensor",
            sensor_type="cpu_percent",
            value=42.4,
            unit="percent",
            timestamp=1_700_000_000_000,
            quality=1.0,
            metadata={"source": "psutil"},
        )

        class _OneShotAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                runtime._shutdown_event.set()
                return reading

        bus = AsyncMock()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)
        await runtime._poll_sensor(
            cast(Any, _OneShotAdapter()), sensor_cfg, bus, "dev-01"
        )

        event = bus.publish.call_args.args[0]
        assert isinstance(event.fingerprint, str)
        assert event.fingerprint != ""

    async def test_poll_sensor_publishes_the_reading_typed_by_sensor_type(self):
        """The poll path publishes the published form, not the canonical one.

        Building the event with ``OriEvent.from_reading`` and setting the rest
        by hand, without the retype, would publish ``sensor.reading`` here.
        """
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = _store_mock()
        runtime._shutdown_event = asyncio.Event()

        reading = SensorReading(
            sensor_id="cpu-sensor",
            sensor_type="cpu_percent",
            value=42.4,
            unit="percent",
            timestamp=1_700_000_000_000,
            quality=1.0,
            metadata={"source": "psutil"},
        )

        class _OneShotAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                runtime._shutdown_event.set()
                return reading

        bus = AsyncMock()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)
        await runtime._poll_sensor(
            cast(Any, _OneShotAdapter()), sensor_cfg, bus, "dev-01"
        )

        event = bus.publish.call_args.args[0]
        assert event.event_type == "sensor.cpu_percent"
        assert event.source == "psutil"

    async def test_poll_sensor_sets_site_context_from_device_site_type(self):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = _store_mock()
        runtime._shutdown_event = asyncio.Event()

        reading = SensorReading(
            sensor_id="cpu-sensor",
            sensor_type="cpu_percent",
            value=42.4,
            unit="percent",
            timestamp=1_700_000_000_000,
            quality=1.0,
            metadata={"source": "psutil"},
        )

        class _OneShotAdapter:
            async def read(self, sensor_id: str) -> SensorReading:
                runtime._shutdown_event.set()
                return reading

        bus = AsyncMock()
        sensor_cfg: Any = SimpleNamespace(
            id="cpu-sensor",
            poll_interval_ms=1,
            calibration={"min_value": 0.0, "max_value": 100.0},
        )
        await runtime._poll_sensor(
            cast(Any, _OneShotAdapter()),
            sensor_cfg,
            bus,
            "dev-01",
            device_timezone="Africa/Lagos",
            device_country_code="NG",
            device_location="Lagos, Nigeria",
            device_site_type="pharmacy",
        )

        event = bus.publish.call_args.args[0]
        assert event.context["device_timezone"] == "Africa/Lagos"
        assert event.context["device_country_code"] == "NG"
        assert event.context["location"] == "Lagos, Nigeria"
        assert event.context["site_type"] == "pharmacy"
        assert event.context["sensor_calibration"] == {
            "min_value": 0.0,
            "max_value": 100.0,
        }

    async def test_poll_sensor_fingerprint_stable_across_timestamp_changes(self):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = _store_mock()
        bus = AsyncMock()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)

        async def _run_once(reading: SensorReading) -> OriEvent:
            runtime._shutdown_event = asyncio.Event()

            class _OneShotAdapter:
                async def read(self, sensor_id: str) -> SensorReading:
                    runtime._shutdown_event.set()
                    return reading

            await runtime._poll_sensor(
                cast(Any, _OneShotAdapter()), sensor_cfg, bus, "dev-01"
            )
            return bus.publish.call_args.args[0]

        first = await _run_once(
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=42.44,  # rounds to 42.4
                unit="percent",
                timestamp=1_700_000_000_000,
                quality=1.0,
                metadata={"source": "psutil"},
            )
        )
        second = await _run_once(
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=42.44,  # same rounded value, different timestamp
                unit="percent",
                timestamp=1_700_000_060_000,
                quality=1.0,
                metadata={"source": "psutil"},
            )
        )

        assert first.fingerprint == second.fingerprint

    async def test_sensor_staleness_loop_emits_transition_warning_once(self):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._shutdown_event = asyncio.Event()
        runtime._sensor_poll_interval_ms = {"sensor-x": 100}
        runtime._sensor_last_seen_ms = {"sensor-x": int(time.time() * 1000) - 1000}
        runtime._sensor_heard_at_monotonic_ms = {"sensor-x": monotonic_ms() - 1000}
        runtime._stale_sensor_active = set()
        runtime._primary_alert_channel = "sms"
        runtime._operator_contact = "+2340000000000"
        runtime._send_or_queue_alert = AsyncMock(return_value=True)
        alert_sender = AsyncMock()

        await asyncio.gather(
            runtime._sensor_staleness_loop(
                alert_sender=alert_sender,
                check_interval_s=0.01,
            ),
            _end_loop_once_warned(runtime),
        )

        runtime._send_or_queue_alert.assert_awaited_once()
        kwargs = runtime._send_or_queue_alert.await_args.kwargs  # type: ignore[union-attr]
        assert kwargs["trigger_name"] == "sensor_stale_warning"
        assert kwargs["channel"] == "sms"
        assert "sensor-x" in kwargs["message"]

    async def test_deduplicator_suppresses_identical_readings_within_5_seconds(self):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._shutdown_event = asyncio.Event()

        class _Store:
            def __init__(self) -> None:
                self.events: list[OriEvent] = []

            def admit_history(self, event: OriEvent) -> bool:
                self.events.append(event)
                return True

        class _Bus:
            def __init__(self) -> None:
                self.events: list[OriEvent] = []

            async def publish(self, event: OriEvent) -> None:
                self.events.append(event)

        class _SequenceAdapter:
            def __init__(self, readings: list[SensorReading]) -> None:
                self._readings = readings
                self._idx = 0

            async def read(self, sensor_id: str) -> SensorReading:
                reading = self._readings[self._idx]
                self._idx += 1
                if self._idx >= len(self._readings):
                    runtime._shutdown_event.set()
                return reading

        runtime._state_store = _Store()
        bus = _Bus()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)
        readings = [
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=41.2,
                unit="percent",
                timestamp=1_700_000_000_000,
                quality=1.0,
                metadata={"source": "psutil"},
            ),
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=41.2,
                unit="percent",
                timestamp=1_700_000_001_000,
                quality=1.0,
                metadata={"source": "psutil"},
            ),
        ]

        with patch("ori.network.deduplicator.now_ms", side_effect=[1_000, 2_000]):
            await runtime._poll_sensor(
                _SequenceAdapter(readings),
                sensor_cfg,
                bus,
                "dev-01",
                EventDeduplicator(),
            )
        # History is written beside the event, so it lands after the poll.

        assert len(bus.events) == 1
        assert len(runtime._state_store.events) == 2

    async def test_deduplicator_allows_identical_readings_after_6_seconds(self):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._shutdown_event = asyncio.Event()

        class _Store:
            def __init__(self) -> None:
                self.events: list[OriEvent] = []

            def admit_history(self, event: OriEvent) -> bool:
                self.events.append(event)
                return True

        class _Bus:
            def __init__(self) -> None:
                self.events: list[OriEvent] = []

            async def publish(self, event: OriEvent) -> None:
                self.events.append(event)

        class _SequenceAdapter:
            def __init__(self, readings: list[SensorReading]) -> None:
                self._readings = readings
                self._idx = 0

            async def read(self, sensor_id: str) -> SensorReading:
                reading = self._readings[self._idx]
                self._idx += 1
                if self._idx >= len(self._readings):
                    runtime._shutdown_event.set()
                return reading

        runtime._state_store = _Store()
        bus = _Bus()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)
        readings = [
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=41.2,
                unit="percent",
                timestamp=1_700_000_000_000,
                quality=1.0,
                metadata={"source": "psutil"},
            ),
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=41.2,
                unit="percent",
                timestamp=1_700_000_006_000,
                quality=1.0,
                metadata={"source": "psutil"},
            ),
        ]

        with patch("ori.network.deduplicator.now_ms", side_effect=[1_000, 7_001]):
            await runtime._poll_sensor(
                _SequenceAdapter(readings),
                sensor_cfg,
                bus,
                "dev-01",
                EventDeduplicator(),
            )

        assert len(bus.events) == 2
        assert len(runtime._state_store.events) == 2

    async def test_non_reading_events_bypass_deduplication(self):
        bus = EventBus()
        seen: list[OriEvent] = []

        async def _handler(event: OriEvent) -> None:
            seen.append(event)

        bus.subscribe("system.alert", _handler)
        deduplicator = EventDeduplicator()

        first = OriEvent(
            event_id="evt-1",
            event_type="system.alert",
            device_id="dev-01",
            sensor_id="",
            timestamp=1_700_000_000_000,
            reading=None,
        )
        second = OriEvent(
            event_id="evt-2",
            event_type="system.alert",
            device_id="dev-01",
            sensor_id="",
            timestamp=1_700_000_000_100,
            reading=None,
        )

        for event in (first, second):
            if event.reading is not None and deduplicator.process(event) is None:
                continue
            await bus.publish(event)

        assert len(seen) == 2

    async def test_deduplication_does_not_block_history_writes(self, tmp_path: Path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._shutdown_event = asyncio.Event()
        runtime._state_store = StateStore(str(tmp_path / "ori.db"))
        await runtime._state_store.open()

        class _Bus:
            def __init__(self) -> None:
                self.events: list[OriEvent] = []

            async def publish(self, event: OriEvent) -> None:
                self.events.append(event)

        class _SequenceAdapter:
            def __init__(self, readings: list[SensorReading]) -> None:
                self._readings = readings
                self._idx = 0

            async def read(self, sensor_id: str) -> SensorReading:
                reading = self._readings[self._idx]
                self._idx += 1
                if self._idx >= len(self._readings):
                    runtime._shutdown_event.set()
                return reading

        bus = _Bus()
        sensor_cfg: Any = SimpleNamespace(id="cpu-sensor", poll_interval_ms=1)
        readings = [
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=22.0,
                unit="percent",
                timestamp=1_700_000_000_000,
                quality=1.0,
                metadata={"source": "psutil"},
            ),
            SensorReading(
                sensor_id="cpu-sensor",
                sensor_type="cpu_percent",
                value=22.0,
                unit="percent",
                timestamp=1_700_000_000_100,
                quality=1.0,
                metadata={"source": "psutil"},
            ),
        ]

        try:
            with patch("ori.network.deduplicator.now_ms", side_effect=[1_000, 2_000]):
                await runtime._poll_sensor(
                    cast(Any, _SequenceAdapter(readings)),
                    sensor_cfg,
                    cast(Any, bus),
                    "dev-01",
                    EventDeduplicator(),
                )

            await runtime._state_store.history_admission.drain(5.0)
            history = await runtime._state_store.get_history("cpu-sensor", limit=10)
            assert len(history) == 2
            assert len(bus.events) == 1
        finally:
            await runtime._state_store.close()


class TestCompactionLoop:
    async def test_compaction_loop_runs_deduplicator_cleanup(self):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._shutdown_event = asyncio.Event()

        cleanup_calls = {"count": 0}

        class _Dedup:
            def cleanup(self) -> None:
                cleanup_calls["count"] += 1

        _dedup: Any = _Dedup

        async def _compact(*_args, **_kwargs) -> None:
            runtime._shutdown_event.set()

        runtime._state_store = _store_mock()
        runtime._state_store.compact_history.side_effect = _compact

        async def _fake_wait_for(awaitable, timeout):  # noqa: ARG001
            if hasattr(awaitable, "close"):
                awaitable.close()
            raise asyncio.TimeoutError

        with patch(
            "asyncio.wait_for",
            new=AsyncMock(side_effect=_fake_wait_for),
        ):
            await runtime._compaction_loop(_dedup())

        runtime._state_store.compact_history.assert_awaited_once_with(
            max_backward_skew_ms=3600000
        )
        assert cleanup_calls["count"] == 1


class TestProcessTargetResolution:
    def _ctx(self, *, context: dict | None = None, metadata: dict | None = None):
        reading = SensorReading(
            sensor_id="sleep-blocker",
            sensor_type="sleep_blocking_process",
            value=1.0,
            unit="count",
            timestamp=1_700_000_000_000,
            quality=1.0,
            metadata=metadata or {},
        )
        event = OriEvent.from_reading(reading, "dev-01")
        event.context = context or {}
        return SkillContext(skill=None, event=event, state_store=None)

    def test_prefers_explicit_context_target(self):
        ctx = self._ctx(
            context={"terminate_process": {"pid": 1234, "name": "Zoom"}},
            metadata={"processes": [{"pid": 999, "name": "Other"}]},
        )
        assert _process_target_from_context(ctx) == (1234, "Zoom")

    def test_reads_single_metadata_process(self):
        ctx = self._ctx(metadata={"processes": [{"pid": 2222, "name": "Slack"}]})
        assert _process_target_from_context(ctx) == (2222, "Slack")

    def test_returns_none_on_ambiguous_processes(self):
        ctx = self._ctx(
            metadata={
                "processes": [
                    {"pid": 1, "name": "A"},
                    {"pid": 2, "name": "B"},
                ]
            }
        )
        assert _process_target_from_context(ctx) == (None, "")

    def test_uses_recommended_process_when_present(self):
        ctx = self._ctx(
            metadata={
                "processes": [
                    {"pid": 1, "name": "A"},
                    {"pid": 2, "name": "B"},
                ],
                "recommended_process": {"pid": 2, "name": "B"},
            }
        )
        assert _process_target_from_context(ctx) == (2, "B")


class TestCoapCommandResolution:
    def test_prefers_event_context(self):
        reading = SensorReading(
            sensor_id="s-1",
            sensor_type="temperature",
            value=1.0,
            unit="celsius",
            timestamp=1_700_000_000_000,
            quality=1.0,
        )
        event = OriEvent.from_reading(reading, "dev-01")
        event.context = {
            "coap_command": "open_bypass_valve",
            "coap_payload": '{"state":"open"}',
        }
        ctx = SkillContext(
            skill=SimpleNamespace(config={}),
            event=event,
            state_store=None,
            trigger_name="trigger-a",
        )
        command, payload = _coap_command_from_context(ctx)
        assert command == "open_bypass_valve"
        assert payload == '{"state":"open"}'

    def test_uses_skill_trigger_mapping(self):
        reading = SensorReading(
            sensor_id="s-1",
            sensor_type="temperature",
            value=1.0,
            unit="celsius",
            timestamp=1_700_000_000_000,
            quality=1.0,
        )
        event = OriEvent.from_reading(reading, "dev-01")
        ctx = SkillContext(
            skill=SimpleNamespace(
                config={
                    "coap": {
                        "trigger_commands": {
                            "probable_c2_or_shell_foothold": "isolate_vlan",
                        }
                    }
                }
            ),
            event=event,
            state_store=None,
            trigger_name="probable_c2_or_shell_foothold",
        )
        command, payload = _coap_command_from_context(ctx)
        assert command == "isolate_vlan"
        assert payload is None


class TestMessageComposition:
    def _ctx(self, *, context: dict | None = None):
        reading = SensorReading(
            sensor_id="sensor-1",
            sensor_type="temperature",
            value=27.5,
            unit="celsius",
            timestamp=1_700_000_000_000,
            quality=1.0,
        )
        event = OriEvent.from_reading(reading, "dev-01")
        event.context = context or {}
        return SkillContext(skill=None, event=event, state_store=None)

    def test_sms_uses_operator_message_and_caps_length(self):
        ctx = self._ctx(context={"operator_message": "a" * 220})
        msg = _message_from_context(ctx, "fallback", channel="sms")
        assert len(msg) <= 160
        assert msg.endswith("...")

    def test_whatsapp_prefers_channel_specific_message(self):
        ctx = self._ctx(
            context={
                "operator_message": "generic",
                "channel_messages": {
                    "whatsapp": "WhatsApp enriched message",
                    "sms": "SMS compact message",
                },
            }
        )
        assert (
            _message_from_context(ctx, "fallback", channel="whatsapp")
            == "WhatsApp enriched message"
        )
        assert (
            _message_from_context(ctx, "fallback", channel="sms")
            == "SMS compact message"
        )

    def test_whatsapp_sensor_fallback_is_richer_layout(self):
        ctx = self._ctx()
        msg = _message_from_context(ctx, "fallback", channel="whatsapp")
        assert "\nValue: " in msg


class TestWebhookIngest:
    async def test_ingest_sms_webhook_returns_false_without_sms_action(self):
        runtime = OriRuntime(config_path="ori.yaml")
        ok = await runtime.ingest_sms_webhook({"from": "+234", "text": "YES"})
        assert ok is False

    async def test_ingest_sms_webhook_delegates_to_sms_action(self):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._sms_action = AsyncMock()
        runtime._sms_action.ingest_incoming_webhook.return_value = True
        ok = await runtime.ingest_sms_webhook({"from": "+234", "text": "YES"})
        assert ok is True
        runtime._sms_action.ingest_incoming_webhook.assert_awaited_once()


class TestWebhookServerStartup:
    async def test_runtime_starts_sms_webhook_when_enabled(self, tmp_path, monkeypatch):
        _patch_external(monkeypatch)

        skill_dir = tmp_path / "skills" / "test-skill"
        skill_dir.mkdir(parents=True)
        (skill_dir / "skill.yaml").write_text(
            textwrap.dedent("""\
                name: test-skill
                version: 0.1.0
                author: test
                sensors_required:
                  - type: cpu_percent
                    protocol: psutil
                triggers:
                  - name: high_cpu
                    condition: "value > 90"
                    action_tier: A
                    cooldown_seconds: 0
                    escalate_to: local_slm
                actions:
                  available:
                    - name: alert_whatsapp
                      tier: A
                  defaults:
                    high_cpu: [alert_whatsapp]
            """),
            encoding="utf-8",
        )

        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            textwrap.dedent(f"""\
                device:
                  id: test-device-01
                  name: Test Device
                  location: Test Lab

                sensors:
                  - id: cpu-sensor
                    type: cpu_percent
                    protocol: psutil
                    poll_interval_ms: 100

                skills:
                  - name: test-skill
                    version: "0.1.0"

                reasoning:
                  default_tier: local
                  local_model: ""
                  model_path: ""

                gateway:
                  enabled: false
                  broker_url: ""

                actions:
                  primary_alert_channel: sms
                  whatsapp:
                    enabled: false
                  sms:
                    enabled: false
                    incoming_webhook:
                      enabled: true
                      host: "127.0.0.1"
                      port: 0
                      path: "/webhooks/sms/africastalking"
                      allowed_source_cidrs:
                        - "127.0.0.1/32"
                      token: "test-token"
                  relay:
                    enabled: false

                skills_dir: {str(tmp_path / "skills")}
            """),
            encoding="utf-8",
        )

        runtime = OriRuntime(config_path=str(cfg))

        class _FakeServer:
            authenticates_each_request = False

            def __init__(self, *args, **kwargs):
                self.args = args
                self.kwargs = kwargs
                self.serve_until = AsyncMock(side_effect=self._serve_until)
                self.start = AsyncMock()
                self.stop = AsyncMock()

            async def _serve_until(self, shutdown_event):
                await shutdown_event.wait()

        fake_instance = _FakeServer()

        with patched_runtime("SMSWebhookServer", return_value=fake_instance) as cls:
            await run_runtime_until(
                runtime,
                lambda: cls.call_args is not None,
                description="constructing the SMS webhook server",
            )

        cls.assert_called_once()
        assert cls.call_args.kwargs["allowed_source_cidrs"] == ["127.0.0.1/32"]
        fake_instance.serve_until.assert_awaited_once()

    async def test_runtime_webhook_defaults_host_to_localhost(
        self, tmp_path, monkeypatch
    ):
        _patch_external(monkeypatch)

        skill_dir = tmp_path / "skills" / "test-skill"
        skill_dir.mkdir(parents=True)
        (skill_dir / "skill.yaml").write_text(
            textwrap.dedent("""\
                name: test-skill
                version: 0.1.0
                author: test
                sensors_required:
                  - type: cpu_percent
                    protocol: psutil
                triggers:
                  - name: high_cpu
                    condition: "value > 90"
                    action_tier: A
                    cooldown_seconds: 0
                    escalate_to: local_slm
                actions:
                  available:
                    - name: alert_whatsapp
                      tier: A
                  defaults:
                    high_cpu: [alert_whatsapp]
            """),
            encoding="utf-8",
        )

        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            textwrap.dedent(f"""\
                device:
                  id: test-device-01
                  name: Test Device
                  location: Test Lab

                sensors:
                  - id: cpu-sensor
                    type: cpu_percent
                    protocol: psutil
                    poll_interval_ms: 100

                skills:
                  - name: test-skill
                    version: "0.1.0"

                reasoning:
                  default_tier: local
                  local_model: ""
                  model_path: ""

                gateway:
                  enabled: false
                  broker_url: ""

                actions:
                  primary_alert_channel: sms
                  whatsapp:
                    enabled: false
                  sms:
                    enabled: false
                    incoming_webhook:
                      enabled: true
                      port: 0
                      path: "/webhooks/sms/africastalking"
                      token: "test-token"
                  relay:
                    enabled: false

                skills_dir: {str(tmp_path / "skills")}
            """),
            encoding="utf-8",
        )

        runtime = OriRuntime(config_path=str(cfg))

        class _FakeServer:
            authenticates_each_request = False

            def __init__(self, *args, **kwargs):
                self.args = args
                self.kwargs = kwargs
                self.serve_until = AsyncMock(side_effect=self._serve_until)
                self.start = AsyncMock()
                self.stop = AsyncMock()

            async def _serve_until(self, shutdown_event):
                await shutdown_event.wait()

        fake_instance = _FakeServer()

        with patched_runtime("SMSWebhookServer", return_value=fake_instance) as cls:
            await run_runtime_until(
                runtime,
                lambda: cls.call_args is not None,
                description="constructing the SMS webhook server",
            )

        cls.assert_called_once()
        assert cls.call_args.kwargs["host"] == "127.0.0.1"

    async def test_runtime_refuses_an_enabled_sms_webhook_without_token(
        self, tmp_path, monkeypatch
    ):
        """Refused at load whatever `actions.sms.enabled` says: the runtime would
        start the webhook on its own flag alone."""
        _patch_external(monkeypatch)

        skill_dir = tmp_path / "skills" / "test-skill"
        skill_dir.mkdir(parents=True)
        (skill_dir / "skill.yaml").write_text(
            textwrap.dedent("""\
                name: test-skill
                version: 0.1.0
                author: test
                sensors_required:
                  - type: cpu_percent
                    protocol: psutil
                triggers:
                  - name: high_cpu
                    condition: "value > 90"
                    action_tier: A
                    cooldown_seconds: 0
                    escalate_to: local_slm
                actions:
                  available:
                    - name: alert_whatsapp
                      tier: A
                  defaults:
                    high_cpu: [alert_whatsapp]
            """),
            encoding="utf-8",
        )

        cfg = tmp_path / "ori.yaml"
        cfg.write_text(
            textwrap.dedent(f"""\
                device:
                  id: test-device-01
                  name: Test Device
                  location: Test Lab
                sensors:
                  - id: cpu-sensor
                    type: cpu_percent
                    protocol: psutil
                    poll_interval_ms: 100
                skills:
                  - name: test-skill
                    version: "0.1.0"
                reasoning:
                  default_tier: local
                  local_model: ""
                  model_path: ""
                gateway:
                  enabled: false
                  broker_url: ""
                actions:
                  primary_alert_channel: sms
                  whatsapp:
                    enabled: false
                  sms:
                    enabled: false
                    incoming_webhook:
                      enabled: true
                      token: ""
                  relay:
                    enabled: false
                skills_dir: {str(tmp_path / "skills")}
            """),
            encoding="utf-8",
        )

        runtime = OriRuntime(config_path=str(cfg))
        with patched_runtime("SMSWebhookServer") as cls:
            with pytest.raises(
                ConfigValidationError, match="actions.sms.incoming_webhook.token"
            ):
                await run_runtime_full_startup(runtime)

        cls.assert_not_called()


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
    """A signed document, as the provisioning backend produces one."""
    import yaml

    from ori.security.config_signatures import (
        CONFIG_SIGNATURE_SCHEMA,
        canonical_config_signature_payload,
    )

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


class TestAlertOutbox:
    async def test_send_or_queue_alert_queues_when_send_fails(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "outbox-queue.db"))
        await runtime._state_store.open()

        alert_sender = AsyncMock()
        alert_sender.send = AsyncMock(return_value=False)

        try:
            handled = await runtime._send_or_queue_alert(
                channel="sms",
                message="alert message",
                recipient="+2340000000000",
                action_tier="A",
                trigger_name="high_draw",
                original_ts=1234567890,
                received_at_ms=1234567890,
                alert_sender=alert_sender,
            )
            assert handled is True
            queued = await runtime._state_store.get_retryable_alerts(limit=10)
            assert len(queued) == 1
            assert queued[0]["channel"] == "sms"
            assert queued[0]["status"] == "pending"
        finally:
            await runtime._state_store.close()

    async def test_send_or_queue_alert_respects_device_policy_monthly_cap(
        self, tmp_path
    ):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "alert-cap.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        dispatcher.update_policy(
            DevicePolicy(
                tier="restricted",
                relay_b_enabled=False,
                relay_c_enabled=False,
                cloud_llm_enabled=False,
                valid_until=int(time.time()) + 3600,
                policy_version=3,
                issued_at=int(time.time()),
                signature="test",
                alert_sms_monthly_cap=1,
                alert_whatsapp_monthly_cap=1,
            )
        )
        runtime._dispatcher = dispatcher
        alert_sender = AsyncMock()
        alert_sender.send = AsyncMock(return_value=True)

        try:
            first = await runtime._send_or_queue_alert(
                channel="sms",
                message="first alert",
                recipient="+2340000000000",
                action_tier="A",
                trigger_name="high_draw",
                original_ts=1234567890,
                received_at_ms=1234567890,
                alert_sender=alert_sender,
            )
            second = await runtime._send_or_queue_alert(
                channel="sms",
                message="second alert",
                recipient="+2340000000000",
                action_tier="A",
                trigger_name="high_draw",
                original_ts=1234567891,
                received_at_ms=1234567891,
                alert_sender=alert_sender,
            )
            assert first is True
            assert second is False
            alert_sender.send.assert_awaited_once()
        finally:
            await runtime._state_store.close()

    async def test_send_or_queue_alert_never_caps_tier_d(self, tmp_path):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "alert-cap-tier-d.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        dispatcher.update_policy(
            DevicePolicy(
                tier="restricted",
                relay_b_enabled=False,
                relay_c_enabled=False,
                cloud_llm_enabled=False,
                valid_until=int(time.time()) + 3600,
                policy_version=3,
                issued_at=int(time.time()),
                signature="test",
                alert_sms_monthly_cap=0,
                alert_whatsapp_monthly_cap=0,
            )
        )
        runtime._dispatcher = dispatcher
        alert_sender = AsyncMock()
        alert_sender.send = AsyncMock(return_value=True)

        try:
            delivered = await runtime._send_or_queue_alert(
                channel="sms",
                message="tier d alert",
                recipient="+2340000000000",
                action_tier="A",
                trigger_name="dangerous_overcurrent",
                original_ts=1234567890,
                received_at_ms=1234567890,
                alert_sender=alert_sender,
                notice_kind="tier_d",
            )
            assert delivered is True
            alert_sender.send.assert_awaited_once()
        finally:
            await runtime._state_store.close()

    async def test_send_or_queue_alert_ignores_alert_count_persistence_failure(
        self, tmp_path
    ):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "alert-count-failure.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        dispatcher.update_policy(
            DevicePolicy(
                tier="restricted",
                relay_b_enabled=False,
                relay_c_enabled=False,
                cloud_llm_enabled=False,
                valid_until=int(time.time()) + 3600,
                policy_version=3,
                issued_at=int(time.time()),
                signature="test",
                alert_sms_monthly_cap=1,
                alert_whatsapp_monthly_cap=1,
            )
        )
        runtime._dispatcher = dispatcher
        alert_sender = AsyncMock()
        alert_sender.send = AsyncMock(return_value=True)
        runtime._state_store.set_skill_state = AsyncMock(  # type: ignore[method-assign]
            side_effect=RuntimeError("sqlite unavailable")
        )

        try:
            delivered = await runtime._send_or_queue_alert(
                channel="sms",
                message="delivered alert",
                recipient="+2340000000000",
                action_tier="A",
                trigger_name="high_draw",
                original_ts=1234567890,
                received_at_ms=1234567890,
                alert_sender=alert_sender,
            )
            assert delivered is True
            alert_sender.send.assert_awaited_once()
        finally:
            await runtime._state_store.close()

    async def test_remote_command_incident_emits_tier_a_alert(self, tmp_path):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "remote-lockout.db"))
        await runtime._state_store.open()
        runtime._primary_alert_channel = "sms"
        runtime._operator_contact = "+2340000000000"
        runtime._alert_sender = AsyncMock()
        runtime._send_or_queue_alert = AsyncMock(return_value=True)  # type: ignore[method-assign]
        await runtime._state_store.log_remote_command_security_incident(
            incident_id="incident-1",
            channel="sms",
            from_number="+2348012345678",
            reason="remote_command_rejection_feedback_suppressed",
            rejection_count=6,
            threshold=5,
            window_ms=600_000,
        )
        try:
            decision = RemoteCommandThrottleDecision(
                send_feedback=False,
                incident_logged=True,
                incident_id="incident-1",
                channel="sms",
                from_number="+2348012345678",
                rejection_count=6,
                threshold=5,
                window_ms=600_000,
            )

            await runtime._handle_remote_command_incident(decision)

            runtime._send_or_queue_alert.assert_awaited_once()
            kwargs = runtime._send_or_queue_alert.await_args.kwargs  # type: ignore[union-attr]
            assert kwargs["channel"] == "sms"
            assert kwargs["recipient"] == "+2340000000000"
            assert kwargs["action_tier"] == "A"
            assert kwargs["trigger_name"] == "remote_command_abuse"
            assert "repeated rejected remote commands" in kwargs["message"]
            assert "+2348012345678" in kwargs["message"]
            states = list(runtime._remote_command_lockout_states.values())
            assert states[0]["risk_level"] == "elevated"
            assert states[0]["locked_out"] is False
        finally:
            await runtime._state_store.close()

    async def test_rotating_senders_cost_one_abuse_alert_per_window(self, tmp_path):
        from ori.security.remote_commands.throttle import evaluate_rejection_feedback

        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "remote-rotate.db"))
        await runtime._state_store.open()
        runtime._primary_alert_channel = "sms"
        runtime._operator_contact = "+2340000000000"
        runtime._alert_sender = AsyncMock()
        runtime._send_or_queue_alert = AsyncMock(return_value=True)  # type: ignore[method-assign]
        window = 600_000
        base = (now_ms() // window) * window - 3 * window

        async def abuse(sender: str, at_ms: int) -> None:
            for i in range(3):
                await runtime._state_store.log_remote_command_attempt(
                    command_id=f"{sender}-{at_ms}-{i}",
                    channel="sms",
                    from_number=sender,
                    command="reboot",
                    accepted=False,
                    reason="signature_invalid",
                    received_at_ms=at_ms,
                )
            decision = await evaluate_rejection_feedback(
                state_store=runtime._state_store,
                channel="sms",
                from_number=sender,
                max_rejections=2,
                window_ms=window,
                now_ms_value=at_ms,
            )
            assert decision.incident_logged
            await runtime._handle_remote_command_incident(decision)

        try:
            for n in range(5):
                await abuse(f"+23480000000{n:02d}", base + 1_000 + n)
            assert runtime._send_or_queue_alert.await_count == 1
            first = runtime._send_or_queue_alert.await_args_list[0].kwargs
            assert "+2348000000000" in first["message"]

            await abuse("+2348000000099", base + window + 1_000)
            assert runtime._send_or_queue_alert.await_count == 2
            incidents = (
                await runtime._state_store.get_remote_command_security_incidents()
            )
            assert len(incidents) == 6
        finally:
            await runtime._state_store.close()

    async def test_load_remote_command_lockout_state_from_persisted_incidents(
        self, tmp_path, monkeypatch
    ):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "remote-lockout-load.db"))
        await runtime._state_store.open()
        now = 1_780_000_000_000
        patch_runtime(monkeypatch, "now_ms", lambda: now)
        try:
            await runtime._state_store.log_remote_command_security_incident(
                incident_id="incident-recent",
                channel="sms",
                from_number="+2348012345678",
                reason="remote_command_rejection_feedback_suppressed",
                rejection_count=6,
                threshold=5,
                window_ms=600_000,
                created_at_ms=now - 1_000,
            )
            await runtime._state_store.log_remote_command_security_incident(
                incident_id="incident-old",
                channel="whatsapp",
                from_number="whatsapp:+2348099999999",
                reason="remote_command_rejection_feedback_suppressed",
                rejection_count=6,
                threshold=5,
                window_ms=600_000,
                created_at_ms=now - 7_200_000,
            )

            await runtime._load_remote_command_lockout_state()

            assert set(runtime._remote_command_lockout_states) == {"sms:+2348012345678"}
            state = runtime._remote_command_lockout_states["sms:+2348012345678"]
            assert state["risk_level"] == "elevated"
            assert state["incident_count"] == 1
            assert state["locked_out"] is False
            snapshot = await runtime._build_health_snapshot()
            senders = snapshot["remote_command_lockout"]["senders"]
            assert len(senders) == 1
            assert senders[0]["from_number"] == "+2348012345678"
            assert senders[0]["stale"] is False
        finally:
            await runtime._state_store.close()

    def _bare_health_runtime(self, tmp_path) -> OriRuntime:
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._device_id = "dev-01"
        runtime._config = SimpleNamespace(
            gateway=SimpleNamespace(enabled=False, broker_url="", broker_posture={}),
            state=SimpleNamespace(
                encryption=SimpleNamespace(
                    mode="disabled", encrypted_path_prefixes=[], marker_file=""
                )
            ),
            database_path=str(tmp_path / "ori_state.db"),
            security={},
        )
        runtime._state_store = EmptyOutboxStore()
        return runtime

    async def test_health_snapshot_reports_community_skills_the_anchor_dropped(
        self, tmp_path
    ):
        """A device running none of its community skills is not healthy.

        Authority failed closed, so this is degraded rather than critical —
        but the only signal before this was a log line, and a fleet view
        reading `status` saw nothing wrong.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._skill_loader = SimpleNamespace(
            community_admission=lambda: CommunitySkillAdmission(
                anchor_usable=False,
                anchor_fault="the anchor is published test material",
                refused_skills=2,
            )
        )

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["community_skills"] == {
            "available": True,
            "anchor_usable": False,
            "anchor_fault": "the anchor is published test material",
            "refused_skills": 2,
        }
        assert snapshot["status"] == "degraded"

    async def test_an_unusable_anchor_alone_does_not_degrade_a_device(self, tmp_path):
        """The shipped anchor is unconfigured, so every device carries one.

        Degrading on the anchor rather than on what it dropped would report
        the whole fleet as unhealthy for a capability it is not using.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._skill_loader = SimpleNamespace(
            community_admission=lambda: CommunitySkillAdmission(
                anchor_usable=False,
                anchor_fault="community skill verification trust anchor is not configured",
                refused_skills=0,
            )
        )

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["community_skills"]["anchor_usable"] is False
        assert snapshot.get("status") != "degraded"

    async def test_health_snapshot_reports_a_dotenv_that_supplied_signed_fields(
        self, tmp_path
    ):
        """A signature covers the document before expansion.

        With a `.env` supplying what `${VAR}` fields expanded to, it verifies
        and says nothing about the values the runtime is running on. Hardened
        posture refuses the autoload; a development deployment that asked for
        a signature keeps running and is told.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._dotenv_variables = frozenset({"SEEN"})
        runtime._config_env_placeholders = frozenset({"SEEN"})
        runtime._config.security = {
            "config_signature": {"required": True, "verified": True}
        }

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["config_authority"] == {
            "available": True,
            "signature_required": True,
            "signature_verified": True,
            "dotenv_loaded": True,
            "unsigned_value_source": True,
        }
        assert snapshot["status"] == "degraded"

    async def test_a_dotenv_that_supplied_nothing_the_document_names_is_not_a_source(
        self, tmp_path
    ):
        """The file's existence is not a supplied value.

        `load_dotenv` runs with `override=False` and a document that names
        none of the variables it introduced expands identically with or
        without it. Degrading there is a device reported unhealthy with
        nothing wrong, which is the failure the count rule avoids on the
        other half of this report.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._dotenv_variables = frozenset({"UNRELATED"})
        runtime._config_env_placeholders = frozenset({"OWNER_PHONE_NUMBER"})
        runtime._config.security = {
            "config_signature": {"required": True, "verified": True}
        }

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["config_authority"]["dotenv_loaded"] is True
        assert snapshot["config_authority"]["unsigned_value_source"] is False
        assert snapshot.get("status") != "degraded"

    async def test_an_unread_document_leaves_a_loaded_dotenv_assumed_to_decide(
        self, tmp_path
    ):
        """Unknown is not none.

        Until the document has been read there is nothing to intersect, and a
        report must not clear a loaded file on the strength of not yet knowing
        what the document asks for.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._dotenv_variables = frozenset({"ANYTHING"})
        runtime._config_env_placeholders = None
        runtime._config.security = {
            "config_signature": {"required": True, "verified": True}
        }

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["config_authority"]["unsigned_value_source"] is True
        assert snapshot["status"] == "degraded"

    async def test_a_dotenv_alone_does_not_degrade_an_unsigned_deployment(
        self, tmp_path
    ):
        """Undermining a signature requires there to be one.

        A development device that signs nothing is using the toggle exactly as
        documented, and degrading on it would make the report unreadable where
        it matters.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._dotenv_variables = frozenset({"SEEN"})
        runtime._config_env_placeholders = frozenset({"SEEN"})

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["config_authority"]["dotenv_loaded"] is True
        assert snapshot["config_authority"]["unsigned_value_source"] is False
        assert snapshot.get("status") != "degraded"

    async def test_a_signature_present_but_not_required_still_counts(self, tmp_path):
        """A signature is verified whenever one is present, required or not.

        A deployment that signs its configuration has stated what decides its
        values, whether or not it also demands one.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._dotenv_variables = frozenset({"SEEN"})
        runtime._config_env_placeholders = frozenset({"SEEN"})
        runtime._config.security = {
            "config_signature": {"required": False, "verified": True}
        }

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["config_authority"]["unsigned_value_source"] is True
        assert snapshot["status"] == "degraded"

    async def test_neither_authority_report_claims_an_answer_before_it_has_one(
        self, tmp_path
    ):
        """A snapshot taken before startup finished reports what it knows.

        `signature_required: false` read off a document nobody has parsed is a
        claim, and an unusable anchor with no fault to name is one a consumer
        would try to act on.
        """
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._device_id = "dev-01"
        runtime._state_store = EmptyOutboxStore()

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["community_skills"]["available"] is False
        assert snapshot["config_authority"]["available"] is False
        assert snapshot.get("status") != "degraded"

    async def test_the_community_report_is_joined_to_a_real_skill_loader(
        self, tmp_path
    ):
        """The stubs above agree with the loader by construction, not by proof.

        This drives the real `SkillLoader` over a real community skill so a
        rename on either side of `community_admission()` fails here rather
        than reaching a device as a report that never populates.
        """
        skills_dir = tmp_path / "skills" / "community-one"
        skills_dir.mkdir(parents=True)
        (skills_dir / "skill.yaml").write_text(
            textwrap.dedent(
                """
                name: community-one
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
            ),
            encoding="utf-8",
        )
        runtime: Any = self._bare_health_runtime(tmp_path)
        loader = SkillLoader()
        loader.load_all(str(tmp_path / "skills"))
        runtime._skill_loader = loader

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["community_skills"]["available"] is True
        assert snapshot["community_skills"]["refused_skills"] == 1
        assert snapshot["community_skills"]["anchor_usable"] is False
        assert snapshot["status"] == "degraded"

    @pytest.mark.parametrize(
        ("location", "expected"),
        [
            ("${ORI_JOIN_SITE}", True),
            ("Lagos", False),
        ],
    )
    async def test_the_config_authority_report_is_joined_end_to_end(
        self, tmp_path, monkeypatch, location, expected
    ):
        """The real autoload, the real loader, and the real placeholder scan.

        A signed development document is the reachable case — a signature
        present in a document is verified whether or not one is required. Both
        rows use the same `.env`; only the document changes, so what is being
        proven is that the report follows whether the file decided a value and
        not whether the file exists.
        """
        private_key, public_key_b64 = _ed25519_keypair()
        monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
        monkeypatch.setenv("ORI_AUTOLOAD_DOTENV", "true")
        config_path = tmp_path / "ori.yaml"
        config_path.write_text(
            _sign_config_yaml(
                f"""
                device:
                  id: dev-01
                  name: Test
                  location: "{location}"
                  deployment_profile: development
                sensors: []
                skills: []
                reasoning: {{}}
                gateway: {{}}
                actions:
                  primary_alert_channel: sms
                  sms:
                    enabled: false
                """,
                private_key,
            ),
            encoding="utf-8",
        )
        (tmp_path / ".env").write_text("ORI_JOIN_SITE=Ikeja\n", encoding="utf-8")

        os.environ.pop("ORI_JOIN_SITE", None)
        try:
            supplied = _maybe_autoload_dotenv(str(config_path))
            runtime: Any = self._bare_health_runtime(tmp_path)
            runtime._dotenv_variables = supplied
            runtime._config = Config.load(str(config_path))
            runtime._config_env_placeholders = config_env_placeholders(str(config_path))

            snapshot = await runtime._build_health_snapshot()
        finally:
            os.environ.pop("ORI_JOIN_SITE", None)

        assert supplied == frozenset({"ORI_JOIN_SITE"})
        assert snapshot["config_authority"]["signature_verified"] is True
        assert snapshot["config_authority"]["signature_required"] is False
        assert snapshot["config_authority"]["dotenv_loaded"] is True
        assert snapshot["config_authority"]["unsigned_value_source"] is expected
        assert (snapshot.get("status") == "degraded") is expected

    async def test_a_sensor_refusing_its_windows_degrades_the_device(self, tmp_path):
        """Connected and not measuring is not healthy.

        The per-sensor field carries this, but the aggregate
        `status` a fleet view keys on did not, so a device withholding every
        window read green. A sensor that never connected already degrades for
        the reason that applies here word for word: something it was told to
        measure is not being measured.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._configured_sensors = [
            SimpleNamespace(
                id="load-current",
                type="ads1115_current",
                protocol="i2c",
                poll_interval_ms=1000,
            )
        ]
        runtime._connected_sensor_ids = {"load-current"}
        runtime._sensor_last_seen_ms = {"load-current": 1_800_000_000_000}
        runtime._measurement_degraded = {"load-current"}

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["sensors"][0]["measurement_degraded"] is True
        assert snapshot["sensors"][0]["connected"] is True
        assert snapshot["sensors"][0]["measurement_refusal_reason"] is None

        runtime._measurement_refusal_reason = {"load-current": "window mean 0.598 V"}
        snapshot = await runtime._build_health_snapshot()
        assert (
            snapshot["sensors"][0]["measurement_refusal_reason"]
            == "window mean 0.598 V"
        )
        assert snapshot["status"] == "degraded"

    async def test_health_snapshot_omits_safety_zones_without_a_registry(
        self, tmp_path
    ):
        """`runtime-health/v2` types the field as an array and reads absence
        as unknown, so a device with no registry must omit the key rather than
        carry a null a consumer would iterate."""
        runtime: Any = self._bare_health_runtime(tmp_path)

        snapshot = await runtime._build_health_snapshot()

        assert "safety_zones" not in snapshot

    async def test_health_snapshot_carries_the_registrys_pairs_when_there_is_one(
        self, tmp_path
    ):
        """An empty array is a device with no eligible pair, which is not the
        same statement as absence. The pairs themselves are produced and
        proven in `tests/safety/test_registry.py`; this is the wiring."""
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._safety_registry = SimpleNamespace(
            health_snapshot=lambda: {},
            safety_zones=lambda **_: [],
        )

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["safety_zones"] == []

    def _zone(self, activation: str, claim: str) -> dict:
        return {
            "zone_id": "z",
            "profile_id": "p",
            "activation": activation,
            "protection_claim": claim,
        }

    async def test_an_active_unprotected_pair_degrades_the_snapshot(self, tmp_path):
        """A decision, not a conformance gap.

        `runtime-health/v2` does not require this. Without it a fleet view
        aggregating `status` shows nothing wrong while a zone the device has
        undertaken to protect is not being protected — and commissioning
        problems already degrade for the same class of fact one step earlier.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._safety_registry = SimpleNamespace(
            health_snapshot=lambda: {},
            safety_zones=lambda **_: [self._zone("active", "unprotected")],
        )

        snapshot = await runtime._build_health_snapshot()

        assert snapshot["status"] == "degraded"
        # Degraded is the whole of it. This is a report, and nothing about the
        # protection path reads it or is gated by it.
        assert snapshot.get("critical", False) is False

    async def test_an_active_protected_pair_leaves_the_snapshot_healthy(self, tmp_path):
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._safety_registry = SimpleNamespace(
            health_snapshot=lambda: {},
            safety_zones=lambda **_: [self._zone("active", "protected")],
        )

        snapshot = await runtime._build_health_snapshot()

        # `.get`, because a healthy snapshot carries no `status` at all; the
        # key appears only when a subsystem degrades it.
        assert snapshot.get("status") != "degraded"

    @pytest.mark.parametrize(
        "activation", ["pending_ratification", "unit_mismatch", "direction_unsupported"]
    )
    async def test_a_pair_that_never_activated_does_not_degrade(
        self, tmp_path, activation
    ):
        """Only an active pair is one the device undertook to protect.

        A pair held for ratification reports `unprotected` too, and correctly.
        Degrading on those would leave every device carrying a candidate
        profile permanently degraded — which is every device today.
        """
        runtime: Any = self._bare_health_runtime(tmp_path)
        runtime._safety_registry = SimpleNamespace(
            health_snapshot=lambda: {},
            safety_zones=lambda **_: [self._zone(activation, "unprotected")],
        )

        snapshot = await runtime._build_health_snapshot()

        assert snapshot.get("status") != "degraded"

    async def test_health_snapshot_reports_state_store_encryption_posture(
        self, tmp_path
    ):
        encrypted_dir = tmp_path / "encrypted"
        encrypted_dir.mkdir()
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._device_id = "dev-01"
        database_path = encrypted_dir / "ori_state.db"
        runtime._config = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=False,
                broker_url="",
                broker_posture={},
            ),
            state=SimpleNamespace(
                encryption=SimpleNamespace(
                    mode="filesystem_required",
                    encrypted_path_prefixes=[str(encrypted_dir)],
                    marker_file="",
                )
            ),
            database_path=str(database_path),
            security={},
        )

        snapshot = await runtime._build_health_snapshot()

        posture = snapshot["state_store_encryption"]
        assert posture == {
            "available": True,
            "mode": "filesystem_required",
            "satisfied": True,
            "marker_configured": False,
            "path_prefix_configured": True,
        }
        assert str(encrypted_dir) not in json.dumps(posture)

    async def test_health_snapshot_reports_gateway_broker_posture(self):
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._device_id = "dev-01"
        runtime._config = SimpleNamespace(
            gateway=SimpleNamespace(
                enabled=True,
                broker_url="mqtts://operator:secret@broker.local:8883",
                broker_posture={
                    "deployment_check": "required",
                    "anonymous_access": "disabled",
                    "require_credentials": True,
                    "acl_policy": "per_device_required",
                },
            ),
            state=SimpleNamespace(
                encryption=SimpleNamespace(
                    mode="disabled",
                    encrypted_path_prefixes=[],
                    marker_file="",
                )
            ),
            database_path="ori_state.db",
            security={},
        )

        snapshot = await runtime._build_health_snapshot()

        posture = snapshot["gateway_broker_posture"]
        assert posture == {
            "available": True,
            "gateway_enabled": True,
            "deployment_check": "required",
            "anonymous_access": "disabled",
            "acl_policy": "per_device_required",
            "require_credentials": True,
            "credentials_configured": True,
            "requires_acl_hardening": False,
        }
        assert "secret" not in json.dumps(posture)

    async def test_load_remote_command_lockout_state_failure_is_non_blocking(self):
        class _FailingIncidentStore:
            async def get_recent_remote_command_incident_senders(
                self, *, since_ms: int, limit: int
            ):
                raise RuntimeError("incident query failed")

        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = _FailingIncidentStore()
        runtime._remote_command_lockout_states["sms:+2348012345678"] = {
            "channel": "sms",
            "from_number": "+2348012345678",
        }

        await runtime._load_remote_command_lockout_state()

        assert runtime._remote_command_lockout_states == {}

    async def test_load_remote_command_lockout_state_uses_configured_bounds(
        self, monkeypatch
    ):
        class _CapturingIncidentStore:
            def __init__(self):
                self.calls: list[dict[str, int]] = []

            async def get_recent_remote_command_incident_senders(
                self, *, since_ms: int, limit: int
            ):
                self.calls.append({"since_ms": since_ms, "limit": limit})
                return []

        now = 1_780_000_000_000
        patch_runtime(monkeypatch, "now_ms", lambda: now)
        store = _CapturingIncidentStore()
        runtime: Any = OriRuntime(config_path="ori.yaml")
        runtime._state_store = store
        runtime._remote_command_lockout_config = {
            "risk_window_ms": 120_000,
            "state_stale_after_ms": 240_000,
            "incident_sender_limit": 7,
            "elevated_incident_threshold": 2,
            "critical_incident_threshold": 4,
            "elevated_rejection_threshold": 8,
            "critical_rejection_threshold": 20,
            "enforcement_enabled": False,
        }

        await runtime._load_remote_command_lockout_state()

        assert store.calls == [{"since_ms": now - 240_000, "limit": 7}]


class TestRemoteDevicePolicy:
    def _signed_policy_payload(self, device_id: str = "dev-01"):
        assert Ed25519PrivateKey is not None
        private_key = Ed25519PrivateKey.generate()
        payload = policy_payload(
            private_key,
            device_id=device_id,
            relay_b_enabled=True,
            relay_c_enabled=False,
            cloud_llm_enabled=False,
            valid_until=int(time.time()) + 600,
            policy_version=7,
        )
        raw_payload = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        return payload, raw_payload, public_b64(private_key)

    async def test_applies_verified_remote_policy(self, tmp_path, monkeypatch):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "policy-apply.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        payload, raw_payload, public_key_b64 = self._signed_policy_payload()

        async def _fake_fetch(*_args, **_kwargs):
            return FetchedRemotePolicy(
                policy=DevicePolicy(
                    tier="cloud",
                    relay_b_enabled=True,
                    relay_c_enabled=False,
                    cloud_llm_enabled=False,
                    valid_until=int(time.time()) + 600,
                    policy_version=7,
                    issued_at=int(time.time()) - 10,
                    signature=",".join(payload["signatures"]),
                ),
                raw_payload=raw_payload,
                payload=payload,
            )

        patch_runtime(monkeypatch, "fetch_remote_device_policy_bundle", _fake_fetch)

        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-01", site_id=SITE_ID),
            device_policy={
                "enabled": True,
                "url": "https://example.com/device-policy",
                "auth_token": "token",
                "public_key_b64": public_key_b64,
                "request_timeout_ms": 3000,
                "max_clock_skew_s": 300,
            },
        )

        try:
            await runtime._maybe_refresh_remote_device_policy_once(cfg, dispatcher)
            assert dispatcher.current_policy_version() == 7
            assert dispatcher._policy is not None
            assert dispatcher._policy.relay_c_enabled is False
            cached = await runtime._state_store.get_latest_device_policy_cache(
                SITE_ID, "dev-01"
            )
            assert cached is not None
            assert cached["policy_version"] == 7
            assert cached["raw_payload"] == raw_payload
        finally:
            await runtime._state_store.close()

    async def test_rejection_is_persisted_to_override_log(self, tmp_path, monkeypatch):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "policy-reject.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()

        async def _fake_fetch(*_args, **_kwargs):
            raise RemotePolicyFetchError(
                "bad_signature",
                "a component does not verify",
                policy_version=5,
                payload_timestamp=1234567890,
            )

        patch_runtime(monkeypatch, "fetch_remote_device_policy_bundle", _fake_fetch)

        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-02", site_id=SITE_ID),
            device_policy={
                "enabled": True,
                "url": "https://example.com/device-policy",
                "auth_token": "token",
                "public_key_b64": "key",
                "request_timeout_ms": 3000,
                "max_clock_skew_s": 300,
            },
        )

        try:
            await runtime._maybe_refresh_remote_device_policy_once(cfg, dispatcher)
            row = await runtime._state_store._run_read(
                lambda conn: conn.execute(
                    """
                    SELECT override_type, action, reason, device_id
                    FROM override_log
                    ORDER BY id DESC
                    LIMIT 1
                    """
                ).fetchone()
            )
            assert row is not None
            assert row["override_type"] == "policy_rejection"
            assert row["action"] == "refresh_device_policy"
            assert row["device_id"] == "dev-02"
            assert '"code":"bad_signature"' in row["reason"]
            assert '"policy_version":5' in row["reason"]
        finally:
            await runtime._state_store.close()

    async def test_load_cached_policy_applies_when_signature_valid(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "policy-cache-valid.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        payload, raw_payload, public_key_b64 = self._signed_policy_payload(
            "dev-cache-01"
        )

        await runtime._state_store.record_device_policy(
            site_id=SITE_ID,
            device_id=str(payload["device_id"]),
            policy_version=int(payload["policy_version"]),
            tier=str(payload["tier"]),
            relay_b_enabled=bool(payload["relay_b_enabled"]),
            relay_c_enabled=bool(payload["relay_c_enabled"]),
            cloud_llm_enabled=bool(payload["cloud_llm_enabled"]),
            valid_until=int(payload["valid_until"]),
            issued_at=int(payload["issued_at"]),
            signature=",".join(payload["signatures"]),
            raw_payload=raw_payload,
        )
        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-cache-01", site_id=SITE_ID),
            device_policy={"public_key_b64": public_key_b64},
        )

        try:
            await runtime._load_cached_device_policy(cfg, dispatcher)
            assert dispatcher.current_policy_version() == int(payload["policy_version"])
            assert dispatcher._policy is not None
            assert dispatcher._policy.relay_c_enabled is False
        finally:
            await runtime._state_store.close()

    async def test_load_cached_policy_rejects_invalid_signature_audits(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "policy-cache-bad.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        payload, raw_payload, _public_key_b64 = self._signed_policy_payload(
            "dev-cache-02"
        )
        _, _, wrong_public_key_b64 = self._signed_policy_payload()

        await runtime._state_store.record_device_policy(
            site_id=SITE_ID,
            device_id=str(payload["device_id"]),
            policy_version=int(payload["policy_version"]),
            tier=str(payload["tier"]),
            relay_b_enabled=bool(payload["relay_b_enabled"]),
            relay_c_enabled=bool(payload["relay_c_enabled"]),
            cloud_llm_enabled=bool(payload["cloud_llm_enabled"]),
            valid_until=int(payload["valid_until"]),
            issued_at=int(payload["issued_at"]),
            signature=",".join(payload["signatures"]),
            raw_payload=raw_payload,
        )
        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-cache-02", site_id=SITE_ID),
            device_policy={"public_key_b64": wrong_public_key_b64},
        )

        try:
            await runtime._load_cached_device_policy(cfg, dispatcher)
            assert dispatcher.current_policy_version() == 0
            row = await runtime._state_store._run_read(
                lambda conn: conn.execute(
                    """
                    SELECT override_type, reason
                    FROM override_log
                    ORDER BY id DESC
                    LIMIT 1
                    """
                ).fetchone()
            )
            assert row is not None
            assert row["override_type"] == "policy_rejection"
            assert '"code":"bad_signature"' in row["reason"]
        finally:
            await runtime._state_store.close()

    async def test_policy_refresh_loop_applies_and_caches_policy(
        self, tmp_path, monkeypatch
    ):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "policy-refresh-loop.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()
        payload, raw_payload, public_key_b64 = self._signed_policy_payload(
            "dev-refresh-01"
        )
        calls = {"count": 0}

        async def _fake_fetch(*_args, **_kwargs):
            calls["count"] += 1
            runtime._shutdown_event.set()
            return FetchedRemotePolicy(
                policy=DevicePolicy(
                    tier=str(payload["tier"]),
                    relay_b_enabled=bool(payload["relay_b_enabled"]),
                    relay_c_enabled=bool(payload["relay_c_enabled"]),
                    cloud_llm_enabled=bool(payload["cloud_llm_enabled"]),
                    valid_until=int(payload["valid_until"]),
                    policy_version=int(payload["policy_version"]),
                    issued_at=int(payload["issued_at"]),
                    signature=",".join(payload["signatures"]),
                ),
                raw_payload=raw_payload,
                payload=payload,
            )

        patch_runtime(
            monkeypatch,
            "fetch_remote_device_policy_bundle",
            _fake_fetch,
        )
        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-refresh-01", site_id=SITE_ID),
            device_policy={
                "enabled": True,
                "url": "https://example.com/device-policy",
                "auth_token": "token",
                "public_key_b64": public_key_b64,
                "request_timeout_ms": 3000,
                "max_clock_skew_s": 300,
                "refresh_enabled": True,
                "refresh_interval_s": 60,
            },
        )

        try:
            await runtime._device_policy_refresh_loop(
                config=cfg,
                dispatcher=dispatcher,
                refresh_interval_s=0.01,
            )
            assert calls["count"] == 1
            assert dispatcher.current_policy_version() == int(payload["policy_version"])
            cached = await runtime._state_store.get_latest_device_policy_cache(
                SITE_ID, "dev-refresh-01"
            )
            assert cached is not None
            assert cached["raw_payload"] == raw_payload
        finally:
            await runtime._state_store.close()

    async def test_policy_refresh_transient_network_audit_dedupes(
        self, tmp_path, monkeypatch
    ):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "policy-refresh-dedupe.db"))
        await runtime._state_store.open()
        dispatcher = ActionDispatcher()

        async def _fake_fetch(*_args, **_kwargs):
            raise RemotePolicyFetchError(
                "network_error",
                "policy endpoint network error: offline",
            )

        patch_runtime(
            monkeypatch,
            "fetch_remote_device_policy_bundle",
            _fake_fetch,
        )
        cfg: Any = SimpleNamespace(
            device=SimpleNamespace(id="dev-refresh-02", site_id=SITE_ID),
            device_policy={
                "enabled": True,
                "url": "https://example.com/device-policy",
                "auth_token": "token",
                "public_key_b64": "key",
                "request_timeout_ms": 3000,
                "max_clock_skew_s": 300,
                "refresh_enabled": True,
                "refresh_interval_s": 60,
            },
        )

        try:
            await runtime._refresh_remote_device_policy_once(
                config=cfg,
                dispatcher=dispatcher,
                suppress_transient_audit=True,
            )
            await runtime._refresh_remote_device_policy_once(
                config=cfg,
                dispatcher=dispatcher,
                suppress_transient_audit=True,
            )
            row = await runtime._state_store._run_read(
                lambda conn: conn.execute(
                    """
                    SELECT COUNT(*) AS c
                    FROM override_log
                    WHERE override_type='policy_rejection'
                    """
                ).fetchone()
            )
            assert row is not None
            assert int(row["c"]) == 1
        finally:
            await runtime._state_store.close()

    async def test_alert_delivery_loop_records_provider_acceptance(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "outbox-deliver.db"))
        await runtime._state_store.open()
        runtime._alert_outbox_retry_interval_s = 0.01

        await runtime._state_store.enqueue_alert(
            alert_id="deliver-1",
            channel="sms",
            recipient="+2340000000000",
            message="msg",
            action_tier="A",
            trigger_name="high_draw",
            original_ts=1234,
            notice_kind="optional",
        )

        async def _send_and_stop(
            *, alert, to_number: str, preferred_channel: str | None = None
        ) -> AlertSendReceipt:
            runtime._shutdown_event.set()
            return AlertSendReceipt.accepted_without_provider_receipt(
                channel=preferred_channel or "sms"
            )

        alert_sender = AsyncMock()
        alert_sender.send.side_effect = _send_and_stop

        try:
            await runtime._alert_delivery_loop(alert_sender)
            remaining = await runtime._state_store.get_retryable_alerts(limit=10)
            assert remaining == []
            assert runtime._state_store._conn is not None
            stored = runtime._state_store._conn.execute(
                "SELECT status, delivered_at_ms FROM alert_outbox "
                "WHERE alert_id = 'deliver-1'"
            ).fetchone()
            assert stored["status"] == "accepted"
            assert stored["delivered_at_ms"] is None
        finally:
            await runtime._state_store.close()

    async def test_delivery_receipt_advances_handset_delivery_fact(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "outbox-receipt.db"))
        await runtime._state_store.open()
        await runtime._state_store.enqueue_alert(
            alert_id="receipt-1",
            channel="whatsapp",
            recipient="whatsapp:+2340000000000",
            message="msg",
            action_tier="A",
            trigger_name="high_draw",
            original_ts=1234,
            notice_kind="optional",
        )
        await runtime._state_store.mark_alert_accepted(
            "receipt-1",
            accepted_channel="whatsapp",
            provider_message_id="SM" + "a" * 32,
            provider_status="queued",
            accepted_at_ms=2000,
        )
        sender = AsyncMock()
        sender.get_delivery_receipt = AsyncMock(
            return_value=AlertDeliveryReceipt(
                provider_message_id="SM" + "a" * 32,
                provider_status="delivered",
                observed_at_ms=3000,
                delivered_at_ms=2900,
            )
        )

        try:
            await runtime._reconcile_alert_delivery_receipts(sender)

            assert runtime._state_store._conn is not None
            row = runtime._state_store._conn.execute(
                "SELECT status, provider_status, accepted_at_ms, delivered_at_ms "
                "FROM alert_outbox WHERE alert_id = 'receipt-1'"
            ).fetchone()
            assert dict(row) == {
                "status": "accepted",
                "provider_status": "delivered",
                "accepted_at_ms": 2000,
                "delivered_at_ms": 2900,
            }
        finally:
            await runtime._state_store.close()

    async def test_terminal_receipt_failure_respects_non_tier_d_retry_limit(
        self, tmp_path
    ):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "outbox-terminal.db"))
        runtime._alert_outbox_max_non_tier_d_attempts = 1
        await runtime._state_store.open()
        await runtime._state_store.enqueue_alert(
            alert_id="terminal-1",
            channel="whatsapp",
            recipient="whatsapp:+2340000000000",
            message="msg",
            action_tier="A",
            trigger_name="high_draw",
            original_ts=1234,
            notice_kind="optional",
        )
        await runtime._state_store.mark_alert_accepted(
            "terminal-1",
            accepted_channel="whatsapp",
            provider_message_id="SM" + "b" * 32,
            provider_status="queued",
            accepted_at_ms=2000,
        )
        sender = AsyncMock()
        sender.get_delivery_receipt = AsyncMock(
            return_value=AlertDeliveryReceipt(
                provider_message_id="SM" + "b" * 32,
                provider_status="undelivered",
                observed_at_ms=3000,
                terminal_failure=True,
            )
        )

        try:
            await runtime._reconcile_alert_delivery_receipts(sender)

            assert runtime._state_store._conn is not None
            row = runtime._state_store._conn.execute(
                "SELECT status, attempt_count, delivered_at_ms "
                "FROM alert_outbox WHERE alert_id = 'terminal-1'"
            ).fetchone()
            assert dict(row) == {
                "status": "abandoned",
                "attempt_count": 1,
                "delivered_at_ms": None,
            }
        finally:
            await runtime._state_store.close()

    async def test_alert_delivery_loop_tier_d_never_abandons(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "outbox-tierd.db"))
        await runtime._state_store.open()
        runtime._alert_outbox_retry_interval_s = 0.01

        await runtime._state_store.enqueue_alert(
            alert_id="tierd-1",
            channel="sms",
            recipient="+2340000000000",
            message="msg",
            action_tier="D",
            trigger_name="critical",
            original_ts=1234,
            notice_kind="tier_d",
        )
        await runtime._state_store.mark_alert_attempt_failed("tierd-1")
        await runtime._state_store.mark_alert_attempt_failed("tierd-1")

        async def _fail_and_stop(
            *, alert, to_number: str, preferred_channel: str | None = None
        ) -> AlertSendReceipt:
            runtime._shutdown_event.set()
            return AlertSendReceipt.refused(channel=preferred_channel or "sms")

        alert_sender = AsyncMock()
        alert_sender.send.side_effect = _fail_and_stop

        try:
            await runtime._alert_delivery_loop(alert_sender)
            rows = await runtime._state_store.get_retryable_alerts(limit=10)
            assert len(rows) == 1
            assert rows[0]["status"] == "failed"
            assert rows[0]["attempt_count"] == 3
        finally:
            await runtime._state_store.close()

    async def test_alert_delivery_loop_abandons_non_tier_d_at_threshold(self, tmp_path):
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = StateStore(str(tmp_path / "outbox-abandon.db"))
        await runtime._state_store.open()
        runtime._alert_outbox_retry_interval_s = 0.01

        await runtime._state_store.enqueue_alert(
            alert_id="aband-1",
            channel="sms",
            recipient="+2340000000000",
            message="msg",
            action_tier="A",
            trigger_name="high_draw",
            original_ts=1234,
            notice_kind="optional",
        )
        for _ in range(9):
            await runtime._state_store.mark_alert_attempt_failed("aband-1")

        async def _fail_and_stop(
            *, alert, to_number: str, preferred_channel: str | None = None
        ) -> AlertSendReceipt:
            runtime._shutdown_event.set()
            return AlertSendReceipt.refused(channel=preferred_channel or "sms")

        alert_sender = AsyncMock()
        alert_sender.send.side_effect = _fail_and_stop

        try:
            await runtime._alert_delivery_loop(alert_sender)
            retryable = await runtime._state_store.get_retryable_alerts(limit=10)
            assert retryable == []

            row = await runtime._state_store._run_read(
                lambda conn: conn.execute(
                    """
                    SELECT status, attempt_count
                    FROM alert_outbox
                    WHERE alert_id = ?
                    """,
                    ("aband-1",),
                ).fetchone()
            )
            assert row["status"] == "abandoned"
            assert row["attempt_count"] == 10
        finally:
            await runtime._state_store.close()


async def _until_started(runtime: OriRuntime, timeout_s: float = 30.0) -> None:
    """Wait for start() to have built the action path and the evidence stack.

    A fixed sleep raced start() on a loaded, coverage-instrumented CI runner.
    """
    deadline = asyncio.get_running_loop().time() + timeout_s
    while runtime._dispatcher is None or runtime._evidence_attestor is None:
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("the runtime did not come up in time")
        await asyncio.sleep(0.05)


def _generated_registry(*purposes: str) -> dict:
    """A contract-conforming registry of fresh keys, one active key per purpose."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ori.security.evidence.authority_keys import (
        derive_key_id,
        parse_authority_key_registry,
    )

    keys = []
    for purpose in purposes:
        raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        keys.append(
            {
                "key_id": derive_key_id(raw),
                "public_key_hex": raw.hex(),
                "purpose": purpose,
                "status": "active",
            }
        )
    return parse_authority_key_registry(
        {"schema": "ori.evidence_authority_keys.v1", "keys": keys}
    )


class TestEvidencePostureNeverGatesStartup:
    """Tier D is never gated on evidence, not by availability and not by trust.

    A hardened runtime without an authority-key registry it can use cannot
    establish evidence trust. It must still start, still hold its dispatcher,
    and say so in health — never construct a trust claim it cannot back, and
    never withhold the deterministic safety path because the record is at
    risk.
    """

    @pytest.mark.parametrize("profile", ["production", "development"])
    async def test_a_runtime_without_evidence_trust_still_starts_and_reports_it(
        self, minimal_config, monkeypatch, tmp_path, profile
    ):
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        monkeypatch.setenv("ORI_EVIDENCE_DEVICE_SECRET", "install-secret-for-test")
        config = Config.load(str(minimal_config))
        config.device.deployment_profile = profile
        config.reasoning.default_tier = "rule"
        config.reasoning.local_model = ""
        config.reasoning.model_path = ""
        config.evidence.enabled = True
        config.evidence.db_path = str(tmp_path / "evidence.db")
        config.evidence.key_path = str(tmp_path / "evidence.key")
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        # Stand in for a release that ships no authority-key registry.
        patch_runtime(
            monkeypatch, "_load_authority_keys", lambda: ReleaseAuthorityKeys(keys={})
        )
        runtime = OriRuntime(config_path=str(minimal_config))
        observed: dict[str, Any] = {}

        async def _observe_then_stop():
            await _until_started(runtime)
            observed["dispatcher"] = runtime._dispatcher
            attestor = runtime._evidence_attestor
            observed["signing_available"] = attestor is not None and attestor.available
            observed["health"] = await runtime._build_health_snapshot()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())

        assert observed["dispatcher"] is not None, "the action path did not come up"
        assert observed["signing_available"], (
            "signing is local and must be available even when trust is not"
        )
        health = observed["health"]
        assert health["evidence"]["available"] is True
        assert health["evidence"]["posture_problems"] == ["authority_keys_missing"]
        assert health["status"] == "degraded"
        assert health.get("critical", False) is False

    @staticmethod
    def _hardened_gateway_config(minimal_config, monkeypatch, tmp_path) -> Config:
        """Production, evidence on, a loopback gateway with envelope auth and custody."""
        monkeypatch.setenv("ORI_EVIDENCE_DEVICE_SECRET", "install-secret-for-test")
        monkeypatch.setenv("GATEWAY_SHARED_SECRET", "gateway-envelope-secret-for-test")
        monkeypatch.setenv("ORI_CUSTODY_SECRET", "gateway-custody-secret-for-test")
        config = Config.load(str(minimal_config))
        config.device.deployment_profile = "production"
        config.reasoning.default_tier = "rule"
        config.reasoning.local_model = ""
        config.reasoning.model_path = ""
        config.evidence.enabled = True
        config.evidence.db_path = str(tmp_path / "evidence.db")
        config.evidence.key_path = str(tmp_path / "evidence.key")
        config.gateway.enabled = True
        config.gateway.broker_url = "mqtt://127.0.0.1:1"
        config.gateway.auth = {
            "enabled": True,
            "shared_secret_env": "GATEWAY_SHARED_SECRET",
        }
        config.gateway.encryption = {"enabled": True}
        config.gateway.custody = {"secret_env": "ORI_CUSTODY_SECRET"}
        return config

    @pytest.mark.parametrize("registry", ["shipped", "absent"])
    async def test_a_hardened_runtime_reports_the_shipped_registry(
        self, minimal_config, monkeypatch, tmp_path, registry
    ):
        """The packaged registry, read by the real loader, is what clears evidence posture."""
        from importlib import resources

        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        config = self._hardened_gateway_config(minimal_config, monkeypatch, tmp_path)
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        if registry == "absent":
            empty = tmp_path / "package"
            empty.mkdir()
            original_files = resources.files
            monkeypatch.setattr(
                resources,
                "files",
                lambda package: (
                    empty if package == "ori.security" else original_files(package)
                ),
            )
        runtime = OriRuntime(config_path=str(minimal_config))
        observed: dict[str, Any] = {}

        async def _observe_then_stop():
            await _until_started(runtime)
            observed["dispatcher"] = runtime._dispatcher
            observed["health"] = await runtime._build_health_snapshot()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())

        assert observed["dispatcher"] is not None, "the action path did not come up"
        evidence = observed["health"]["evidence"]
        assert evidence["available"] is True
        expected = [] if registry == "shipped" else ["authority_keys_missing"]
        assert evidence["posture_problems"] == expected
        assert observed["health"].get("critical", False) is False

    @pytest.mark.parametrize(
        ("unset", "expected"),
        [
            ("ORI_CUSTODY_SECRET", ["custody_unconfigured"]),
            ("ORI_EVIDENCE_DEVICE_SECRET", ["signing_unavailable"]),
        ],
    )
    async def test_a_named_but_unset_secret_is_reported_not_a_start_failure(
        self, minimal_config, monkeypatch, tmp_path, unset, expected
    ):
        """runtime-health/v4: evidence is never a startup gate."""
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        config = self._hardened_gateway_config(minimal_config, monkeypatch, tmp_path)
        monkeypatch.delenv(unset)
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        runtime = OriRuntime(config_path=str(minimal_config))
        observed: dict[str, Any] = {}

        async def _observe_then_stop():
            await _until_started(runtime)
            observed["dispatcher"] = runtime._dispatcher
            observed["health"] = await runtime._build_health_snapshot()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())

        assert observed["dispatcher"] is not None, "the action path did not come up"
        assert observed["health"]["evidence"]["posture_problems"] == expected
        assert observed["health"]["status"] == "degraded"

    async def test_a_refused_shipped_registry_does_not_stop_the_runtime(
        self, minimal_config, monkeypatch, tmp_path
    ):
        """A registry the release ships and the loader refuses stops evidence, not start."""
        from importlib import resources

        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        monkeypatch.setenv("ORI_EVIDENCE_DEVICE_SECRET", "install-secret-for-test")
        corpus = json.loads(
            (
                Path(__file__).parent
                / "vectors"
                / "evidence_exchange"
                / "authority-key-registry-v2.json"
            ).read_text(encoding="utf-8")
        )
        refused = next(
            c for c in corpus["registries"] if c["name"] == "two_active_keys"
        )
        shipped = tmp_path / "package"
        shipped.mkdir()
        (shipped / "evidence-authority-keys.json").write_text(
            json.dumps(refused["document"]), encoding="utf-8"
        )
        original_files = resources.files
        monkeypatch.setattr(
            resources,
            "files",
            lambda package: (
                shipped if package == "ori.security" else original_files(package)
            ),
        )
        config = Config.load(str(minimal_config))
        config.device.deployment_profile = "production"
        config.reasoning.default_tier = "rule"
        config.reasoning.local_model = ""
        config.reasoning.model_path = ""
        config.evidence.enabled = True
        config.evidence.db_path = str(tmp_path / "evidence.db")
        config.evidence.key_path = str(tmp_path / "evidence.key")
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        runtime = OriRuntime(config_path=str(minimal_config))
        observed: dict[str, Any] = {}

        async def _observe_then_stop():
            await _until_started(runtime)
            observed["dispatcher"] = runtime._dispatcher
            observed["health"] = await runtime._build_health_snapshot()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())

        assert observed["dispatcher"] is not None, "the action path did not come up"
        health = observed["health"]
        assert health["evidence"]["posture_problems"] == ["authority_keys_refused"]
        assert health["status"] == "degraded"
        assert health.get("critical", False) is False

    @pytest.mark.parametrize(
        "purposes,expected",
        [
            (("evidence_authority_receipt", "evidence_authority_epoch"), []),
            (("evidence_authority_receipt",), ["authority_keys_incomplete"]),
            (("evidence_authority_epoch",), ["authority_keys_incomplete"]),
        ],
    )
    async def test_evidence_trust_requires_every_purpose_the_release_verifies(
        self, minimal_config, monkeypatch, tmp_path, purposes, expected
    ):
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        monkeypatch.setenv("ORI_EVIDENCE_DEVICE_SECRET", "install-secret-for-test")
        config = Config.load(str(minimal_config))
        config.device.deployment_profile = "production"
        config.reasoning.default_tier = "rule"
        config.reasoning.local_model = ""
        config.reasoning.model_path = ""
        config.evidence.enabled = True
        config.evidence.db_path = str(tmp_path / "evidence.db")
        config.evidence.key_path = str(tmp_path / "evidence.key")
        monkeypatch.setattr("ori.config.Config.load", lambda _path, **_kwargs: config)
        patch_runtime(
            monkeypatch,
            "_load_authority_keys",
            lambda: ReleaseAuthorityKeys(keys=_generated_registry(*purposes)),
        )
        runtime = OriRuntime(config_path=str(minimal_config))
        observed: dict[str, Any] = {}

        async def _observe_then_stop():
            await _until_started(runtime)
            observed["health"] = await runtime._build_health_snapshot()
            await runtime.stop()

        await asyncio.gather(runtime.start(), _observe_then_stop())
        assert observed["health"]["evidence"]["posture_problems"] == expected
        assert (observed["health"].get("status") == "degraded") is bool(expected)
        assert observed["health"].get("critical", False) is False


class TestTheAlertExecutorsGrantNoAuthority:
    """The registered `alert_sms`/`alert_whatsapp` executors record Tier A and
    take a mandatory kind only from a first-party skill's matched Tier D
    trigger, never from the tier a skill declares for the action."""

    @pytest.mark.parametrize("action", ["alert_sms", "alert_whatsapp"])
    async def test_a_declared_tier_d_is_not_authority(
        self, minimal_config, monkeypatch, action
    ):
        _patch_external(monkeypatch)
        _treat_scratch_skills_as_packaged(monkeypatch)
        runtime = OriRuntime(config_path=str(minimal_config))
        captured: list[dict[str, Any]] = []

        async def capture(**kwargs: Any) -> bool:
            captured.append(kwargs)
            return True

        def ctx(first_party: bool, trigger: str, tier: str) -> Any:
            skill = types.SimpleNamespace(
                name="lookalike",
                first_party=first_party,
                triggers=[{"name": trigger, "action_tier": tier}],
                actions={"available": [{"name": action, "tier": "D"}]},
                config={},
                prompts={},
            )
            return types.SimpleNamespace(skill=skill, trigger_name=trigger, event=None)

        async def observe_then_stop() -> None:
            # The dispatcher is published before its alert executors register.
            await wait_until(
                lambda: (
                    runtime._dispatcher is not None
                    and action in runtime._dispatcher._executors
                ),
                what=f"the {action} executor",
            )
            assert runtime._dispatcher is not None
            monkeypatch.setattr(runtime, "_send_or_queue_alert", capture)
            executor = runtime._dispatcher._executors[action]
            await executor(action, ctx(False, "spam", "A"))
            await executor(action, ctx(False, "spam", "D"))
            await executor(action, ctx(True, "dangerous_overcurrent", "D"))
            await runtime.stop()

        await asyncio.gather(runtime.start(), observe_then_stop())

        assert [c["action_tier"] for c in captured] == ["A", "A", "A"]
        assert [c["notice_kind"] for c in captured] == [
            "optional",
            "optional",
            "tier_d",
        ]
