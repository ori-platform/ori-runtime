# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import importlib
import logging
import sys
import textwrap
import types
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from ori.actions.alert_delivery import AlertSendReceipt
from ori.runtime import OriRuntime
from tests.conftest import run_runtime_full_startup
from tests.waiting import DEADLINE_S


def _patch_external(monkeypatch):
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


def _write_runtime_config(tmp_path: Path, hal_block: str = "") -> Path:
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
        textwrap.dedent(
            f"""\
            device:
              id: watchdog-test-01
              name: Watchdog Test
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
            {hal_block}
            skills_dir: {str(tmp_path / "skills")}
            """
        ),
        encoding="utf-8",
    )
    return cfg


@pytest.mark.asyncio
async def test_disabled_by_default(tmp_path: Path, monkeypatch):
    _patch_external(monkeypatch)
    cfg = _write_runtime_config(tmp_path)
    runtime = OriRuntime(config_path=str(cfg))

    mocked_external_loop = AsyncMock()
    monkeypatch.setattr(runtime, "_external_watchdog_loop", mocked_external_loop)

    # An absence cannot be waited for, so this waits for the end of startup:
    # if the external watchdog loop were going to be started, it would have
    # been by then.
    await run_runtime_full_startup(runtime)
    assert mocked_external_loop.await_count == 0


@pytest.mark.asyncio
async def test_enabled_starts_loop(monkeypatch):
    runtime = OriRuntime(config_path="ori.yaml")

    class _Pin:
        def __init__(self):
            self.on_calls = 0
            self.off_calls = 0

        def on(self):
            self.on_calls += 1

        def off(self):
            self.off_calls += 1

        def close(self):
            return None

    pin = _Pin()
    fake_gpiozero = types.SimpleNamespace(DigitalOutputDevice=lambda _pin: pin)
    monkeypatch.setitem(sys.modules, "gpiozero", fake_gpiozero)

    task = asyncio.create_task(
        runtime._external_watchdog_loop(gpio_pin=17, ping_interval_s=0.05)
    )
    await asyncio.sleep(0.2)
    runtime._shutdown_event.set()
    await asyncio.wait_for(task, timeout=DEADLINE_S)

    assert pin.on_calls >= 1
    assert pin.off_calls >= 1


@pytest.mark.asyncio
async def test_no_gpiozero_returns_and_says_so(monkeypatch, caplog):
    """Without gpiozero the loop returns, and logs an error naming the reset risk.

    Patching `builtins.__import__` did not exercise this: the loop resolves the
    module through `importlib.import_module`, which does not consult it. Where
    gpiozero was genuinely absent the test passed for that reason instead, and
    where it was present the loop ran until a shutdown event this test never
    sets — so on a Pi it hung the whole suite. Absence is now injected through
    the mechanism the loop actually uses.
    """
    runtime = OriRuntime(config_path="ori.yaml")

    real_import_module = importlib.import_module

    def _import_module(name, *args, **kwargs):
        if name == "gpiozero":
            raise ImportError("gpiozero not installed")
        return real_import_module(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _import_module)
    with caplog.at_level(logging.ERROR):
        await asyncio.wait_for(
            runtime._external_watchdog_loop(gpio_pin=17, ping_interval_s=0.01),
            timeout=5.0,
        )
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1
    assert "gpiozero is not installed" in errors[0]
    assert "BCM17" in errors[0]
