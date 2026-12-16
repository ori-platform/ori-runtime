# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The start never waits on the internet probe or the startup DevicePolicy fetch.

Both are held through the real `OriRuntime.start()`: the probe in its worker
thread, as an unanswered resolver would hold it, and the fetch in its await.
Startup still completes. Until the probe answers, only local facts are
published, and nothing that reads internet reachability is told it is absent.
"""

from __future__ import annotations

import asyncio
import base64
import textwrap
import threading
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.runtime import OriRuntime
from tests.conftest import _mark_startup_complete
from tests.waiting import wait_until

_KEY_ENV = "ORI_DEVICE_POLICY_PUBLIC_KEY_B64"


def _config(tmp_path: Path) -> Path:
    cfg = tmp_path / "ori.yaml"
    cfg.write_text(
        textwrap.dedent(f"""\
            device:
              id: dev-start-01
              name: Start
              location: Test Lab
              deployment_profile: development
            sensors:
              - id: cpu
                type: cpu_percent
                protocol: psutil
                poll_interval_ms: 100
            skills: []
            reasoning:
              default_tier: rule
            actions:
              primary_alert_channel: sms
              operator_contact: "+2348000000001"
              whatsapp:
                enabled: false
              sms:
                enabled: false
            device_policy:
              enabled: true
              refresh_enabled: true
              refresh_interval_s: 3600
              url: "https://policy.invalid/devices/dev-start-01/policy"
              auth_token: "token"
              public_key_b64: "${{{_KEY_ENV}}}"
            database:
              path: {tmp_path / "ori_state.db"}
            logging:
              file: {tmp_path / "ori.log"}
            """),
        encoding="utf-8",
    )
    return cfg


class _HeldProbe:
    """The probe's worker thread, blocked as an unanswered resolver blocks it."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.answer = True

    def __call__(self, *_: Any) -> bool:
        self.entered.set()
        self.release.wait(timeout=60)
        return self.answer


async def test_the_start_finishes_while_the_probe_and_the_policy_fetch_are_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    monkeypatch.setenv(_KEY_ENV, base64.b64encode(key).decode())
    monkeypatch.chdir(tmp_path)
    probe = _HeldProbe()
    monkeypatch.setattr(
        "ori.reasoning.capability_posture.probe_internet_available", probe
    )
    fetch_entered = asyncio.Event()
    fetches = 0

    async def held_fetch(*_: Any, **__: Any) -> Any:
        nonlocal fetches
        fetches += 1
        fetch_entered.set()
        await asyncio.Event().wait()  # until stop() cancels it

    monkeypatch.setattr(
        "ori.runtime._device_policy.fetch_remote_device_policy_bundle", held_fetch
    )

    runtime: Any = OriRuntime(config_path=str(_config(tmp_path)))
    complete = _mark_startup_complete(runtime)
    task = asyncio.ensure_future(runtime.start())
    try:
        await asyncio.wait_for(complete.wait(), timeout=60)
        assert not task.done()
        await wait_until(probe.entered.is_set, what="the probe to be held")
        await wait_until(fetch_entered.is_set, what="the policy fetch to be held")

        # Local facts only, before the probe answers.
        posture = runtime._elevator.get_capability_posture()
        assert posture is not None and posture.internet_available is False
        assert runtime._dispatcher._capability_posture is posture
        # Internet reachability is not reported absent where it decides a channel.
        assert runtime._alert_sender._capability_posture is None
        health = (await runtime._build_health_snapshot())["capability_posture"]
        assert health == {"state": "starting", "available": False}
        # No verified policy yet: none was cached, and the fetch has not returned.
        assert runtime._dispatcher.current_policy_version() is None

        probe.release.set()
        await wait_until(
            lambda: runtime._alert_sender._capability_posture is not None,
            what="the probed snapshot to reach the alert sender",
        )
        probed = runtime._alert_sender._capability_posture
        assert probed is not None and probed.internet_available is True
        health = (await runtime._build_health_snapshot())["capability_posture"]
        assert health["state"] == "available"
        # One task: the refresh loop does not fetch while the startup fetch runs.
        assert fetches == 1
    finally:
        probe.release.set()
        await runtime.stop()
        await asyncio.wait_for(task, timeout=60)
