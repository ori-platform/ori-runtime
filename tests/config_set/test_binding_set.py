# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The commissioned binding decided against the configuration record, through start.

The store holds the binding's body and the record its position; only a binding
both hold licenses actuation.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from ori.config import Config, ConfigValidationError
from ori.config_set import start as start_module
from ori.config_set.location import record_directory
from ori.config_set.lock import AcceptanceLock
from ori.config_set.record import (
    BindingPosition,
    Latched,
    Record,
    Unlatched,
    encode,
    read_record,
)
from ori.runtime import OriRuntime
from ori.runtime._config_set_wiring import withhold_unlicensed
from ori.security.commissioning.loader import (
    BINDING_RELATIVE_PATH,
    CommissioningState,
    DeclaredInventory,
)
from ori.state.store import StateStore
from tests.commissioning.signing import public_key_b64
from tests.commissioning.test_runtime_startup import (
    COMMISSIONING_ANCHOR_ENV,
    DEVICE,
    SEED,
    _patch_external,
    _write_binding,
    _write_config,
)
from tests.conftest import FakeGPIODevice
from tests.package_layout import patch_runtime


def _binding_hash(tmp_path: Path) -> str:
    """The presented binding's canonical digest, as the record holds it."""
    import hashlib

    from ori.security.commissioning.binding import canonical_bytes

    envelope = json.loads((tmp_path / BINDING_RELATIVE_PATH).read_text())
    return hashlib.sha256(canonical_bytes(envelope["binding"])).hexdigest()


async def _start_and_trip(runtime: OriRuntime) -> dict[str, Any]:
    """Start, trip the relay through the dispatcher when it is licensed, then stop."""
    observed: dict[str, Any] = {}

    async def _observe() -> None:
        deadline = asyncio.get_running_loop().time() + 30.0
        while runtime._dispatcher is None or not runtime._startup_complete:
            if asyncio.get_running_loop().time() > deadline:
                raise AssertionError("the runtime did not come up in time")
            await asyncio.sleep(0.05)
        state = runtime._commissioning_state
        observed["state"] = state
        executors = runtime._dispatcher._executors
        if "trip_relay" in executors:
            await executors["trip_relay"]("trip_relay", None)
            assert runtime._commissioned_actuator is not None
            observed["trip"] = runtime._commissioned_actuator.health()["last_command"]
        await runtime.stop()

    await asyncio.gather(runtime.start(), _observe())
    return observed


@pytest.fixture
def commissioned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _patch_external(monkeypatch)
    monkeypatch.setenv(COMMISSIONING_ANCHOR_ENV, public_key_b64(SEED))
    config = _write_config(tmp_path)
    _write_binding(tmp_path)
    return config


def _hardened(monkeypatch: pytest.MonkeyPatch) -> None:
    """Production posture on the decided configuration, with a GPIO backend."""
    original = Config.load.__func__  # type: ignore[attr-defined]

    def _production(cls: type[Config], *args: object, **kwargs: object) -> Config:
        config = original(cls, *args, **kwargs)
        config.device.deployment_profile = "production"
        return config

    monkeypatch.setattr(Config, "load", classmethod(_production))
    # A recording stand-in for gpiozero: production posture drives no simulation.
    monkeypatch.setitem(
        sys.modules, "gpiozero", types.SimpleNamespace(OutputDevice=FakeGPIODevice)
    )
    patch_runtime(monkeypatch, "gpio_backend_importable", lambda: True)
    patch_runtime(monkeypatch, "gpio_backend_arbitrated", lambda: True)


async def test_a_hardened_relay_with_a_valid_binding_starts_and_actuates(
    commissioned: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _hardened(monkeypatch)
    observed = await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    assert observed["state"].in_force is not None
    assert observed["trip"]["outcome"] == "open_protected_circuit"
    assert observed["trip"]["executed"] is True
    stored = read_record(record_directory())
    assert isinstance(stored, Unlatched) and stored.accepted is not None
    assert stored.accepted.canonical_hash == _binding_hash(tmp_path)
    # Presented again at the next start, the set's accepted binding is accepted.
    again = await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    assert again["trip"]["executed"] is True
    verdict = again["state"].last_verdict
    assert (verdict.stage, verdict.reason) == ("accepted", "accepted")
    assert read_record(record_directory()) == stored


async def test_a_binding_only_the_store_holds_is_recorded_again(
    commissioned: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record with no binding position, beside the store's binding in force,
    re-admits the presented binding: a crash between the two writes, or a
    record written before bindings were recorded."""
    await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    (record_directory() / "record.json").write_bytes(
        encode(Unlatched(DEVICE, legacy_document=True))
    )
    _hardened(monkeypatch)
    observed = await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    assert observed["trip"]["executed"] is True
    stored = read_record(record_directory())
    assert isinstance(stored, Unlatched) and stored.accepted is not None
    assert stored.accepted.canonical_hash == _binding_hash(tmp_path)


async def test_the_store_is_written_before_the_record(
    commissioned: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A commit that fails after the body is retained refuses the start, and the
    next start records the binding the store already holds."""
    await _start_and_trip(OriRuntime(config_path=str(tmp_path / "ori.yaml")))
    real_commit = start_module.commit_record
    fail = {"next": False}

    def _commit(lock: AcceptanceLock, record: Record) -> None:
        if fail["next"] and isinstance(record, Unlatched) and record.accepted:
            fail["next"] = False
            raise OSError("simulated power cut at the record commit")
        real_commit(lock, record)

    monkeypatch.setattr(start_module, "commit_record", _commit)
    # A revision the store retains before the record names it.
    first = _binding_hash(tmp_path)
    _write_binding(tmp_path, binding_seq=2, supersedes="sha256:" + first)
    fail["next"] = True
    with pytest.raises(ConfigValidationError, match="simulated power cut"):
        await OriRuntime(config_path=str(commissioned)).start()
    stored = read_record(record_directory())
    assert isinstance(stored, Unlatched) and stored.accepted is not None
    assert stored.accepted.canonical_hash == first
    # The store already holds the revision the record does not yet name.
    store = StateStore(db_path=str(tmp_path / "ori_state.db"))
    await store.open()
    try:
        newest = await store.get_newest_commissioned_binding(DEVICE)
    finally:
        await store.close()
    assert newest is not None and newest["binding_seq"] == 2
    observed = await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    assert observed["trip"]["executed"] is True
    stored = read_record(record_directory())
    assert isinstance(stored, Unlatched) and stored.accepted is not None
    assert stored.accepted.binding_seq == 2


async def test_a_binding_the_record_accepts_and_the_store_lacks_is_retained(
    commissioned: Path, tmp_path: Path
) -> None:
    """A record that already accepts the presented revision, as a pending binding
    promoted once the inventory caught up, beside a store still holding the
    previous one: presenting it again writes its body to the store."""
    await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    stored = read_record(record_directory())
    assert isinstance(stored, Unlatched) and stored.accepted is not None
    first = stored.accepted
    _write_binding(tmp_path, binding_seq=2, supersedes="sha256:" + first.canonical_hash)
    revision = BindingPosition(
        2, _binding_hash(tmp_path), first.inventory_generation, first.canonical_hash
    )
    (record_directory() / "record.json").write_bytes(
        encode(dataclasses.replace(stored, accepted=revision))
    )
    observed = await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    assert observed["trip"]["executed"] is True
    store = StateStore(db_path=str(tmp_path / "ori_state.db"))
    await store.open()
    try:
        in_force = await store.get_commissioned_binding_in_force()
    finally:
        await store.close()
    assert in_force is not None and in_force["binding_seq"] == 2
    assert read_record(record_directory()) == dataclasses.replace(
        stored, accepted=revision
    )


async def test_a_binding_the_record_does_not_accept_never_drives_the_relay(
    commissioned: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The store's binding in force, and the presented file, against a record
    that accepts another binding: actuation is withheld, and hardened refuses."""
    await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    other = BindingPosition(1, "c" * 64, 1, None)
    (record_directory() / "record.json").write_bytes(
        encode(Unlatched(DEVICE, legacy_document=True, accepted=other))
    )
    observed = await _start_and_trip(OriRuntime(config_path=str(commissioned)))
    state = observed["state"]
    assert state.in_force is None and "trip" not in observed
    assert state.last_verdict.stage == "composition"
    assert state.last_verdict.reason == "not_accepted"
    assert "binding_missing" in state.problems
    _hardened(monkeypatch)
    with pytest.raises(ConfigValidationError, match="no binding in force"):
        await OriRuntime(config_path=str(commissioned)).start()


def _accepted_state(tmp_path: Path) -> CommissioningState:

    binding = type(
        "B", (), {"canonical_hash": "sha256:" + "a" * 64, "binding_seq": 1}
    )()
    state = CommissioningState(
        anchors=None,  # type: ignore[arg-type]
        inventory=DeclaredInventory(sensor_sources={}, actuators=()),
    )
    state.in_force = binding  # type: ignore[assignment]
    return state


_HELD = BindingPosition(1, "a" * 64, 1, None)


@pytest.mark.parametrize(
    ("held", "licensed", "reason"),
    [
        (Unlatched(DEVICE, legacy_document=True, accepted=_HELD), True, None),
        (
            Latched(
                DEVICE,
                provisioning=start_module.AcceptedProvisioning(2, "d" * 64),
                withdrawn=_HELD,
            ),
            False,
            "withdrawn",
        ),
        (
            Latched(
                DEVICE,
                provisioning=start_module.AcceptedProvisioning(2, "d" * 64),
                accepted=_HELD,
            ),
            False,
            "inventory_mismatch",
        ),
        (
            Latched(
                DEVICE,
                provisioning=start_module.AcceptedProvisioning(1, "d" * 64),
                accepted=_HELD,
            ),
            True,
            None,
        ),
        (
            Latched(
                DEVICE, provisioning=start_module.AcceptedProvisioning(2, "d" * 64)
            ),
            False,
            "not_accepted",
        ),
    ],
)
def test_the_latch_and_the_generation_withhold_the_binding_in_force(
    tmp_path: Path, held: Record, licensed: bool, reason: str | None
) -> None:
    """A withdrawn binding, one behind the accepted generation, and a latched
    record holding no binding position at all, each withhold actuation."""
    state = _accepted_state(tmp_path)
    withhold_unlicensed(state, held)
    assert (state.in_force is not None) is licensed
    if reason is not None:
        assert state.last_verdict is not None
        assert (state.last_verdict.stage, state.last_verdict.reason) == (
            "composition",
            reason,
        )
