# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""A firmware identity's lifecycle writes change that device's rows only.

Two devices share a capability hash and both are approved and confirmed; a
third is registered and not yet approved. Each test acts on one device and
checks that every row of another, in every firmware identity table, is
exactly what it was.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from ori.state.store import StateStore

ONE, TWO, PENDING = "ori-edge-keyed-01", "ori-edge-keyed-02", "ori-edge-keyed-03"
CAP = "sha256:" + "cc" * 32
CAP_NEW = "sha256:" + "dd" * 32
TABLES = (
    "firmware_device_registry",
    "firmware_device_anchors",
    "firmware_confirmation_outbox",
    "firmware_anchor_transitions",
)


def _key(byte: int) -> str:
    return base64.b64encode(bytes([byte]) * 32).decode()


KEY = {ONE: _key(1), TWO: _key(2), PENDING: _key(4)}
KEY_NEW = _key(3)


@pytest.fixture
async def store(tmp_path: Any) -> Any:
    s = StateStore(db_path=str(tmp_path / "s.db"))
    await s.open()
    try:
        for device in (ONE, TWO):
            await _register(s, device, KEY[device])
            assert await s.approve_firmware_device(device, actor="op", reason="r")
            await _confirm(s, device)
        await _register(s, PENDING, KEY[PENDING])
        yield s
    finally:
        await s.close()


async def _register(store: StateStore, device: str, key: str, cap: str = CAP) -> None:
    await store.upsert_firmware_device_anchor(
        device_id=device,
        public_key_b64=key,
        posture="development",
        capability_hash=cap,
        manifest_json=json.dumps({"c": cap}),
        channel_map_json="{}",
    )


async def _anchor_epoch(store: StateStore, device: str) -> str:
    row = await store.get_firmware_device(device)
    assert row is not None
    return row["anchor_epoch_id"]


async def _confirm(store: StateStore, device: str) -> None:
    await store.resolve_firmware_confirmation(
        device, await _anchor_epoch(store, device), status="confirmed", at_ms=1
    )


async def _reprovision(store: StateStore, device: str, key: str) -> None:
    await store.reprovision_firmware_device(
        device_id=device,
        public_key_b64=key,
        posture="development",
        capability_hash=CAP,
        manifest_json=json.dumps({"c": CAP}),
        channel_map_json="{}",
        actor="op",
        reason="r",
    )


def _rows_of(store: StateStore, device: str) -> dict[str, list[tuple[Any, ...]]]:
    assert store._conn is not None
    return {
        table: [
            tuple(row)
            for row in store._conn.execute(
                f"SELECT * FROM {table} WHERE device_id = ? ORDER BY rowid", (device,)
            )
        ]
        for table in TABLES
    }


async def _act(store: StateStore, step: str) -> str:
    """Run *step* and name the device it acted on."""
    if step == "register_a_new_candidate":
        await _register(store, PENDING, KEY[PENDING], CAP_NEW)
        return PENDING
    if step == "promote_a_new_key":
        await _reprovision(store, ONE, KEY_NEW)
        assert await store.approve_firmware_device(ONE, actor="op", reason="r")
        return ONE
    if step == "revoke":
        assert await store.revoke_firmware_device(ONE, actor="op", reason="r")
        return ONE
    if step == "reinstate":
        assert await store.revoke_firmware_device(ONE, actor="op", reason="r")
        assert await store.reinstate_firmware_device(ONE, actor="op", reason="r")
        return ONE
    if step == "reprovision":
        await _reprovision(store, ONE, KEY_NEW)
        return ONE
    if step == "reprovision_over_a_candidate":
        await _reprovision(store, ONE, KEY_NEW)
        await _reprovision(store, ONE, _key(5))
        return ONE
    if step == "runtime_seq":
        assert await store.allocate_firmware_runtime_seq(ONE, capability_hash=CAP) == 1
        return ONE
    raise AssertionError(step)  # pragma: no cover - the parametrization names each


@pytest.mark.parametrize(
    "step",
    [
        "register_a_new_candidate",
        "promote_a_new_key",
        "revoke",
        "reinstate",
        "reprovision",
        "reprovision_over_a_candidate",
        "runtime_seq",
    ],
)
async def test_a_write_for_one_device_leaves_the_others_rows(
    store: StateStore, step: str
) -> None:
    others = [ONE, TWO, PENDING]
    before = {d: _rows_of(store, d) for d in others}

    acted = await _act(store, step)

    assert _rows_of(store, acted) != before[acted], "the step changed nothing"
    for device in others:
        if device != acted:
            assert _rows_of(store, device) == before[device], device


def _obligations(store: StateStore, device: str) -> dict[str, tuple[Any, ...]]:
    assert store._conn is not None
    return {
        row["anchor_epoch_id"]: tuple(row)
        for row in store._conn.execute(
            "SELECT * FROM firmware_confirmation_outbox WHERE device_id = ?",
            (device,),
        )
    }


@pytest.mark.parametrize("write", ["attempt", "resolve"])
async def test_a_confirmation_write_for_one_epoch_leaves_the_devices_other_epoch(
    store: StateStore, write: str
) -> None:
    await _register(store, PENDING, KEY[PENDING])
    assert await store.approve_firmware_device(PENDING, actor="op", reason="r")
    first = await _anchor_epoch(store, PENDING)
    await _reprovision(store, PENDING, KEY_NEW)
    assert await store.approve_firmware_device(PENDING, actor="op", reason="r")
    second = await _anchor_epoch(store, PENDING)
    before = _obligations(store, PENDING)
    assert set(before) == {first, second}

    if write == "attempt":
        await store.record_firmware_confirmation_attempt(PENDING, second, at_ms=9)
    else:
        await store.resolve_firmware_confirmation(
            PENDING, second, status="confirmed", at_ms=9
        )

    after = _obligations(store, PENDING)
    assert after[second] != before[second]
    assert after[first] == before[first]
