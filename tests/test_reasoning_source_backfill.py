# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A reasoning_log row written without a source is given one at open.

Rows from before the column, or written by an earlier release after a
rollback, carry an empty `reasoning_source`; the export (gateway-api/v2)
requires one of four values. The store derives it from the tier and model
the row records, and never exports an empty one.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from ori.network.events import ReasoningResult
from ori.state.store import StateStore

LEGACY_ROWS = [
    # (tier_used, model, expected source)
    ("rule", "rule_engine", "rule"),
    ("local_slm", "qwen.gguf", "local_model"),
    ("local_slm", "causal_memory", "local_model"),
    ("gateway", "llama-gateway", "gateway_model"),
    ("gateway", "stub", "unavailable"),
    ("local_slm", "stub", "unavailable"),
    ("post_action", "post_action_fallback", "unavailable"),
    ("post_action", "post_action_skipped", "unavailable"),
    ("cloud", "something", "unavailable"),
]


def _insert_as_an_earlier_release(db: Path) -> None:
    conn = sqlite3.connect(db)
    try:
        for index, (tier, model, _) in enumerate(LEGACY_ROWS):
            conn.execute(
                "INSERT INTO reasoning_log (trigger_name, tier_used, prompt, response,"
                " confidence, action_tier, device_id, model, proposed_action,"
                " timestamp) VALUES (?, ?, '', ?, 0.97, 'C', 'dev-01', ?,"
                " 'open_valve', ?)",
                (f"t{index}", tier, f"r{index}", model, 1_000 + index),
            )
        conn.commit()
    finally:
        conn.close()


async def test_rows_without_a_source_are_given_one_and_export_none_of_the_rest(
    tmp_path: Path,
) -> None:
    db = tmp_path / "store.db"
    store = StateStore(db_path=str(db))
    await store.open()
    await store.close()
    _insert_as_an_earlier_release(db)

    store = StateStore(db_path=str(db))
    await store.open()
    try:
        await store.log_reasoning(
            ReasoningResult(
                text="now",
                tier="local_slm",
                model="qwen.gguf",
                tokens_used=1,
                latency_ms=1,
                reasoning_source="local_model",
            ),
            trigger_name="current",
            device_id="dev-01",
        )
        rows = await store.export_reasoning_log(device_id="dev-01", limit=100)
    finally:
        await store.close()

    by_trigger = {row["trigger_name"]: row for row in rows}
    for index, (_, _, expected) in enumerate(LEGACY_ROWS):
        assert by_trigger[f"t{index}"]["reasoning_source"] == expected
    assert by_trigger["current"]["reasoning_source"] == "local_model"
    for row in rows:
        for member in ("confidence", "action_tier", "proposed_action"):
            assert member not in row


@pytest.mark.parametrize(
    "source", ["rule", "local_model", "gateway_model", "unavailable"]
)
async def test_a_recorded_source_is_never_rederived(
    tmp_path: Path, source: str
) -> None:
    store = StateStore(db_path=str(tmp_path / "store.db"))
    await store.open()
    try:
        await store.log_reasoning(
            ReasoningResult(
                text="x",
                tier="gateway",
                model="stub",
                tokens_used=0,
                latency_ms=0,
                reasoning_source=source,
            ),
            trigger_name="t",
            device_id="dev-01",
        )
    finally:
        await store.close()
    store = StateStore(db_path=str(tmp_path / "store.db"))
    await store.open()
    try:
        (row,) = await store.export_reasoning_log(device_id="dev-01", limit=10)
    finally:
        await store.close()
    assert row["reasoning_source"] == source


def test_an_unknown_source_is_refused_at_construction() -> None:
    with pytest.raises(ValueError):
        ReasoningResult(
            text="x",
            tier="local_slm",
            model="m",
            tokens_used=0,
            latency_ms=0,
            reasoning_source="model",
        )
