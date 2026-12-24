# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Per-skill persistent state."""

import sqlite3
from typing import Optional

from ori.state._core import StoreCore
from ori.utils.time_utils import now_ms


class SkillStateStore(StoreCore):
    """Per-skill persistent state."""

    async def get_skill_state(self, skill_name: str, key: str) -> Optional[str]:
        return await self._run_read(self._get_skill_state_sync, skill_name, key)

    def hooks_get_skill_state(self, skill_name: str, key: str) -> Optional[str]:
        """Stable sync facade for hook skill-state reads."""
        return self._run_hook(self._get_skill_state_sync, skill_name, key)

    def _get_skill_state_sync(
        self, conn: sqlite3.Connection, skill_name: str, key: str
    ) -> Optional[str]:
        row = conn.execute(
            """
            SELECT value FROM skill_state
            WHERE skill_name = ? AND key = ?
            """,
            (skill_name, key),
        ).fetchone()
        return row["value"] if row else None

    async def set_skill_state(self, skill_name: str, key: str, value: str) -> None:
        await self._run_write(self._set_skill_state_sync, skill_name, key, value)

    async def increment_skill_counter(
        self, skill_name: str, key: str, at_ms: int
    ) -> None:
        """Add one to an integer state value in one statement, so no increment is lost."""
        await self._run_write(
            self._increment_skill_counter_sync, skill_name, key, at_ms
        )

    def _increment_skill_counter_sync(
        self, skill_name: str, key: str, at_ms: int
    ) -> None:
        assert self._conn is not None
        self._conn.execute(
            """
            INSERT INTO skill_state (skill_name, key, value, updated_at)
            VALUES (?, ?, '1', ?)
            ON CONFLICT(skill_name, key) DO UPDATE SET
                value      = CAST(CAST(value AS INTEGER) + 1 AS TEXT),
                updated_at = excluded.updated_at
            """,
            (skill_name, key, at_ms),
        )
        self._conn.commit()

    def hooks_set_skill_state(self, skill_name: str, key: str, value: str) -> None:
        """Stable sync facade for hook skill-state writes, on the hooks' connection."""
        self._run_hook(self._set_skill_states_on, skill_name, {key: value})

    def hooks_set_skill_states(self, skill_name: str, values: dict[str, str]) -> None:
        """Write one hook's values in one transaction: all are kept, or none."""
        self._run_hook(self._set_skill_states_on, skill_name, values)

    def _set_skill_state_sync(self, skill_name: str, key: str, value: str) -> None:
        assert self._conn is not None
        self._set_skill_states_on(self._conn, skill_name, {key: value})

    @staticmethod
    def _set_skill_states_on(
        conn: sqlite3.Connection, skill_name: str, values: dict[str, str]
    ) -> None:
        conn.executemany(
            """
            INSERT INTO skill_state (skill_name, key, value, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(skill_name, key) DO UPDATE SET
                value      = excluded.value,
                updated_at = excluded.updated_at
            """,
            [(skill_name, key, value, now_ms()) for key, value in values.items()],
        )
        conn.commit()
