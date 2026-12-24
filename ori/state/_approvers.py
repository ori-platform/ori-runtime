# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The Tier C approver registry, on the store's one writer connection."""

import functools
import sqlite3
from typing import Any

from ori.security.approvers.registry import (
    ApproverRegistry,
    Outcome,
    RegistryRefusedError,
)
from ori.state._core import StoreCore
from ori.state._tier_c import TierCStore

#: The registry's operations a caller may run, by name.
APPROVER_OPERATIONS = frozenset(
    {"issue", "recover", "local_seed", "enrol", "revoke", "binding", "phone_text"}
)


class ApproverStore(StoreCore):
    """Approver registry operations, serialised with every other store write."""

    async def run_approver_operation(
        self, registry: ApproverRegistry, operation: str, *args: Any
    ) -> Outcome:
        """Run one registry operation in one transaction on the writer."""
        if operation not in APPROVER_OPERATIONS:
            raise ValueError(f"no approver registry operation {operation!r}")
        return await self._run_write(self._run_approver_sync, registry, operation, args)

    def _run_approver_sync(
        self, registry: ApproverRegistry, operation: str, args: tuple[Any, ...]
    ) -> Outcome:
        assert self._conn is not None
        run = getattr(registry, operation)
        if operation == "recover":
            run = functools.partial(_recover_closing_proposals, run)
        return registry.run(self._conn, run, *args)

    async def active_approver_values(
        self, channel: str, registry: ApproverRegistry | None
    ) -> frozenset[str]:
        """The values of every active credential on *channel*: who may reply.

        Empty without *registry*, or when it is locked: absent, unreadable, or
        bound to another device or site, so no reply is admitted then
        (tier-c-approvers/v1).
        """
        if registry is None:
            return frozenset()
        return await self._run_read(
            self._active_approver_values_sync, channel, registry
        )

    @staticmethod
    def _active_approver_values_sync(
        conn: sqlite3.Connection, channel: str, registry: ApproverRegistry
    ) -> frozenset[str]:
        try:
            # The check a proposal opening makes: bound to this device and site.
            registry.proposal_cutoff(conn)
        except (RegistryRefusedError, sqlite3.DatabaseError):
            return frozenset()
        try:
            rows = conn.execute(
                "SELECT value FROM approver_credentials WHERE channel = ?", (channel,)
            ).fetchall()
        except sqlite3.DatabaseError:
            return frozenset()
        return frozenset(str(row[0]) for row in rows)

    async def phone_channel_numbers(
        self, channel: str, registry: ApproverRegistry
    ) -> tuple[frozenset[str], frozenset[str]]:
        """The numbers *channel* may be answered from: its active approvers, as
        :meth:`active_approver_values` gives them, and this run's candidates
        awaiting possession. Unlike it, raises when they cannot be read."""

        def read(conn: sqlite3.Connection) -> tuple[frozenset[str], frozenset[str]]:
            pending = conn.execute(
                "SELECT value FROM approver_pending_phone"
                " WHERE channel = ? AND run_id = ?",
                (channel, registry.context.run_id),
            ).fetchall()
            try:
                registry.proposal_cutoff(conn)
            except RegistryRefusedError:
                active: list[Any] = []
            else:
                active = conn.execute(
                    "SELECT value FROM approver_credentials WHERE channel = ?",
                    (channel,),
                ).fetchall()
            return (
                frozenset(str(row[0]) for row in active),
                frozenset(str(row[0]) for row in pending),
            )

        return await self._run_read(read)

    async def retire_approver_runs(self, run_id: str) -> None:
        """Delete every other run's challenges and phone state.

        Housekeeping only: every query is scoped to its run, so another run's
        rows are never read, retired or not.
        """
        await self._run_write(self._retire_approver_runs_sync, run_id)

    def _retire_approver_runs_sync(self, run_id: str) -> None:
        assert self._conn is not None
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            for table in (
                "approver_challenges",
                "approver_pending_phone",
                "approver_invalidated_phone",
            ):
                conn.execute(
                    f"DELETE FROM {table} WHERE run_id <> ?",  # noqa: S608 - fixed names
                    (run_id,),
                )
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise


def _recover_closing_proposals(
    recover: Any, conn: sqlite3.Connection, *args: Any
) -> Outcome:
    """Recovery, and the close of every open proposal, in one transaction.

    No old cutoff crosses into the new epoch (tier-c-approvers/v1); each open
    proposal is aborted, unapproved, as nothing can serve it any more. A
    refused recovery rolls back and closes nothing.
    """
    outcome: Outcome = recover(conn, *args)
    TierCStore.close_open_tier_c_proposals(
        conn, "proposal_aborted_restart", "identity_recovery"
    )
    return outcome
