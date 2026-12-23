# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Admission of a delivered binding: its locks, and the configuration set's verdict.

`commissioning deliver` holds the delivery lock on the configuration directory
and the configuration set's acceptance lock, in that order, from reading what
the device holds to writing the staged file. It reads the record and never
writes it: the runtime decides the staged binding when it next starts.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
from collections.abc import AsyncGenerator, Generator
from pathlib import Path

from ori.config_set.location import (
    RecordLocationError,
    record_location,
    service_uid,
)
from ori.config_set.lock import RecordLockError
from ori.config_set.start import holding_set, presented_state
from ori.config_set.transitions import (
    BindingArrival,
    BindingVerdict,
    Decision,
    RecordBoundError,
    SetState,
    binding_position,
    binding_verdict,
    decide_binding,
    withheld,
)
from ori.security.commissioning.binding import AcceptedBinding


class DeliveryRefusedError(Exception):
    """A refused delivery, with its bridge code and, for a binding verdict, its stage."""

    def __init__(self, code: str, detail: str, stage: str | None = None) -> None:
        super().__init__(detail)
        self.code = code
        self.stage = stage


@contextlib.contextmanager
def _delivery_lock(config_dir: Path) -> Generator[None, None, None]:
    """One delivery at a time, from reading the binding in force to the write.

    Held on the configuration directory itself, so a refused delivery leaves no
    file behind. Without it a second delivery could stage a document between
    this one's check and its write, and be overwritten without --force.
    """
    try:
        descriptor = os.open(config_dir, os.O_RDONLY)
    except OSError as exc:
        raise DeliveryRefusedError("binding_unreadable", str(exc)) from exc
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeliveryRefusedError(
                "delivery_in_progress",
                "another delivery to this device is in progress; retry when it finishes",
            ) from None
        except OSError as exc:
            # A filesystem that cannot take the lock cannot serialize admission,
            # so nothing is delivered rather than delivered unserialized.
            raise DeliveryRefusedError(
                "delivery_lock_unavailable",
                f"cannot lock {config_dir} to admit a delivery ({exc}); the "
                "configuration directory must be on a local filesystem",
            ) from exc
        yield
    finally:
        os.close(descriptor)


@contextlib.asynccontextmanager
async def delivery_admission(config_path: str) -> AsyncGenerator[SetState, None]:
    """Both locks held, yielding the configuration set as the record holds it.

    A corrupt record, or one in a record directory holding anything but a
    record, refuses the delivery as `config_record_refused`, and one that
    cannot be held as `config_record_unavailable`. A missing record is
    yielded as `Fresh`, the set an empty installation's first start decides over.
    """
    with _delivery_lock(Path(config_path).resolve().parent):
        async with contextlib.AsyncExitStack() as stack:
            try:
                location = record_location()
                held = await stack.enter_async_context(
                    holding_set(
                        directory=location.directory,
                        # Occupancy is the start's to judge; a delivery writes
                        # no record, and the store's own freshness still holds.
                        runtime_state=(),
                        service_uid=service_uid(location),
                    )
                )
            except (RecordLocationError, RecordLockError, OSError) as exc:
                raise DeliveryRefusedError(
                    "config_record_unavailable",
                    f"the configuration record cannot be held: {exc}",
                ) from None
            if isinstance(held, str):
                raise DeliveryRefusedError("config_record_refused", held)
            yield held


def _next_start(
    held: SetState, binding: AcceptedBinding, config_path: str, store_in_force: bool
) -> Decision:
    """The next start's decision on *binding*, made as that start makes it.

    The start first decides the presented document over the record, then the
    binding over the set that leaves (`decide_binding`). A document the start
    would refuse refuses the delivery as `config_record_refused`.
    """
    after = presented_state(held, config_path)
    if isinstance(after, str):
        raise DeliveryRefusedError("config_record_refused", after)
    try:
        return decide_binding(
            after,
            BindingArrival(binding.device_id, binding_position(binding)),
            store_in_force=store_in_force,
        )
    except RecordBoundError as exc:
        raise DeliveryRefusedError("config_record_refused", str(exc)) from None


def staged_verdict(
    held: SetState, binding: AcceptedBinding, config_path: str
) -> BindingVerdict:
    """The set's verdict on a delivered binding at the next start: `accepted`,
    `inventory_ahead` (held pending), or a refusal."""
    return binding_verdict(_next_start(held, binding, config_path, False).verdict)


def require_licensed_in_force(
    held: SetState, in_force: AcceptedBinding, config_path: str
) -> None:
    """Refuse the store's binding in force, delivered again, at `composition`
    when the next start withholds it, rather than report it in force."""
    decision = _next_start(held, in_force, config_path, True)
    reason = withheld(decision.state, binding_position(in_force).canonical_hash)
    if reason is not None:
        raise DeliveryRefusedError(
            reason,
            "the configuration record does not license this binding, so the next "
            f"start withholds it ({reason}); nothing was written",
            stage="composition",
        )
