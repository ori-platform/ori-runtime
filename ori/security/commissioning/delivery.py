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
from ori.config_set.record import BindingPosition, Latched
from ori.config_set.start import holding_set
from ori.config_set.transitions import (
    BindingArrival,
    Fresh,
    RecordBoundError,
    SetState,
    binding_freshness,
    compose_binding,
    retained_binding,
)
from ori.security.commissioning.binding import AcceptedBinding


class DeliveryRefusedError(Exception):
    """A delivery refused before any document was judged, with its bridge code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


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
    cannot be held as `config_record_unavailable`. A missing record names no
    binding, so the delivery is judged by the store's freshness alone.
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


def staged_verdict(held: SetState, binding: AcceptedBinding) -> str:
    """What the configuration set will make of *binding* at the next start.

    `accepted`, `inventory_ahead` (held pending), or a refusal: `stale`, or
    `inventory_behind` once latched. With no record, `accepted`: the store's
    freshness, already applied, is all there is to judge. Composition is judged here only once the
    record is latched; before that the next start's document decides it.
    """
    if isinstance(held, Fresh):
        # No record names any binding yet; the store's freshness has decided.
        return "accepted"
    digest = binding.canonical_hash.removeprefix("sha256:")
    supersedes = (
        binding.supersedes.removeprefix("sha256:") if binding.supersedes else None
    )
    arrival = BindingArrival(
        binding.device_id,
        BindingPosition(
            binding.binding_seq, digest, binding.inventory_generation, supersedes
        ),
    )
    try:
        retained = retained_binding(held, arrival)
        if retained is not None:
            return retained
        stale = binding_freshness(held, arrival)
    except RecordBoundError as exc:
        raise DeliveryRefusedError("config_record_refused", str(exc)) from None
    if stale is not None:
        return stale
    if isinstance(held, Latched):
        return compose_binding(held, arrival).verdict
    return "accepted"
