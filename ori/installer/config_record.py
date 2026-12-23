# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The configuration record's directory at install, and the install's refusal over it.

The installer creates `data/config-set/` owner-only and gives it the service
account, which locks it at every start. It then reads the record under the
acceptance lock, never writing it, and refuses a corrupt record, or a missing
one on an occupied installation (the occupancy rule the start applies,
`ori/config_set/occupancy.py`). The document the installer writes is not
judged against the record here; the next start judges it.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from ori.config_set.location import RECORD_DIRECTORY_NAME, RecordLocation
from ori.config_set.lock import RecordLockError
from ori.config_set.occupancy import installation_state
from ori.config_set.start import holding_set


def config_record_refusal(
    config_path: Path, owner: tuple[int, int] | None
) -> str | None:
    """Why the record refuses the install, or None; creates the directory if absent.

    *config_path* is the managed `data/ori.yaml`; *owner* is the service
    account's uid and gid on a system installation, None otherwise. The lock
    creates the directory for that account (`ori/config_set/lock.py`).
    """
    data = config_path.parent
    location = RecordLocation(data / RECORD_DIRECTORY_NAME, data)
    try:
        refusal = asyncio.run(
            _refusal(location, config_path, None if owner is None else owner[0])
        )
    except (RecordLockError, OSError) as exc:
        refusal = f"the configuration record cannot be held: {exc}"
    return refusal


async def _refusal(
    location: RecordLocation, config_path: Path, service_uid: int | None
) -> str | None:
    async with holding_set(
        directory=location.directory,
        runtime_state=installation_state(location, str(config_path)),
        service_uid=service_uid,
    ) as held:
        return held if isinstance(held, str) else None
