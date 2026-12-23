# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Where the configuration set's record lives.

A managed installation keeps it at `<root>/data/config-set/`, where `<root>`
is found by walking up from this module to `<root>/releases/<version>` and the
installation's `current` must name that same release. Anything else that sits
under a `releases/` directory is refused, never treated as unmanaged. A run
that is no managed installation (a source checkout, a pip install, the phone)
keeps it per account under `${XDG_STATE_HOME:-~/.local/state}/ori/config-set/`,
so that path is relative to the account's environment (`XDG_STATE_HOME`, then
`HOME`). Neither path is read from `--config`, a document or the installer's
arguments.
"""

from __future__ import annotations

import os
import pwd
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ori.config_set.lock import RecordLockError
from ori.installer.paths import (
    SERVICE_USER,
    UnmanagedReleaseError,
    resolve_install_layout,
)
from ori.utils.path_utils import shown

RECORD_DIRECTORY_NAME: Final = "config-set"


class RecordLocationError(Exception):
    """The running code sits in a release directory the installation does not run."""


@dataclass(frozen=True)
class RecordLocation:
    """The record directory, and a managed installation's `data/` (None when unmanaged).

    *service_user* is a system installation's service account, None otherwise.
    """

    directory: Path
    installation_data: Path | None
    service_user: str | None = None


def record_directory(module_path: Path | None = None) -> Path:
    """The record directory for the code running this function.

    *module_path* stands in for this module's own path in tests only.
    """
    return record_location(module_path).directory


def record_location(module_path: Path | None = None) -> RecordLocation:
    """Where the record lives, and whether the running code is a managed installation."""
    running = (module_path or Path(__file__)).resolve()
    release = _enclosing_release(running)
    if release is None:
        return RecordLocation(
            _account_state_home() / "ori" / RECORD_DIRECTORY_NAME, None
        )
    root = release.parent.parent
    try:
        identity = resolve_install_layout(root=root)
    except (FileNotFoundError, UnmanagedReleaseError) as exc:
        raise RecordLocationError(
            f"the running release {shown(release)} is not an installation's "
            f"active release: {exc}"
        ) from None
    if identity.active_release != release:
        raise RecordLocationError(
            f"the running release {shown(release)} is not the active release "
            f"{shown(identity.active_release)}"
        )
    return RecordLocation(
        identity.data_path / RECORD_DIRECTORY_NAME,
        identity.data_path,
        # The system service account is fixed, whatever the unit file says.
        SERVICE_USER if identity.scope == "system" else None,
    )


def _enclosing_release(running: Path) -> Path | None:
    """`<root>/releases/<version>` above *running*, or None outside any."""
    for ancestor in running.parents:
        if ancestor.parent.name == "releases" and ancestor.parent.parent != ancestor:
            return ancestor
    return None


def _account_state_home() -> Path:
    # The XDG base-directory rule: a relative value is invalid and ignored.
    declared = os.environ.get("XDG_STATE_HOME", "")
    if declared and Path(declared).is_absolute():
        return Path(declared)
    return Path.home() / ".local" / "state"


def service_uid(location: RecordLocation) -> int | None:
    """The uid of a system installation's service account, None when there is none.

    Running as root, a system installation whose account does not exist is a
    `RecordLockError`: root would otherwise create, or accept, a directory the
    service refuses at every start.
    """
    if location.service_user is None:
        return None
    try:
        return pwd.getpwnam(location.service_user).pw_uid
    except KeyError:
        if os.geteuid() == 0:
            raise RecordLockError(
                f"the system service account {location.service_user} does not "
                "exist, so root cannot give it the record directory"
            ) from None
        return None
