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
from pathlib import Path
from typing import Final

from ori.installer.paths import UnmanagedReleaseError, resolve_install_layout
from ori.utils.path_utils import shown

RECORD_DIRECTORY_NAME: Final = "config-set"


class RecordLocationError(Exception):
    """The running code sits in a release directory the installation does not run."""


def record_directory(module_path: Path | None = None) -> Path:
    """The record directory for the code running this function.

    *module_path* stands in for this module's own path in tests only.
    """
    running = (module_path or Path(__file__)).resolve()
    release = _enclosing_release(running)
    if release is None:
        return _account_state_home() / "ori" / RECORD_DIRECTORY_NAME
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
    return identity.data_path / RECORD_DIRECTORY_NAME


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
