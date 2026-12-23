# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The runtime state a missing record is judged against (orchestration/v1 *occupied*).

The state store and the evidence key sit beside the configuration, at names
the installation layout fixes (runtime-config/v2 retires every document key
that chose them), so neither is read from the document. A managed
installation is also occupied by anything in its `data/` other than what is
laid down before a first start: the presented `ori.yaml`, a binding delivered
to `commissioning/binding.json` (with its writer's temporary files), and the
record directory. Only a genuinely empty data root starts unlatched; the
anchors live in the service environment, never in `data/`. An unmanaged run
has no data root, so only the two anchored files count there.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Final

from ori.config._database import STATE_STORE_NAME, anchor_to_config
from ori.config._evidence import EvidenceConfig
from ori.config_set.location import RECORD_DIRECTORY_NAME, RecordLocation
from ori.security.commissioning.loader import BINDING_RELATIVE_PATH

#: What the installer lays down in `data/` before a first start.
PRESENTED_DOCUMENT: Final = "ori.yaml"
#: The presented binding's directory and name, and the temporary files
#: `commissioning deliver` writes it through (`tempfile.mkstemp`).
BINDING_DIRECTORY: Final = BINDING_RELATIVE_PATH.parent.name
BINDING_NAME: Final = BINDING_RELATIVE_PATH.name
BINDING_TEMPORARY: Final = re.compile(
    rf"\.{re.escape(BINDING_NAME)}\.[A-Za-z0-9_]+\.tmp\Z"
)


def installation_state(location: RecordLocation, config_path: str) -> tuple[Path, ...]:
    """Every path whose existence makes the installation occupied."""
    anchored = tuple(
        Path(anchor_to_config(name, config_path))
        for name in (STATE_STORE_NAME, EvidenceConfig().key_path)
    )
    if location.installation_data is None:
        return anchored
    return anchored + _data_root_entries(location.installation_data)


def _data_root_entries(data: Path) -> tuple[Path, ...]:
    """Each entry of *data* but the presented document and the record directory.

    A data root that cannot be listed is returned itself, so it counts as
    occupied whenever it exists.
    """
    try:
        names = os.listdir(data)
    except FileNotFoundError:
        return ()
    except OSError:
        return (data,)
    laid_down = {PRESENTED_DOCUMENT, RECORD_DIRECTORY_NAME}
    held: list[Path] = []
    for name in sorted(names):
        if name == BINDING_DIRECTORY:
            held.extend(_presented_binding_entries(data / name))
        elif name not in laid_down:
            held.append(data / name)
    return tuple(held)


def _presented_binding_entries(directory: Path) -> list[Path]:
    """What `commissioning/` holds besides the presented binding and its temporaries.

    Only regular files are exempt. A symlink or an entry that cannot be listed
    counts itself.
    """
    if os.path.islink(directory) or not os.path.isdir(directory):
        return [directory]
    try:
        names = os.listdir(directory)
    except OSError:
        return [directory]
    return [
        directory / name
        for name in sorted(names)
        if not _presented_binding_file(directory, name)
    ]


def _presented_binding_file(directory: Path, name: str) -> bool:
    """*name* is the binding or a deliver temporary, and a regular file."""
    if name != BINDING_NAME and not BINDING_TEMPORARY.match(name):
        return False
    try:
        return stat.S_ISREG(os.lstat(directory / name).st_mode)
    except OSError:
        return False
