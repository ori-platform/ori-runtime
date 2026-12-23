# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The runtime state a missing record is judged against (orchestration/v1 *occupied*).

The state store and the evidence key sit beside the configuration, at names
the installation layout fixes (runtime-config/v2 retires every document key
that chose them), so neither is read from the document. A managed
installation is also occupied by anything in its `data/` other than the
presented `ori.yaml` and the record directory: only a genuinely empty data
root starts unlatched. An unmanaged run has no data root, so only the two
anchored files count there.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final

from ori.config._database import STATE_STORE_NAME, anchor_to_config
from ori.config._evidence import EvidenceConfig
from ori.config_set.location import RECORD_DIRECTORY_NAME, RecordLocation

#: What the installer lays down in `data/` before a first start.
PRESENTED_DOCUMENT: Final = "ori.yaml"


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
    return tuple(data / name for name in sorted(names) if name not in laid_down)
