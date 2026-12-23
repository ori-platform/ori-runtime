# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The configuration record a previous start of this installation left.

A test that lays down runtime state before its first start (a store a
previous process left, an evidence key) occupies the installation, and a start
with no record there is refused. This writes the record that previous start
would have committed for a legacy document.
"""

from __future__ import annotations

import os
from pathlib import Path

from ori.config_set.location import record_directory
from ori.config_set.record import RECORD_NAME, Unlatched, encode


def record_a_previous_start(device_id: str, directory: Path | None = None) -> None:
    """Commit an unlatched, legacy-document record bound to *device_id*.

    In *directory*, or where the running code keeps its record.
    """
    directory = directory or record_directory()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    record = Unlatched(device_id, legacy_document=True)
    (directory / RECORD_NAME).write_bytes(encode(record))
