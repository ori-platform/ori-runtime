# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Start's configuration: the presented document decided against the record.

The configuration stage runs first, so the record's first commit lands before
the state store or the evidence key exists. Every refusal, the record's
location, lock and commit included, is a `ConfigValidationError` that stops the
start in every posture.
"""

from __future__ import annotations

import asyncio

from ori.config import Config, ConfigValidationError
from ori.config_set.location import RecordLocationError, record_location
from ori.config_set.occupancy import installation_state
from ori.config_set.start import accept_presented


async def accept_configuration(config_path: str) -> Config:
    """The configuration this start runs on, once the record has accepted it."""
    try:
        location = record_location()
    except RecordLocationError as exc:
        raise ConfigValidationError(f"the configuration record: {exc}") from None
    runtime_state = await asyncio.to_thread(installation_state, location, config_path)
    # The record holds no binding positions until the binding loader commits
    # them, so report.outcome's actuation gate is not read here: the binding in
    # force gates actuation at the commissioning stage.
    report = await accept_presented(
        directory=location.directory,
        config_path=config_path,
        runtime_state=runtime_state,
        hardened=True,
    )
    if report.config is None:
        raise ConfigValidationError(
            report.reason or f"the presented document is refused: {report.verdict}"
        )
    return report.config
