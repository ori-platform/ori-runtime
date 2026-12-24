# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A safety evaluator for tests whose subject is not safety evaluation."""

from collections.abc import Callable

from ori.network.events import SensorReading


async def unevaluated(
    reading: SensorReading,
    signing_start_ns: int | None,
    commanded: Callable[[], None],
) -> None:
    """Judge nothing: the reading goes on to be published."""
