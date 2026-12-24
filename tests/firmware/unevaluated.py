# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A safety evaluator for tests whose subject is not safety evaluation."""

from ori.network.events import SensorReading


async def unevaluated(reading: SensorReading) -> None:
    """Judge nothing: the reading goes on to be published."""
