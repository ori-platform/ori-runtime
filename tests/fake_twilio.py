# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the `twilio` package, over a client the test supplies."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest


class HttpClient:
    """`twilio.http.http_client.TwilioHttpClient`, holding what it was given."""

    def __init__(self, timeout: float | None = None) -> None:
        self.timeout = timeout


def install(monkeypatch: pytest.MonkeyPatch, client: Any) -> None:
    """Make `twilio.rest.Client` *client* for this test."""
    names = ("twilio", "twilio.rest", "twilio.http", "twilio.http.http_client")
    modules = {name: types.ModuleType(name) for name in names}
    setattr(modules["twilio.rest"], "Client", client)
    setattr(modules["twilio.http.http_client"], "TwilioHttpClient", HttpClient)
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
