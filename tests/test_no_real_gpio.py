# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The suite's GPIO fake covers every way production code can import gpiozero.

A stand-in package whose output classes record construction replaces gpiozero,
so these run on a host without it.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.conftest import ALLOW_GPIO_ENV, FakeGPIODevice, _install_gpio_fakes

_INIT = """\
from gpiozero.output_devices import (
    OutputDevice, DigitalOutputDevice, LED, Buzzer, PWMLED,
)
"""

_OUTPUTS = """\
class OutputDevice:
    constructed = []

    def __init__(self, pin, *args, **kwargs):
        OutputDevice.constructed.append(pin)


class DigitalOutputDevice(OutputDevice):
    pass


LED = Buzzer = PWMLED = DigitalOutputDevice
RelayOutput = OutputDevice
"""


@pytest.fixture
def stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    package = tmp_path / "gpiozero"
    package.mkdir()
    (package / "__init__.py").write_text(_INIT)
    (package / "output_devices.py").write_text(_OUTPUTS)
    for key in [k for k in sys.modules if k == "gpiozero" or k.startswith("gpiozero.")]:
        monkeypatch.delitem(sys.modules, key)
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()
    module = importlib.import_module("gpiozero")
    importlib.import_module("gpiozero.output_devices")
    return module


def test_every_spelling_of_the_import_is_faked(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ALLOW_GPIO_ENV, raising=False)
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    namespace: dict[str, object] = {}
    exec(  # noqa: S102 - the spellings under test are statements
        "from gpiozero import OutputDevice as a\n"
        "from gpiozero.output_devices import LED as b, OutputDevice as c\n"
        "from gpiozero.output_devices import RelayOutput as d\n",
        namespace,
    )
    for name in "abcd":
        assert namespace[name] is FakeGPIODevice
    assert submodule.OutputDevice is FakeGPIODevice
    assert stand_in.OutputDevice is FakeGPIODevice


def test_opting_in_leaves_the_real_classes(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ALLOW_GPIO_ENV, "1")
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    real = submodule.OutputDevice

    assert real is not FakeGPIODevice
    assert submodule.RelayOutput is real
    assert stand_in.OutputDevice is real


def test_constructing_through_a_submodule_import_records_no_real_device(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ALLOW_GPIO_ENV, raising=False)
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    device = submodule.OutputDevice(26)
    assert isinstance(device, FakeGPIODevice)
    assert stand_in.output_devices.OutputDevice is FakeGPIODevice  # type: ignore[attr-defined]
