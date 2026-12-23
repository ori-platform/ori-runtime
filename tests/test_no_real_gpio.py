# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The suite's GPIO fake covers the gpiozero output classes it can reach.

Covered: every `OutputDevice` subclass on a loaded `gpiozero` module, however
the production code imports it. Not covered: a class bound before the fixture
runs, so `test_ori_imports_gpiozero_only_inside_functions` holds production to
function-local imports. A stand-in package whose output classes record
construction replaces gpiozero, so the fixture tests run without it.
"""

from __future__ import annotations

import ast
import importlib
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

from tests.conftest import ALLOW_GPIO_ENV, FakeGPIODevice, _install_gpio_fakes

_INIT = """\
from gpiozero.output_devices import (
    OutputDevice, DigitalOutputDevice, LED, Buzzer, PWMLED,
    PWMOutputDevice, Servo, Motor, Device,
)
"""

_OUTPUTS = """\
class Device:
    pass


class OutputDevice(Device):
    constructed = []

    def __init__(self, pin, *args, **kwargs):
        OutputDevice.constructed.append(pin)


class DigitalOutputDevice(OutputDevice):
    pass


class PWMOutputDevice(OutputDevice):
    pass


class Servo(PWMOutputDevice):
    pass


class Motor(Device):
    def __init__(self, pin):
        self.part = PWMOutputDevice(pin)


LED = Buzzer = PWMLED = DigitalOutputDevice
RelayOutput = OutputDevice
"""


def _loaded() -> set[str]:
    return {k for k in sys.modules if k == "gpiozero" or k.startswith("gpiozero.")}


@pytest.fixture
def stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    package = tmp_path / "gpiozero"
    package.mkdir()
    (package / "__init__.py").write_text(_INIT)
    (package / "output_devices.py").write_text(_OUTPUTS)
    before = {k: sys.modules[k] for k in _loaded()}
    for key in before:
        del sys.modules[key]
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()
    try:
        module = importlib.import_module("gpiozero")
        importlib.import_module("gpiozero.output_devices")
        yield module
    finally:
        for key in _loaded():
            del sys.modules[key]
        sys.modules.update(before)
        importlib.invalidate_caches()
        assert _loaded() == set(before), "the stand-in leaked into sys.modules"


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


def test_unlisted_subclasses_are_faked_and_non_outputs_are_not(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ALLOW_GPIO_ENV, raising=False)
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    for holder in (stand_in, submodule):
        assert holder.PWMOutputDevice is FakeGPIODevice
        assert holder.Servo is FakeGPIODevice
    assert stand_in.Device is submodule.Device
    assert stand_in.Device is not FakeGPIODevice


def test_a_composite_builds_its_parts_from_the_fakes(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ALLOW_GPIO_ENV, raising=False)
    _install_gpio_fakes(monkeypatch)

    motor = stand_in.Motor(26)  # type: ignore[attr-defined]
    assert isinstance(motor.part, FakeGPIODevice)


def test_a_stale_top_level_attribute_does_not_empty_the_set(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ALLOW_GPIO_ENV, raising=False)
    monkeypatch.setattr(stand_in, "OutputDevice", FakeGPIODevice)
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    assert submodule.PWMOutputDevice is FakeGPIODevice
    assert submodule.OutputDevice is FakeGPIODevice


def test_opting_in_leaves_the_real_classes(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ALLOW_GPIO_ENV, "1")
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    real = submodule.OutputDevice

    assert real is not FakeGPIODevice
    assert submodule.RelayOutput is real
    assert submodule.PWMOutputDevice is not FakeGPIODevice
    assert stand_in.OutputDevice is real


def test_constructing_through_a_submodule_import_records_no_real_device(
    stand_in: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(ALLOW_GPIO_ENV, raising=False)
    _install_gpio_fakes(monkeypatch)

    submodule = importlib.import_module("gpiozero.output_devices")
    assert isinstance(submodule.OutputDevice(26), FakeGPIODevice)


def module_level_gpiozero_imports(source: str) -> list[int]:
    """Lines where module-level code imports gpiozero.

    Function and class bodies are skipped: a function-local import runs after
    the fixture has replaced the classes.
    """
    found: list[int] = []

    def names_gpiozero(node: ast.AST) -> bool:
        if isinstance(node, ast.Import):
            return any(a.name.split(".")[0] == "gpiozero" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            return (node.module or "").split(".")[0] == "gpiozero" and not node.level
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return node.args[0].value.split(".")[0] == "gpiozero"
        return False

    def walk(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                continue
            if names_gpiozero(child):
                found.append(child.lineno)  # type: ignore[attr-defined]
            walk(child)

    walk(ast.parse(source))
    return found


def test_ori_imports_gpiozero_only_inside_functions() -> None:
    root = Path(__file__).resolve().parent.parent / "ori"
    offenders = {
        str(path.relative_to(root)): lines
        for path in sorted(root.rglob("*.py"))
        if (lines := module_level_gpiozero_imports(path.read_text(encoding="utf-8")))
    }
    assert not offenders, offenders


@pytest.mark.parametrize(
    "source",
    [
        "import gpiozero\n",
        "import gpiozero.output_devices as od\n",
        "from gpiozero import LED\n",
        "from gpiozero.output_devices import OutputDevice\n",
        "import importlib\nx = importlib.import_module('gpiozero.output_devices')\n",
        "try:\n    from gpiozero import LED\nexcept ImportError:\n    LED = None\n",
        "class A:\n    from gpiozero import LED\n",
    ],
)
def test_the_import_guard_flags_module_level_spellings(source: str) -> None:
    assert module_level_gpiozero_imports(source)


def test_the_import_guard_allows_function_local_imports() -> None:
    source = "def f():\n    from gpiozero import LED\n    return LED\n"
    assert module_level_gpiozero_imports(source) == []
