# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The suite's GPIO fake covers the gpiozero output classes it can reach.

Covered: every `OutputDevice` subclass on a loaded `gpiozero` module. Not
covered: a class bound before the fixture runs, so
`test_ori_and_tests_import_gpiozero_only_inside_functions` holds `ori/` and
`tests/` to function-local imports. A stand-in package whose output classes
record construction replaces gpiozero, so the fixture tests run without it.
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


_DYNAMIC_IMPORTERS = {"import_module", "__import__"}


def _import_target_is_gpiozero(node: ast.AST) -> bool:
    """Whether an import-time node loads gpiozero, or may and cannot be told."""
    if isinstance(node, ast.Import):
        return any(a.name.split(".")[0] == "gpiozero" for a in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or "").split(".")[0] == "gpiozero" and not node.level
    if isinstance(node, ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        if name in _DYNAMIC_IMPORTERS:
            arg = node.args[0] if node.args else None
            if arg is None:
                arg = next((k.value for k in node.keywords if k.arg == "name"), None)
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value.split(".")[0] == "gpiozero"
            return True  # unverifiable target
    return False


def _import_time_children(node: ast.AST) -> Iterator[ast.AST]:
    """The child nodes whose code runs when the module is imported.

    A function body and a lambda body wait for a call; everything else runs:
    module and class bodies, decorators, defaults, class bases and keywords.
    """
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
        args = node.args
        yield from args.defaults
        yield from (d for d in args.kw_defaults if d is not None)
        if not isinstance(node, ast.Lambda):
            yield from node.decorator_list
        return
    yield from ast.iter_child_nodes(node)


def module_level_gpiozero_imports(source: str) -> list[int]:
    """Lines where code that runs at import time loads gpiozero, or may.

    A function-local import runs after the fixture has replaced the classes; a
    module-level one, or one in a decorator or default, binds before it. Direct
    spellings only: an aliased importer, `exec` or a helper called at module
    level is not followed.
    """
    found: list[int] = []

    def walk(node: ast.AST) -> None:
        for child in _import_time_children(node):
            if _import_target_is_gpiozero(child):
                found.append(child.lineno)  # type: ignore[attr-defined]
            walk(child)

    walk(ast.parse(source))
    return sorted(set(found))


def _scan(root: Path, skip: set[Path]) -> tuple[list[Path], dict[str, list[int]]]:
    """The files scanned under `root`, and the offending lines by file."""
    files = [p for p in sorted(root.rglob("*.py")) if p not in skip]
    offenders = {
        str(path): lines
        for path in files
        if (lines := module_level_gpiozero_imports(path.read_text(encoding="utf-8")))
    }
    return files, offenders


def test_the_scan_reports_offenders_and_honours_the_skip(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    bad = nested / "bad.py"
    bad.write_text("import gpiozero\n")
    skipped = tmp_path / "skipped.py"
    skipped.write_text("import gpiozero\n")
    (tmp_path / "fine.py").write_text("def f():\n    import gpiozero\n")

    _, offenders = _scan(tmp_path, {skipped})
    assert offenders == {str(bad): [1]}


def test_ori_and_tests_import_gpiozero_only_inside_functions() -> None:
    repo = Path(__file__).resolve().parent.parent
    ori_files, ori_offenders = _scan(repo / "ori", set())
    test_files, test_offenders = _scan(repo / "tests", {Path(__file__).resolve()})

    assert repo / "ori" / "actions" / "relay.py" in ori_files
    assert repo / "tests" / "conftest.py" in test_files
    offenders = {**ori_offenders, **test_offenders}
    assert not offenders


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
        "from importlib import import_module\nimport_module('gpiozero')\n",
        "__import__('gpiozero.output_devices')\n",
        "import importlib\nimportlib.import_module(NAME)\n",
        "__import__(name='gpiozero')\n",
        "def f(x=__import__('gpiozero')):\n    pass\n",
        "def f(*, x=__import__('gpiozero')):\n    pass\n",
        "@__import__('gpiozero').thing\ndef f():\n    pass\n",
        "class A(__import__('gpiozero').Base):\n    pass\n",
        "class A(metaclass=__import__('gpiozero').M):\n    pass\n",
        "f = lambda x=__import__('gpiozero'): x\n",
        "if True:\n    x = [__import__('gpiozero') for _ in 'a']\n",
    ],
)
def test_the_import_guard_flags_module_level_spellings(source: str) -> None:
    assert module_level_gpiozero_imports(source)


def test_the_import_guard_allows_function_local_imports() -> None:
    source = "def f():\n    from gpiozero import LED\n    return LED\n"
    assert module_level_gpiozero_imports(source) == []
