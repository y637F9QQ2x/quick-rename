"""Load the plugin exactly as Binary Ninja does: the repository folder imported as a package.

Binary Ninja chooses the install folder name, so the entry point is imported under a
random package name; an absolute import of the inner package would either fail or
load a second copy under the plain name, which these tests detect.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "quick_rename"


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module_name]


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


def test_entry_point_registers_under_a_random_package_name():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    before = _plain_package_modules()
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        for module in ("bn_adapter", "core.engine", "core.rules", "core.models", "core.detector", "core.signatures"):
            assert f"{name}.{PACKAGE_DIR}.{module}" in sys.modules, module
        assert _plain_package_modules() == before  # nothing was imported under the plain name

        names = [command.name for command in bn.PluginCommand.registered]
        assert names == [entry[1] for entry in plugin.COMMANDS]
        assert len(names) == len(plugin.COMMANDS) == 12 and all(command.startswith("Quick Rename\\") for command in names)
        assert bn.BinaryViewType.initial_analysis_callbacks == [plugin._on_initial_analysis]
        kinds = [command.kind for command in bn.PluginCommand.registered]
        assert kinds == [entry[0] for entry in plugin.COMMANDS]
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
        assert bn.Settings.rejected == []

        # a second call is a no-op
        assert plugin.register() is False
        assert len(bn.PluginCommand.registered) == len(names)
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    finally:
        _unload(name)


def test_two_installs_register_independently():
    first, second = "bnplugin_" + uuid.uuid4().hex[:12], "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(first)
        count = len(bn.PluginCommand.registered)
        bn.reset()
        _load_entry(second)
        assert len(bn.PluginCommand.registered) == count
    finally:
        _unload(first)
        _unload(second)


def test_every_registered_command_has_a_working_validity_check():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        view = bn.BinaryView(b"\x00" * 16)
        func = view.add_function(0, "f")
        line = bn.HLIL.nop()
        line.function = bn.HighLevelILFunction(None, func)
        for command in bn.PluginCommand.registered:
            kind = command.kind
            args = (view, func) if kind == "function" else (view, line) if kind == "hlil_instruction" else (view,)
            assert command.is_valid(*args) is True
            assert command.is_valid(*([None] * len(args))) is False
            assert command.description
    finally:
        _unload(name)


def test_entry_point_swallows_import_error_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ImportError
    try:
        module = _load_entry(name)
        assert module.__name__ == name
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_reraises_unrelated_import_errors(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, f"{name}.{PACKAGE_DIR}.core.report", None)  # a broken module of the plugin
    try:
        with pytest.raises(ImportError) as info:
            _load_entry(name)
        assert info.value.name == f"{name}.{PACKAGE_DIR}.core.report"
        assert bn.PluginCommand.registered == [] and bn.Settings.schema == {}
    finally:
        _unload(name)
