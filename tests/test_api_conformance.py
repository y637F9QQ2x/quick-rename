"""Compare the fake API and the members Quick Rename uses with the real Binary Ninja API.

The real ``binaryninja`` package is never imported (it needs the licensed native
core); its Python sources are parsed with ``ast``.  The module is skipped when no
installation is found.  Set ``BN_API_PATH`` to the directory that contains the
``binaryninja`` package to check a specific installation.
"""

from __future__ import annotations

import ast
import inspect
import os
import re

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    configured = os.environ.get("BN_API_PATH")
    if configured:
        yield configured
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.expanduser("~/binaryninja/python")
    yield "/opt/binaryninja/python"


def _find_api():
    for base in _candidates():
        package = os.path.join(base, "binaryninja")
        if os.path.isfile(os.path.join(package, "highlevelil.py")):
            return package
    return None


API = _find_api()
pytestmark = pytest.mark.skipif(API is None, reason="Binary Ninja's Python API sources were not found")

_TREES: dict = {}


def _module(name: str) -> ast.Module:
    if name not in _TREES:
        with open(os.path.join(API, name + ".py"), encoding="utf-8") as handle:
            _TREES[name] = ast.parse(handle.read())
    return _TREES[name]


def _class(module: str, name: str) -> ast.ClassDef:
    for node in _module(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}.{name} does not exist in the real API")


def _members(module: str, name: str, seen=None) -> set:
    """Methods and properties of a class, including those of base classes in the same module."""
    seen = seen or set()
    if name in seen:
        return set()
    seen.add(name)
    node = _class(module, name)
    found = {item.name for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))}
    found |= {target.id for item in node.body if isinstance(item, ast.Assign) for target in item.targets if isinstance(target, ast.Name)}
    found |= {item.target.id for item in node.body if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)}
    for base in node.bases:
        base_name = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else None
        if base_name:
            try:
                found |= _members(module, base_name, seen)
            except AssertionError:
                pass
    return found


def _parameters(module: str, qualname: str) -> list:
    scope = _module(module).body
    node = None
    for part in qualname.split("."):
        matches = [item for item in scope if isinstance(item, (ast.ClassDef, ast.FunctionDef)) and item.name == part]
        assert matches, f"{module}.{qualname} does not exist in the real API"
        node = matches[0]
        scope = node.body
    assert isinstance(node, ast.FunctionDef)
    names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
    return names[1:] if names and names[0] in ("self", "cls") else names


def _enum(name: str) -> dict:
    node = _class("enums", name)
    values = {}
    for item in node.body:
        if isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant):
            values[item.targets[0].id] = item.value.value
    return values


@pytest.mark.parametrize(
    "name",
    ["HighLevelILOperation", "TypeClass", "SymbolType", "HighlightStandardColor", "VariableSourceType", "StringType",
     "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "LogLevel", "AnalysisSkipReason", "BuiltinType",
     "SettingsScope"],
)
def test_fake_enums_match_the_real_values(name):
    real = _enum(name)
    ours = {member_name: int(member.value) for member_name, member in getattr(fake, name).__members__.items()}
    assert ours == real


def test_adapter_operation_names_exist():
    real = set(_enum("HighLevelILOperation"))
    source = open(os.path.join(ROOT, "quick_rename", "bn_adapter.py"), encoding="utf-8").read()
    used = set(re.findall(r'"(HLIL_[A-Z_]+)"', source))
    assert used and used <= real, used - real


HLIL_MEMBERS = {
    "HighLevelILInstruction": {"operation", "operands", "expr_type", "derived_string_reference", "function"},
    "HighLevelILBlock": {"body"},
    "HighLevelILIf": {"condition", "true", "false"},
    "HighLevelILWhile": {"condition", "body"},
    "HighLevelILDoWhile": {"body", "condition"},
    "HighLevelILFor": {"init", "condition", "update", "body"},
    "HighLevelILSwitch": {"condition", "default", "cases"},
    "HighLevelILCase": {"values", "body"},
    "HighLevelILRet": {"src"},
    "HighLevelILJump": {"dest"},
    "HighLevelILVarInit": {"dest", "src"},
    "HighLevelILAssign": {"dest", "src"},
    "HighLevelILAssignUnpack": {"dest", "src"},
    "HighLevelILVar": {"var"},
    "HighLevelILVarDeclare": {"var"},
    "HighLevelILStructField": {"src", "offset", "member_index"},
    "HighLevelILDerefField": {"src", "offset", "member_index"},
    "HighLevelILArrayIndex": {"src", "index"},
    "HighLevelILSplit": {"high", "low"},
    "HighLevelILDeref": {"src"},
    "HighLevelILAddressOf": {"src"},
    "HighLevelILZx": {"src"},
    "HighLevelILConst": {"constant"},
    "HighLevelILConstPtr": {"constant", "string"},
    "HighLevelILImport": {"constant"},
    "HighLevelILExternPtr": {"constant"},
    "HighLevelILConstData": {"constant_data"},
    "HighLevelILCall": {"dest", "params"},
    "HighLevelILTailcall": {"dest", "params"},
    "HighLevelILSyscall": {"params"},
    "HighLevelILIntrinsic": {"params", "intrinsic"},
    "HighLevelILStructInit": {"fields"},
    "HighLevelILPassByRef": {"src"},
    "HighLevelILReturnByRef": {"src"},
    "HighLevelILFunction": {"root", "source_function"},
}


@pytest.mark.parametrize("name", sorted(HLIL_MEMBERS))
def test_hlil_members_used_by_the_adapter_exist(name):
    assert HLIL_MEMBERS[name] <= _members("highlevelil", name)


@pytest.mark.parametrize(
    "module, name, members",
    [
        ("function", "Function", {"vars", "parameter_vars", "hlil", "analysis_skipped", "symbol", "start", "arch", "view", "type", "name",
                                  "create_user_var", "is_var_user_defined", "delete_user_var", "store_metadata", "query_metadata",
                                  "remove_metadata", "callees", "reanalyze"}),
        ("binaryview", "BinaryView", {"get_function_at", "get_symbol_at", "get_data_var_at", "undoable_transaction", "update_analysis",
                                      "functions", "show_markdown_report", "store_metadata", "query_metadata",
                                      "remove_metadata"}),
        ("binaryview", "BinaryViewType", {"add_binaryview_initial_analysis_completion_event"}),
        ("binaryview", "DerivedString", {"value"}),
        ("binaryview", "StringRef", {"__bytes__", "__str__"}),
        ("architecture", "Architecture", {"name", "regs", "get_reg_name"}),
        ("architecture", "RegisterInfo", {"full_width_reg"}),
        ("lowlevelil", "ILIntrinsic", {"name"}),
        ("interaction", "CheckboxField", {"prompt", "result"}),
        ("interaction", "LabelField", {"__init__"}),
        ("interaction", "SeparatorField", {"_fill_core_struct"}),
        ("binaryview", "DataVariable", {"type"}),
        ("variable", "Variable", {"name", "type", "source_type", "index", "storage"}),
        ("variable", "ConstantData", {"data", "data_and_builtin"}),
        ("types", "CoreSymbol", {"name", "short_name", "full_name", "type"}),
        ("types", "Type", {"type_class", "deref_named_type_reference", "get_string_before_name", "get_string_after_name"}),
        ("types", "PointerType", {"target"}),
        ("types", "StructureType", {"members"}),
        ("types", "FunctionType", {"parameters", "has_variable_arguments", "return_value"}),
        ("types", "FunctionParameter", {"name", "type"}),
        ("types", "StructureMember", {"name", "offset"}),
        ("types", "BoolWithConfidence", {"value"}),
        ("plugin", "PluginCommand", {"register", "register_for_function", "register_for_high_level_il_instruction"}),
        ("plugin", "BackgroundTaskThread", {"run", "start", "progress", "cancelled"}),
        ("settings", "Settings", {"register_group", "register_setting", "contains", "get_bool", "get_integer", "get_string",
                                  "get_string_list", "set_string"}),
    ],
)
def test_api_members_used_by_the_plugin_exist(module, name, members):
    assert members <= _members(module, name)


@pytest.mark.parametrize(
    "module, qualname, fake_function",
    [
        ("function", "Function.create_user_var", fake.Function.create_user_var),
        ("plugin", "PluginCommand.register", fake.PluginCommand.register),
        ("plugin", "PluginCommand.register_for_function", fake.PluginCommand.register_for_function),
        ("plugin", "PluginCommand.register_for_high_level_il_instruction", fake.PluginCommand.register_for_high_level_il_instruction),
        ("function", "Function.delete_user_var", fake.Function.delete_user_var),
        ("function", "Function.is_var_user_defined", fake.Function.is_var_user_defined),
        ("function", "Function.store_metadata", fake.Function.store_metadata),
        ("function", "Function.query_metadata", fake.Function.query_metadata),
        ("function", "Function.remove_metadata", fake.Function.remove_metadata),
        ("function", "Function.reanalyze", fake.Function.reanalyze),
        ("binaryview", "BinaryView.show_markdown_report", fake.BinaryView.show_markdown_report),
        ("binaryview", "BinaryView.store_metadata", fake.BinaryView.store_metadata),
        ("binaryview", "BinaryView.query_metadata", fake.BinaryView.query_metadata),
        ("binaryview", "BinaryView.remove_metadata", fake.BinaryView.remove_metadata),
        ("binaryview", "BinaryViewType.add_binaryview_initial_analysis_completion_event",
         fake.BinaryViewType.add_binaryview_initial_analysis_completion_event),
        ("architecture", "Architecture.get_reg_name", fake.Architecture.get_reg_name),
        ("interaction", "CheckboxField.__init__", fake.CheckboxField.__init__),
        ("interaction", "LabelField.__init__", fake.LabelField.__init__),
        ("interaction", "get_form_input", fake.get_form_input),
        ("settings", "Settings.get_string_list", fake.Settings.get_string_list),
        ("settings", "Settings.set_string", fake.Settings.set_string),
        ("plugin", "BackgroundTaskThread.__init__", fake.BackgroundTaskThread.__init__),
        ("settings", "Settings.register_group", fake.Settings.register_group),
        ("settings", "Settings.register_setting", fake.Settings.register_setting),
        ("settings", "Settings.get_bool", fake.Settings.get_bool),
        ("settings", "Settings.get_integer", fake.Settings.get_integer),
        ("settings", "Settings.get_string", fake.Settings.get_string),
        ("interaction", "get_save_filename_input", fake.get_save_filename_input),
        ("interaction", "get_open_filename_input", fake.get_open_filename_input),
        ("interaction", "show_markdown_report", fake.show_markdown_report),
        ("interaction", "show_message_box", fake.show_message_box),
        ("log", "log_info", fake.log_info),
        ("log", "log_warn", fake.log_warn),
        ("log", "log_error", fake.log_error),
        ("mainthread", "execute_on_main_thread", fake.execute_on_main_thread),
        ("binaryview", "BinaryView.get_function_at", fake.BinaryView.get_function_at),
        ("binaryview", "BinaryView.get_symbol_at", fake.BinaryView.get_symbol_at),
        ("binaryview", "BinaryView.get_data_var_at", fake.BinaryView.get_data_var_at),
    ],
)
def test_fake_signatures_match_the_real_ones(module, qualname, fake_function):
    ours = [name for name in inspect.signature(fake_function).parameters if name not in ("self", "cls")]
    assert ours == _parameters(module, qualname)


def test_core_ui_enabled_is_exported():
    names = {node.name for node in _module("__init__").body if isinstance(node, ast.FunctionDef)}
    assert "core_ui_enabled" in names
