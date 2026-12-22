"""Regression tests for adversarial inputs: slow regexes, cancellation inside one function, the model
node limit, over-long qualified call targets, register-like debug names, preprocessor comments,
SAL-looking function names and learned ``this`` parameters."""

from __future__ import annotations

import os
import sys
import time

import binaryninja as bn
import pytest
from binaryninja import HLIL, Type, VariableSourceType

from quick_rename import bn_adapter as adapter
from quick_rename import plugin
from quick_rename.core import models as models_module
from quick_rename.core import rules as rules_module
from quick_rename.core.detector import SOURCE_REGISTER, classify_variable
from quick_rename.core.engine import RenameEngine, RenameResult
from quick_rename.core.models import Assign, Call, FuncModel, StrConst, Var
from quick_rename.core.naming import _FORMAT_SPEC, string_slug
from quick_rename.core.rules import StringConstRule, default_rules
from quick_rename.core.signatures import ParseError, parse_signatures

REG = VariableSourceType.RegisterVariableSourceType
STACK = VariableSourceType.StackVariableSourceType


def make_view(arch="x86_64"):
    return bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture(arch))


# ------------------------------------------------------------ printf regex


def test_the_printf_conversion_pattern_does_not_backtrack_quadratically():
    evil = "%" + "0" * 40_000 + "." + "0" * 40_000
    started = time.perf_counter()
    outputs = [_FORMAT_SPEC.sub(" ", text) for text in (evil, "%" + "0" * 40_000, "%1$" * 10_000)]
    elapsed = time.perf_counter() - started
    assert all(isinstance(output, str) and len(output) <= 80_002 for output in outputs)
    if os.environ.get("QUICK_RENAME_PERF"):
        assert elapsed < 5.0  # quadratic backtracking took minutes here


def test_printf_conversions_are_still_dropped():
    assert string_slug("%s: %08lx %-10.4f %1$s %% %*d %.*s %I64u %hhd") == ""
    assert string_slug("open %s failed") == "open_failed"
    assert string_slug("%'.2f total") == "total"


@pytest.mark.parametrize(
    "text, slug",
    [
        ("%10000d items", "items"),
        ("%1234$s y", "y"),
        ("%12345.2f z", "z"),
        ("%-------5d x", "x"),
        ("%0005d w", "w"),
        ("%00$d v", "v"),
        ("%-0+ #'00012.000034lld u", "u"),
    ],
)
def test_long_printf_widths_flags_and_positions_are_dropped(text, slug):
    assert string_slug(text) == slug

def test_string_rule_slugs_each_text_once_and_skips_named_variables(monkeypatch):
    calls = []
    real = rules_module.string_slug

    def counting(value, **kwargs):
        calls.append(value)
        return real(value, **kwargs)

    monkeypatch.setattr(rules_module, "string_slug", counting)
    evil = "%" + "0" * 1023
    named = [Var(f"name_{index}", False) for index in range(100)]
    auto = [Var(f"var_{index}", True) for index in range(100)]
    stmts = [Assign(var, StrConst(evil)) for var in named + auto]
    stmts.append(Call("strcpy", (named[0], StrConst("/etc/fstab"))))
    func = FuncModel("f", (), tuple(stmts), tuple(named + auto))
    out = StringConstRule().apply(func)
    assert calls == [evil]  # one slug for the 100 open variables, none for the named ones
    assert set(out) == {var.name for var in auto}


# ------------------------------------------------------------ cancellation


def test_the_engine_stops_when_asked():
    func = FuncModel("f", (), tuple(Assign(Var(f"var_{index}", True), StrConst(f"/etc/file{index}")) for index in range(20)),
                     tuple(Var(f"var_{index}", True) for index in range(20)))
    polls = []

    def stop():
        polls.append(1)
        return True

    result = RenameEngine(default_rules()).run(func, should_stop=stop)
    assert polls == [1] and result.renames == () and not result.converged
    full = RenameEngine(default_rules()).run(func, should_stop=lambda: False)
    assert full.converged and len(full.renames) == 20 and full == RenameEngine(default_rules()).run(func)


def big_function(count):
    bv = make_view()
    func = bv.add_function(0x1000)
    x = func.add_var("var_8", Type.pointer(Type.char()), source_type=STACK)
    func.root = HLIL.block(*[HLIL.assign(HLIL.var(x), HLIL.const_ptr(0x2000, "/etc/passwd")) for _ in range(count)])
    return func


def test_the_conversion_and_process_function_stop_when_asked():
    func = big_function(2000)
    build = adapter.build_model(func, should_stop=lambda: True)
    assert build.truncated and len(build.model.stmts) < 2000
    assert len(adapter.build_model(func, should_stop=lambda: False).model.stmts) == 2000
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=True, should_stop=lambda: True)
    assert "cancelled" in outcome.notes and not outcome.applied
    assert [var.name for var in func.vars] == ["var_8"]


def test_call_order_stops_when_asked():
    bv = make_view()
    functions = [bv.add_function(0x1000 + index * 0x100) for index in range(5)]
    reads = []

    def stop():
        reads.append(1)
        return len(reads) > 2

    assert adapter.call_order(list(reversed(functions)), should_stop=stop) == list(reversed(functions))
    assert len(reads) == 3


def test_a_cancelled_run_over_all_functions_reads_no_function(monkeypatch):
    bv = make_view()
    for index in range(5):
        bv.add_function(0x1000 + index * 0x100)
    checked = []
    monkeypatch.setattr(adapter, "is_library_function", lambda func: checked.append(func) or False)
    task = plugin.RenameAllTask(bv, adapter.RenameConfig(), apply=False)
    task.cancel()
    task.run()
    assert task.was_cancelled and task.entries == [] and checked == []


def test_rename_all_reads_the_signature_file_in_the_background_task(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_RUNNING", set())
    assert plugin.register() is True
    bv = make_view()
    bv.add_function(0x1000)
    real = plugin._config
    inside = []

    def config(view):
        frame = sys._getframe(1)
        inside.append(frame.f_code is plugin.RenameAllTask.run.__code__)
        return real(view)

    monkeypatch.setattr(plugin, "_config", config)
    bn.PluginCommand.find(plugin.MENU + "Preview Renames in All Functions").action(bv)
    assert inside == [True]


# ------------------------------------------------------------ model node limit


def test_a_function_over_the_model_node_limit_is_truncated(monkeypatch):
    monkeypatch.setattr(models_module, "MAX_NODES", 100)
    monkeypatch.setattr(adapter, "MAX_NODES", 100)
    bv = make_view()
    func = bv.add_function(0x1000)
    x = func.add_var("var_8", source_type=STACK)
    # each statement is one expr() call but three model nodes (Assign, Var, Const)
    func.root = HLIL.block(*[HLIL.assign(HLIL.var(x), HLIL.const(index)) for index in range(60)])
    build = adapter.build_model(func)
    assert build.truncated and build.model.size <= 100 and len(build.model.stmts) == 33
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert outcome.result is not None


# ------------------------------------------------------------ long qualified call targets


def test_an_over_long_qualified_member_call_keeps_the_member_name():
    bv = make_view()
    handler = Type.pointer(Type.function(Type.void(), [(Type.int(4), "signum")]))
    member = "on_" + "x" * 1020
    owner = "O" * 100
    bv.types[owner] = Type.structure(owner, [(member, handler, 0)])
    func = bv.add_function(0x1000)
    holder = func.add_var("var_40", Type.structure(owner, [(member, handler, 0)]), source_type=STACK)
    signal = func.add_var("var_48", Type.int(4), source_type=STACK)
    dest = HLIL.op("HLIL_STRUCT_FIELD", expr_type=handler, src=HLIL.var(holder), offset=0, member_index=0)
    call = HLIL.call(dest, HLIL.var(signal))
    func.root = HLIL.block(call)
    build = adapter.build_model(func)
    assert [stmt.target for stmt in build.model.stmts] == [member]
    assert not any("could not be modelled" in note for note in build.notes)
    assert adapter.line_variables(func, HLIL.ret(call)) == {"var_48"}


def test_a_return_line_that_cannot_be_modelled_gives_no_variables(monkeypatch):
    bv = make_view()
    func = bv.add_function(0x1000)
    x = func.add_var("var_8", source_type=STACK)

    def broken(*args, **kwargs):
        raise models_module.ModelError("cannot model")

    monkeypatch.setattr(adapter._Converter, "expr", broken)
    assert adapter.line_variables(func, HLIL.ret(HLIL.var(x))) == set()


# ------------------------------------------------------------ register-like debug names


@pytest.mark.parametrize("name", ["c1", "s1", "s2", "k1", "p1", "d1", "a1", "o1", "z1", "c2", "rax1"])
@pytest.mark.parametrize("user", [False, None])
def test_debug_names_that_look_like_other_registers_are_kept(name, user):
    assert not classify_variable(name, "x86_64", source=SOURCE_REGISTER, storage_registers={"rbx", "ebx", "bx", "bl"},
                                 arch_registers=["rax", "rbx"], user_defined=user)


@pytest.mark.parametrize("name", ["rbx", "rbx_1", "ebx", "bl_2", "rbx1", "rax", "rax_1", "eax_3", "xmm0", "k1_1"])
def test_register_names_are_still_generated(name):
    assert classify_variable(name, "x86_64", source=SOURCE_REGISTER, storage_registers={"rbx", "ebx", "bx", "bl"},
                             arch_registers=["rax", "rbx"], user_defined=False)


def test_a_mask_register_variable_keeps_its_own_register_name():
    assert classify_variable("k1", "x86_64", source=SOURCE_REGISTER, storage_registers={"k1"}, user_defined=False)
    assert classify_variable("k1", "x86_64", source=SOURCE_REGISTER, storage_registers={"k1"}, user_defined=True)


def test_a_prototype_parameter_named_like_a_flag_is_not_renamed():
    registers = {"rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "rbx": "rbx", "ebx": "rbx", "rcx": "rcx", "rdi": "rdi"}
    bv = bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture("x86_64", registers=registers))
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.void(), [(Type.pointer(Type.void()), "ptr")])), "free")
    func = bv.add_function(0x1000)
    key = func.add_var("k1", Type.pointer(Type.char()), source_type=REG, param=True)
    key.storage = 4  # rbx: k1 (MurmurHash style) is a debug-information name, not its register
    func.root = HLIL.block(HLIL.call(HLIL.import_(0x100), HLIL.var(key)))
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert outcome.result is not None and "k1" not in outcome.result.mapping


# ------------------------------------------------------------ signature files


def test_a_block_comment_opened_in_a_directive_is_skipped_whole():
    text = (
        "#define FLAG_A 1 /* the first\n   flag's value */\n"
        "int open_thing(const char *path);\n"
        "#define S \"/*\"\n"
        "int read_thing(int fd);\n"
        "#define T 2 // it's /* not a block comment\n"
        "int close_thing(int fd);\n"
        "#define U 3 /* one */ /* two\n */ \\\n  + 4\n"
        "int last_thing(int fd);\n"
    )
    result = parse_signatures(text)
    assert result.errors == ()
    assert [signature.name for signature in result.signatures] == ["open_thing", "read_thing", "close_thing", "last_thing"]
    assert result.signatures[0].return_type == "int"


def test_an_unterminated_comment_in_a_directive_ends_the_file():
    text = "int first(int a);\n#define X /* never closed\nint lost(int b);\n"
    result = parse_signatures(text)
    assert [signature.name for signature in result.signatures] == ["first"]
    # reported like an unterminated comment outside a directive, never dropped silently
    assert result.error_count == 1 and not result.ok
    issue = result.errors[0]
    assert (issue.line, issue.column) == (2, 11) and "unterminated comment" in issue.message
    with pytest.raises(ParseError, match="unterminated comment") as info:
        parse_signatures(text, strict=True)
    assert (info.value.line, info.value.column) == (2, 11)
    continued = parse_signatures("#define Y 1 \\\n  /* a */ + /* open\nint lost(int b);\n")
    assert continued.signatures == () and [(issue.line, issue.column) for issue in continued.errors] == [(2, 13)]


def test_functions_named_like_sal_annotations_are_read():
    result = parse_signatures(
        "void __out_of_memory(int code);\n"
        "void _Init_(int count);\n"
        "_Success_(return != 0) int _Check_(_In_reads_(n) const char *buf, int n);\n"
        "_Check_return_ int plain(_In_ int value);\n"
    )
    assert result.errors == ()
    assert [(signature.name, signature.param_names) for signature in result.signatures] == [
        ("__out_of_memory", ("code",)),
        ("_Init_", ("count",)),
        ("_Check_", ("buf", "n")),
        ("plain", ("value",)),
    ]


# ------------------------------------------------------------ learned signatures


def test_learned_signatures_drop_this_and_self():
    this, width = Var("this", False), Var("width", False)
    model = FuncModel("Widget::resize", (this, width), (), (this, width), "x86_64")
    learned = adapter._learned_signature("Widget::resize", model, RenameResult("Widget::resize", (), 1, True))
    assert learned is not None and learned.param_names == (None, "width")
    only_self = FuncModel("m", (Var("self", False),), (), (Var("self", False),), "x86_64")
    assert adapter._learned_signature("m", only_self, RenameResult("m", (), 1, True)) is None
