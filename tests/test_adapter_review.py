"""bn_adapter: return names learned from unnamed functions in runs over many functions, and lists cut at a
limit, which are noted in the report and logged as warnings instead of being dropped silently."""

from __future__ import annotations

import binaryninja as bn
import pytest
from binaryninja import HLIL, Type, VariableSourceType

from quick_rename import bn_adapter as adapter
from quick_rename.core.engine import RenameResult
from quick_rename.core.signatures import Param, Signature

STACK = VariableSourceType.StackVariableSourceType


def make_view():
    return bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture("x86_64"))


def add_var(func, name, type_=None, *, param=False):
    return func.add_var(name, type_ if type_ is not None else Type.int(8), source_type=STACK, param=param)


def importing(bv, address, name):
    bv.define_data_var(address, Type.pointer(Type.void()), name)
    return HLIL.import_(address)


def caller_of(bv, callee_start, start=0x1000):
    caller = bv.add_function(start)
    receiver = add_var(caller, "var_8")
    caller.root = HLIL.block(HLIL.var_init(receiver, HLIL.call(HLIL.const_ptr(callee_start))))
    return caller


def run(funcs, config=None):
    """Process ``funcs`` (callees first) the way a run over all functions does; the outcomes by label."""
    learned = {}
    outcomes = {}
    for func in adapter.call_order(funcs):
        outcome = adapter.process_function(func, config or adapter.RenameConfig(), apply=False, learned=learned)
        outcomes[outcome.function] = outcome
    return outcomes, learned


def opener(bv, *, start=0x2000, name=None, extra_return=None, cast=False):
    """``sub_2000``: ``var_10 = CreateFileW(...); return var_10`` (plus ``extra_return``)."""
    func = bv.add_function(start, name)
    handle = add_var(func, "var_10")
    returned = HLIL.var(handle)
    if cast:
        returned = HLIL.unary("HLIL_ZX", returned)
    body = [HLIL.var_init(handle, HLIL.call(importing(bv, 0x80, "CreateFileW"), HLIL.const(0)))]
    if extra_return is not None:
        body.append(HLIL.if_(HLIL.var(handle), HLIL.ret(extra_return(func))))
    body.append(HLIL.ret(returned))
    func.root = HLIL.block(*body)
    return func


# ------------------------------------------------------------ return names


def test_a_learned_return_name_names_the_callers_receiver():
    bv = make_view()
    callee = opener(bv)
    caller = caller_of(bv, 0x2000)
    outcomes, learned = run([caller, callee])
    assert learned["sub_2000"] == Signature("sub_2000", (), return_name="hFile")
    assert outcomes["sub_1000"].result.mapping == {"var_8": "hFile"}
    evidence = {rename.old: rename.evidence for rename in outcomes["sub_1000"].result.renames}
    assert evidence["var_8"] == ("return value of sub_2000",)
    # a run over one function learns nothing from elsewhere: the call of sub_2000 is still ignored
    alone = adapter.process_function(caller, adapter.RenameConfig(), apply=False)
    assert alone.result.mapping == {}


def test_return_names_chain_through_several_unnamed_functions():
    bv = make_view()
    opener(bv, start=0x3000)
    middle = bv.add_function(0x2000)
    value = add_var(middle, "var_18")
    middle.root = HLIL.block(HLIL.var_init(value, HLIL.call(HLIL.const_ptr(0x3000))), HLIL.ret(HLIL.var(value)))
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert learned["sub_2000"].return_name == "hFile" and learned["sub_3000"].return_name == "hFile"
    assert outcomes["sub_1000"].result.mapping == {"var_8": "hFile"}


@pytest.mark.parametrize("cast", [False, True])
def test_constant_returns_and_casts_do_not_spoil_the_name(cast):
    bv = make_view()
    opener(bv, extra_return=lambda func: HLIL.const(0), cast=cast)
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert learned["sub_2000"].return_name == "hFile"
    assert outcomes["sub_1000"].result.mapping == {"var_8": "hFile"}


@pytest.mark.parametrize(
    "other",
    [
        lambda func: HLIL.var(add_var(func, "var_20")),  # a second variable
        lambda func: HLIL.binary("HLIL_ADD", HLIL.const(1), HLIL.const(2)),  # an expression
        lambda func: HLIL.const_ptr(0x90, "text"),  # a string
    ],
)
def test_conflicting_returns_teach_nothing(other):
    bv = make_view()
    opener(bv, extra_return=other)
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert "sub_2000" not in learned
    assert outcomes["sub_1000"].result.mapping == {}


def test_several_returned_values_teach_nothing():
    bv = make_view()
    func = bv.add_function(0x2000)
    low, high = add_var(func, "var_10"), add_var(func, "var_18")
    func.root = HLIL.block(HLIL.ret(HLIL.var(low), HLIL.var(high)))
    caller_of(bv, 0x2000)
    _, learned = run(bv.functions)
    assert "sub_2000" not in learned


def test_named_functions_keep_their_own_return_names():
    bv = make_view()
    opener(bv, name="open_config")
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert "open_config" not in learned  # no parameters and no return name learned for a named function
    assert outcomes["sub_1000"].result.mapping == {"var_8": "config"}  # as before: the verb-stripped callee name


def test_a_returned_parameter_is_not_a_return_name():
    bv = make_view()
    func = bv.add_function(0x2000)
    param = add_var(func, "arg1", param=True)
    func.root = HLIL.block(HLIL.call(importing(bv, 0x80, "CloseHandle"), HLIL.var(param)), HLIL.ret(HLIL.var(param)))
    caller_of(bv, 0x2000)
    _, learned = run(bv.functions)
    assert learned["sub_2000"].return_name is None and learned["sub_2000"].param_names == ("hObject",)


@pytest.mark.parametrize(
    "callee_name, expected_local",
    [("GetThing", "Thing"), ("parse_header", "parse_header_result")],
)
def test_weak_names_derived_from_a_callee_name_are_not_passed_on(callee_name, expected_local):
    bv = make_view()
    func = bv.add_function(0x2000)
    value = add_var(func, "var_10")
    func.root = HLIL.block(HLIL.var_init(value, HLIL.call(importing(bv, 0x80, callee_name))), HLIL.ret(HLIL.var(value)))
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert outcomes["sub_2000"].result.mapping == {"var_10": expected_local}
    assert "sub_2000" not in learned
    assert outcomes["sub_1000"].result.mapping == {}


@pytest.mark.parametrize("exit_shape", ["tailcall", "jump"])
def test_a_tail_call_or_jump_out_of_the_function_teaches_nothing(exit_shape):
    bv = make_view()
    func = bv.add_function(0x2000)
    handle = add_var(func, "var_10")
    if exit_shape == "tailcall":
        last = HLIL.tailcall(importing(bv, 0x88, "ExitProcess"), HLIL.const(1))
    else:
        last = HLIL.jump(HLIL.var(add_var(func, "var_20")))
    func.root = HLIL.block(
        HLIL.var_init(handle, HLIL.call(importing(bv, 0x80, "CreateFileW"), HLIL.const(0))),
        HLIL.if_(HLIL.var(handle), HLIL.ret(HLIL.var(handle))),
        last,
    )
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert outcomes["sub_2000"].result.mapping["var_10"] == "hFile"  # the function itself is still named
    assert learned.get("sub_2000") is None or learned["sub_2000"].return_name is None
    assert outcomes["sub_1000"].result.mapping == {}


def test_a_weak_name_derived_from_a_resolved_function_is_not_passed_on():
    bv = make_view()
    func = bv.add_function(0x2000)
    pointer, value = add_var(func, "var_10"), add_var(func, "var_18")
    func.root = HLIL.block(
        HLIL.var_init(
            pointer,
            HLIL.call(importing(bv, 0x80, "GetProcAddress"), HLIL.const(0), HLIL.const_ptr(0x90, "GetFooBarBaz")),
        ),
        HLIL.var_init(value, HLIL.call(HLIL.var(pointer))),
        HLIL.ret(HLIL.var(value)),
    )
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert outcomes["sub_2000"].result.mapping["var_18"] == "FooBarBaz"
    assert "sub_2000" not in learned
    assert outcomes["sub_1000"].result.mapping == {}


def test_a_known_return_name_of_a_resolved_function_is_passed_on():
    bv = make_view()
    func = bv.add_function(0x2000)
    pointer, value = add_var(func, "var_10"), add_var(func, "var_18")
    func.root = HLIL.block(
        HLIL.var_init(
            pointer,
            HLIL.call(importing(bv, 0x80, "GetProcAddress"), HLIL.const(0), HLIL.const_ptr(0x90, "CreateFileW")),
        ),
        HLIL.var_init(value, HLIL.call(HLIL.var(pointer), HLIL.const(0))),
        HLIL.ret(HLIL.var(value)),
    )
    caller_of(bv, 0x2000)
    outcomes, learned = run(bv.functions)
    assert learned["sub_2000"].return_name == "hFile"
    assert outcomes["sub_1000"].result.mapping == {"var_8": "hFile"}


def test_names_given_by_a_person_are_passed_on_unless_generic():
    bv = make_view()
    func = bv.add_function(0x2000)
    value = add_var(func, "pConfig")
    func.user_vars[value] = (value.type, "pConfig")
    func.root = HLIL.block(HLIL.ret(HLIL.var(value)))
    generic = bv.add_function(0x3000)
    buffer = add_var(generic, "buffer")
    generic.user_vars[buffer] = (buffer.type, "buffer")
    generic.root = HLIL.block(HLIL.ret(HLIL.var(buffer)))
    caller_of(bv, 0x2000)
    caller_of(bv, 0x3000, start=0x4000)
    outcomes, learned = run(bv.functions)
    assert learned["sub_2000"].return_name == "pConfig" and "sub_3000" not in learned
    assert outcomes["sub_1000"].result.mapping == {"var_8": "pConfig"}
    assert outcomes["sub_4000"].result.mapping == {}


def test_generated_and_numbered_names_are_not_passed_on():
    model_func = adapter.FuncModel
    from quick_rename.core.models import Var

    def learn(name, *, auto, renamed_to=None, label="sub_10", kept=()):
        model = model_func(label, (), (), (Var(name, auto, None),), "x86_64")
        renames = () if renamed_to is None else (adapter.Rename(name, renamed_to, ("x",)),)
        result = RenameResult(label, renames, 1, True, kept=kept)
        signature = adapter._learned_signature(label, model, result, returned=name, generic_names=frozenset({"buf"}))
        return None if signature is None else signature.return_name

    assert learn("var_8", auto=True) is None  # still the generated name
    assert learn("var_8", auto=True, renamed_to="hFile") == "hFile"
    assert learn("var_8", auto=True, renamed_to="hFile_2") is None
    assert learn("var_8", auto=True, renamed_to="buf") is None
    assert learn("var_8", auto=True, renamed_to="result") is None
    assert learn("var_8", auto=True, renamed_to="this") is None
    assert learn("hKey", auto=True, kept=("hKey",)) == "hKey"  # confirmed under the name it had
    assert learn("hKey", auto=False, label="j_sub_10") == "hKey"
    assert learn("hKey", auto=False, label="RegHelper") is None
    assert learn("hKey", auto=False, label="sub_10") == "hKey"
    model = model_func("sub_10", (), (), (), "x86_64")
    assert adapter._learned_signature("sub_10", model, RenameResult("sub_10", (), 1, True), returned="gone") is None


def test_recursion_learns_nothing():
    bv = make_view()
    func = bv.add_function(0x2000)
    value = add_var(func, "var_10")
    func.root = HLIL.block(HLIL.var_init(value, HLIL.call(HLIL.const_ptr(0x2000))), HLIL.ret(HLIL.var(value)))
    func.callee_starts = [0x2000]
    outcomes, learned = run([func])
    assert outcomes["sub_2000"].result.mapping == {} and learned == {}


def test_a_learned_return_name_keeps_the_parameter_names_of_binary_ninjas_type():
    bv = make_view()
    typed = Type.function(Type.int(8), [(Type.int(8), "hKey")])
    callee = bv.add_function(0x2000, type=typed)
    handle = add_var(callee, "var_10")
    callee.root = HLIL.block(
        HLIL.var_init(handle, HLIL.call(importing(bv, 0x80, "CreateFileW"), HLIL.const(0))), HLIL.ret(HLIL.var(handle))
    )
    caller = bv.add_function(0x1000)
    receiver, key = add_var(caller, "var_8"), add_var(caller, "var_18")
    caller.root = HLIL.block(HLIL.var_init(receiver, HLIL.call(HLIL.const_ptr(0x2000), HLIL.var(key))))
    outcomes, learned = run(bv.functions)
    assert learned["sub_2000"].return_name == "hFile" and learned["sub_2000"].param_names == ()
    assert outcomes["sub_1000"].result.mapping == {"var_8": "hFile", "var_18": "hKey"}
    # a type that already returns something keeps its own return information
    typed_return = Signature("sub_2000", (Param("hKey"),), return_name="key")
    database = adapter.RenameConfig().database([typed_return])
    assert database.lookup("sub_2000").return_name == "key"


def test_the_learned_parameter_names_are_unchanged_for_named_functions():
    bv = make_view()
    callee = bv.add_function(0x2000, "helper")
    param = add_var(callee, "arg1", param=True)
    callee.root = HLIL.block(HLIL.call(importing(bv, 0x80, "CloseHandle"), HLIL.var(param)))
    _, learned = run([callee])
    assert learned == {"helper": Signature("helper", (Param("hObject", ""),))}


# ------------------------------------------------------------------ list caps


def test_call_arguments_beyond_the_limit_are_noted_and_logged():
    bv = make_view()
    func = bv.add_function(0x1000)
    first = add_var(func, "var_8")
    args = [HLIL.var(first)] + [HLIL.const(index) for index in range(adapter.MAX_ARGS)]
    func.root = HLIL.block(HLIL.call(importing(bv, 0x80, "CloseHandle"), *args))
    build = adapter.build_model(func)
    note = f"at least {adapter.MAX_ARGS + 1} call arguments in one list; only the first {adapter.MAX_ARGS} were read"
    assert note in build.notes
    assert f"sub_1000: {note}" in bn.logged("warn")
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert note in outcome.notes and outcome.result.mapping == {"var_8": "hObject"}  # the rest is still used


def test_a_list_at_the_limit_is_not_noted():
    bv = make_view()
    func = bv.add_function(0x1000)
    func.root = HLIL.block(HLIL.call(importing(bv, 0x80, "f"), *[HLIL.const(i) for i in range(adapter.MAX_ARGS)]))
    assert adapter.build_model(func).notes == () and bn.logged("warn") == []


def test_structure_members_beyond_the_limit_are_noted():
    bv = make_view()
    members = [(f"m{index}", Type.int(4), index * 4) for index in range(adapter._MAX_MEMBERS + 1)]
    struct = Type.structure("big", members)
    func = bv.add_function(0x1000)
    pointer, value = add_var(func, "var_8", Type.pointer(struct)), add_var(func, "var_10")
    func.root = HLIL.block(HLIL.var_init(value, HLIL.deref_field(HLIL.var(pointer), 4 * adapter._MAX_MEMBERS)))
    build = adapter.build_model(func)
    assert any("structure members in one list" in note and f"at least {adapter._MAX_MEMBERS + 1}" in note for note in build.notes)


def test_statements_and_variables_beyond_the_limit_are_noted(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_LIST_ITEMS", 3)
    bv = make_view()
    func = bv.add_function(0x1000)
    func.root = HLIL.block(*[HLIL.call(importing(bv, 0x80, "f")) for _ in range(5)])
    notes = adapter.build_model(func).notes
    assert "at least 4 statements in one list; only the first 3 were read" in notes

    monkeypatch.setattr(adapter, "MAX_VARS", 2)
    many = bv.add_function(0x2000)
    for index in range(4):
        add_var(many, f"var_{index * 8 + 8:x}")
    many.root = HLIL.block()
    assert "at least 3 variables in one list; only the first 2 were read" in adapter.build_model(many).notes
    found = adapter._all_vars(many)
    assert len(found) == 2 and any("at least 3 variables" in text for text in bn.logged("warn"))


def test_line_variables_log_a_cut_list():
    bv = make_view()
    func = bv.add_function(0x1000)
    first = add_var(func, "var_8")
    line = HLIL.call(importing(bv, 0x80, "f"), HLIL.var(first), *[HLIL.const(i) for i in range(adapter.MAX_ARGS)])
    assert adapter.line_variables(func, line) == {"var_8"}
    assert any(text.startswith("sub_1000: at least 257 call arguments") for text in bn.logged("warn"))


def test_call_order_warns_about_functions_with_too_many_callees(monkeypatch):
    monkeypatch.setattr(adapter, "_MAX_CALLEES", 1)
    bv = make_view()
    funcs = {start: bv.add_function(start) for start in (0x1000, 0x2000, 0x3000)}
    funcs[0x1000].callee_starts = [0x2000, 0x3000]
    order = adapter.call_order(bv.functions)
    assert sorted(func.start for func in order) == [0x1000, 0x2000, 0x3000]  # nothing is dropped
    warnings = bn.logged("warn")
    assert len(warnings) == 1 and "1 function(s) call more than 1 functions" in warnings[0] and "sub_1000" in warnings[0]
    bn_free = adapter.call_order([funcs[0x2000], funcs[0x3000]])
    assert len(bn_free) == 2 and len(bn.logged("warn")) == 1


def test_capped_reads_an_unreadable_value_as_empty():
    class Broken:
        def __iter__(self):
            raise RuntimeError("gone")

    assert adapter._capped(Broken()) == ([], False)
    assert adapter._capped(None) == ([], False)
    assert adapter._capped([1, 2, 3], 2) == ([1, 2], True)
    assert adapter._capped([1, 2], 2) == ([1, 2], False)
