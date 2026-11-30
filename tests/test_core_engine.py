"""The rename engine: golden results, guarantees, conflicts, fixed point and failure handling."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import ClassVar

import pytest

from _gen import ModelGenerator
from quick_rename.core import engine as engine_module
from quick_rename.core.engine import MAX_PASSES, Rename, RenameEngine, RenameResult, check_result, sanitize_name
from quick_rename.core.errors import ModelError
from quick_rename.core.models import AddrOf, Assign, Call, Const, FieldAccess, FuncModel, StrConst, UnaryOp, Var
from quick_rename.core.rules import RULE_NAMES, CopyPropRule, default_rules


def auto(name, type_hint=None):
    return Var(name, True, type_hint)


def user(name, type_hint=None):
    return Var(name, False, type_hint)


def run(func, **options):
    return RenameEngine(default_rules(**options)).run(func)


@dataclass(frozen=True)
class FixedRule:
    """Proposes the same names every time, for the variables that still carry the given names."""

    proposals: dict
    enabled: bool = True
    name: ClassVar[str] = "fixed"

    def apply(self, func):
        return {old: new for old, new in self.proposals.items() if func.lookup(old) is not None}


@dataclass(frozen=True)
class RawRule:
    """Returns exactly the given mapping."""

    proposals: dict
    enabled: bool = True
    name: ClassVar[str] = "raw"

    def apply(self, func):
        return dict(self.proposals)


# ------------------------------------------------------------------- golden


def test_golden_windows_file_reader():
    path, handle, copy = auto("var_18", "char const*"), auto("rax_1", "HANDLE"), auto("var_20", "HANDLE")
    buffer, count, length = auto("var_118", "char [0x100]"), auto("var_24", "uint32_t"), auto("rax_2", "uint64_t")
    func = FuncModel(
        "sub_401000",
        (),
        (
            Assign(path, StrConst("C:\\Windows\\win.ini")),
            Assign(handle, Call("CreateFileA", [path, Const(0x80000000), Const(1), Const(0), Const(3), Const(0x80), Const(0)])),
            Assign(copy, handle),
            Call("ReadFile", [copy, AddrOf(buffer), Const(0x100), AddrOf(count), Const(0)]),
            Call("CloseHandle", [copy]),
            Assign(length, Call("strlen", [AddrOf(buffer)])),
        ),
        (path, handle, copy, buffer, count, length),
        "x86",
    )
    result = run(func)
    assert result.renames == (
        Rename("var_18", "str_c_windows_win_ini", ("string_const",)),
        Rename("rax_1", "hFile_2", ("return_value",)),
        Rename("var_20", "hFile", ("callee_param",)),
        Rename("var_118", "Buffer", ("callee_param",)),
        Rename("var_24", "NumberOfBytesRead", ("callee_param",)),
        Rename("rax_2", "len", ("return_value",)),
    )
    # pass 1 gives the specific names, pass 2 (quiet) the held-back generic Buffer, pass 3 confirms
    assert result.converged and result.passes == 3 and result.errors == () and result.skipped == ()


def test_golden_socket_client():
    argc, argv, envp = auto("arg1", "int32_t"), auto("arg2", "char**"), auto("arg3", "char**")
    sock, fd, addr, request = auto("rax", "int32_t"), auto("var_c", "int32_t"), auto("var_28", "struct sockaddr_in"), auto("var_30", "char const*")
    received, buf = auto("rax_1", "int64_t"), auto("var_1018", "char [0x1000]")
    func = FuncModel(
        "main",
        (argc, argv, envp),
        (
            Assign(sock, Call("socket", [Const(2), Const(1), Const(0)])),
            Assign(fd, sock),
            Call("connect", [fd, AddrOf(addr), Const(16)]),
            Assign(request, StrConst("GET / HTTP/1.0\r\n\r\n")),
            Call("send", [fd, request, Const(18), Const(0)]),
            Assign(received, Call("recv", [fd, AddrOf(buf), Const(0x1000), Const(0)])),
            Call("printf", [StrConst("%s"), AddrOf(buf)]),
            Call("close", [fd]),
        ),
        (sock, fd, addr, request, received, buf),
        "x86_64",
    )
    result = run(func)
    assert result.mapping == {
        "arg1": "argc",
        "arg2": "argv",
        "arg3": "envp",
        "rax": "sockfd_2",
        "var_c": "sockfd",
        "var_28": "addr",
        "var_30": "str_get_http_1_0",
        "rax_1": "nrecv",
        "var_1018": "buf",
    }
    assert result.converged


def test_golden_structure_fields_copies_and_pointer_prefix():
    ctx = auto("arg1", "struct ctx*")
    window, copy1, copy2 = auto("rax", "HWND"), auto("rcx", "HWND"), auto("rdx", "HWND")
    name, buffer = auto("rsi", "char*"), auto("var_8", "char*")
    func = FuncModel(
        "handler",
        (ctx,),
        (
            Assign(window, FieldAccess(ctx, "hWnd", 0)),
            Assign(copy1, window),
            Assign(copy2, copy1),
            Assign(name, FieldAccess(ctx, "m_name", 8)),
            Assign(buffer, AddrOf(FieldAccess(ctx, "buffer", 16))),
            Call("puts", [name]),
        ),
        (window, copy1, copy2, name, buffer, ctx),
        "x86_64",
    )
    result = run(func, enabled={"pointer_prefix": True})
    assert result.renames == (
        Rename("rax", "hWnd", ("field_source",)),
        Rename("rcx", "hWnd_2", ("copy_prop",)),
        Rename("rdx", "hWnd_3", ("copy_prop",)),
        Rename("rsi", "p_name", ("field_source", "pointer_prefix")),
        Rename("var_8", "p_buffer", ("field_source", "pointer_prefix")),
    )
    without = run(func)
    assert without.mapping["rsi"] == "name" and without.mapping["var_8"] == "buffer"


def test_golden_chain_needs_several_passes():
    # The source name is only known after ReturnValueRule ran, so the copies are named
    # by CopyPropRule in the same pass and the second pass confirms the fixed point.
    a, b, c = auto("var_8"), auto("var_10"), auto("var_18")
    func = FuncModel("f", (), (Assign(c, b), Assign(b, a), Assign(a, Call("malloc", [Const(8)]))), (a, b, c))
    result = run(func)
    assert result.mapping == {"var_8": "mem", "var_10": "mem_2", "var_18": "mem_3"}
    assert result.passes == 2 and result.converged


# --------------------------------------------------------------- guarantees


def test_user_named_variables_are_never_renamed():
    mine = user("var_8")  # chosen by a person even though it looks generated
    func = FuncModel("f", (), (Assign(mine, StrConst("x")), Call("ReadFile", [mine])), (mine, auto("var_10")))
    result = RenameEngine([FixedRule({"var_8": "renamed"})] + default_rules()).run(func)
    assert result.renames == ()
    assert ("fixed", "var_8", "renamed", engine_module.SKIP_NOT_AUTO) in {
        (skip.rule, skip.var, skip.wanted, skip.reason) for skip in result.skipped
    }


def test_new_names_are_sanitised_and_never_look_generated():
    x, y, z, w = auto("var_8"), auto("var_10"), auto("var_18"), auto("var_20")
    func = FuncModel("f", (), (), (x, y, z, w), "x86_64")
    proposals = {"var_8": "my var/2", "var_10": "rax_7", "var_18": "!!!", "var_20": "x" * 100}
    result = RenameEngine([FixedRule(proposals)]).run(func)
    assert result.mapping == {"var_8": "my_var_2", "var_20": "x" * 64}
    reasons = {skip.var: skip.reason for skip in result.skipped}
    assert reasons == {"var_10": engine_module.SKIP_PLACEHOLDER, "var_18": engine_module.SKIP_INVALID}
    check_result(func, result)


def test_conflicts_get_numeric_suffixes():
    variables = [auto(f"var_{index:x}") for index in range(8, 40, 8)]
    taken = user("hFile")
    func = FuncModel("f", (), (Call("hFile_3", []),), tuple(variables) + (taken,))
    result = RenameEngine([FixedRule({var.name: "hFile" for var in variables})]).run(func)
    assert [rename.new for rename in result.renames] == ["hFile_2", "hFile_4", "hFile_5", "hFile_6"]


def test_reserved_function_names_are_avoided():
    x, y = auto("var_8"), auto("var_10")
    func = FuncModel("parse", (), (Call("strlen", [x]),), (x, y))
    result = RenameEngine([FixedRule({"var_8": "strlen", "var_10": "parse"})]).run(func)
    assert result.mapping == {"var_8": "strlen_2", "var_10": "parse_2"}


def test_suffixes_that_would_look_generated_are_refused():
    x, y = auto("var_8"), auto("var_10")
    func = FuncModel("f", (), (), (x, y, user("var")))
    result = RenameEngine([FixedRule({"var_8": "var"})]).run(func)
    assert result.renames == () and result.skipped[0].reason == engine_module.SKIP_NO_UNIQUE


def test_swapping_names_is_resolved_deterministically():
    x, y = auto("alpha"), auto("beta")
    func = FuncModel("f", (), (), (x, y))
    result = RenameEngine([FixedRule({"alpha": "beta", "beta": "alpha"})], max_passes=1).run(func)
    assert result.mapping == {"alpha": "beta_2", "beta": "alpha"}
    check_result(func, result)


def test_same_name_proposal_keeps_the_name_and_claims_the_variable():
    # Proposing the name a variable already has renames nothing, but the variable now
    # counts as named, so a later (lower-priority) rule cannot rename it; one more pass
    # confirms the fixed point.
    x = auto("tmp")
    result = RenameEngine([FixedRule({"tmp": "tmp"})]).run(FuncModel("f", (), (), (x,)))
    assert result.renames == () and result.converged and result.passes == 2

    @dataclass(frozen=True)
    class Later:
        target: str
        enabled: bool = True
        name: ClassVar[str] = "later"

        def apply(self, func):
            return {self.target: "other"} if func.is_unnamed(self.target) else {}

    claimed = RenameEngine([FixedRule({"tmp": "tmp"}), Later("tmp")]).run(FuncModel("f", (), (), (x,)))
    assert claimed.renames == () and claimed.converged
    unclaimed = RenameEngine([Later("tmp")]).run(FuncModel("f", (), (), (x,)))
    assert unclaimed.mapping == {"tmp": "other"}
    # the suffixed form of a taken name counts as the same name
    y, taken = auto("hFile_2"), user("hFile")
    model = FuncModel("f", (), (), (y, taken))
    suffixed = RenameEngine([FixedRule({"hFile_2": "hFile"}), Later("hFile_2")]).run(model)
    assert suffixed.renames == () and suffixed.converged
    assert RenameEngine([Later("hFile_2")]).run(model).mapping == {"hFile_2": "other"}


# ------------------------------------------------------------- fixed point


@dataclass(frozen=True)
class GrowingRule:
    """Renames the one variable again on every application: never converges."""

    enabled: bool = True
    name: ClassVar[str] = "growing"

    def apply(self, func):
        var = next(iter(func.table().values()))
        return {var.name: var.name + "x"}


def test_pass_limit_stops_a_rule_that_never_settles():
    func = FuncModel("f", (), (), (auto("tmp"),))
    result = RenameEngine([GrowingRule()]).run(func)
    assert result.passes == MAX_PASSES and not result.converged
    assert result.mapping == {"tmp": "tmp" + "x" * MAX_PASSES}
    assert result.renames[0].rules == ("growing",) * MAX_PASSES
    short = RenameEngine([GrowingRule()], max_passes=3).run(func)
    assert short.passes == 3 and short.mapping == {"tmp": "tmpxxx"}


def test_engine_validates_its_configuration():
    for bad in (0, MAX_PASSES + 1, True, 2.5, "3"):
        with pytest.raises(ValueError):
            RenameEngine([], max_passes=bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        RenameEngine([object()])
    with pytest.raises(TypeError):
        RenameEngine([FixedRule({})]).run("not a model")  # type: ignore[arg-type]
    engine = RenameEngine(default_rules(), max_passes=4)
    assert engine.max_passes == 4 and len(engine.rules) == len(RULE_NAMES) == 9


def test_disabled_rules_do_not_run():
    func = FuncModel("f", (), (), (auto("tmp"),))
    assert RenameEngine([FixedRule({"tmp": "renamed"}, enabled=False)]).run(func).renames == ()


def test_models_without_automatic_variables_or_rules():
    func = FuncModel("f", (), (Assign(user("x"), StrConst("s")),), (user("x"),))
    result = run(func)
    assert result.renames == () and result.passes == 0 and result.converged
    assert RenameEngine([]).run(FuncModel("f", (), (), (auto("tmp"),))).passes == 0


# ----------------------------------------------------------- broken rules


@dataclass(frozen=True)
class RaisingRule:
    enabled: bool = True
    name: ClassVar[str] = "raising"

    def apply(self, func):
        raise RuntimeError("boom " + "x" * 400)


@dataclass(frozen=True)
class BadReturnRule:
    value: object = None
    enabled: bool = True
    name: ClassVar[str] = "bad_return"

    def apply(self, func):
        return self.value


class ExplodingMapping(dict):
    def items(self):
        raise RuntimeError("cannot iterate")


def test_failing_rules_are_recorded_and_the_others_still_run():
    func = FuncModel("f", (), (Assign(auto("var_8"), StrConst("/etc/passwd")),), (auto("var_8"),))
    rules = [RaisingRule(), BadReturnRule(["not", "a", "mapping"]), BadReturnRule(ExplodingMapping())] + default_rules()
    result = RenameEngine(rules).run(func)
    assert result.mapping == {"var_8": "str_etc_passwd"}
    assert len(result.errors) == 3 * result.passes
    assert result.errors[0].startswith("raising: RuntimeError: boom") and len(result.errors[0]) <= 300
    assert "returned list" in result.errors[1] and "cannot iterate" in result.errors[2]


def test_malformed_proposals_are_skipped():
    func = FuncModel("f", (), (), (auto("tmp"), auto("a"), auto("b"), auto("c")))
    result = RenameEngine([RawRule({5: "x", "tmp": 7, "ghost": "spirit", "tmp2": None})]).run(func)
    assert result.renames == ()
    reasons = sorted(skip.reason for skip in result.skipped)
    assert reasons == sorted([engine_module.SKIP_BAD_TYPE] * 3 + [engine_module.SKIP_UNKNOWN])


def test_skip_list_is_capped(monkeypatch):
    monkeypatch.setattr(engine_module, "MAX_SKIPS", 3)
    func = FuncModel("f", (), (), tuple(user(f"v{index}") for index in range(10)) + (auto("tmp"),))
    result = RenameEngine([FixedRule({f"v{index}": "name" for index in range(10)})]).run(func)
    assert len(result.skipped) == 3


def test_proposal_count_is_bounded_by_the_variable_count():
    func = FuncModel("f", (), (), (auto("tmp"),))
    result = RenameEngine([RawRule({f"ghost{index}": "x" for index in range(1000)})]).run(func)
    assert len(result.skipped) == 1


# ----------------------------------------------------------------- results


def test_result_api_and_apply():
    x, y = auto("var_8"), auto("var_10")
    func = FuncModel("f", (), (Assign(x, StrConst("abc")), Assign(y, x)), (x, y))
    result = run(func)
    assert isinstance(result, RenameResult) and len(result) == 2
    assert result.mapping == {"var_8": "str_abc", "var_10": "str_abc_2"}
    applied = result.apply(func)
    assert applied.lookup("str_abc").is_auto is False and applied.lookup("var_8") is None
    kept_auto = result.apply(func, commit=False)
    assert kept_auto.lookup("str_abc").is_auto is True
    assert run(applied).renames == ()


def test_check_result_detects_broken_results():
    x, mine = auto("var_8"), user("mine")
    func = FuncModel("f", (), (), (x, mine))
    check_result(func, RenameResult("f", (Rename("var_8", "good", ("r",)),), 1, True))
    broken = [
        (Rename("mine", "other", ("r",)),),
        (Rename("var_8", "mine", ("r",)),),
        (Rename("var_8", "bad name", ("r",)),),
        (Rename("var_8", "rax_1", ("r",)),),
        (Rename("ghost", "x", ("r",)),),
    ]
    for renames in broken:
        with pytest.raises(ModelError):
            check_result(func, RenameResult("f", renames, 1, True))


def test_sanitize_name_is_exported():
    assert sanitize_name("a b") == "a_b"


# --------------------------------------------------------------- properties


@pytest.mark.parametrize("seed", range(40))
def test_properties_on_random_models(seed):
    rng = random.Random(1000 + seed)
    generator = ModelGenerator(rng)
    for _ in range(10):
        func = generator.model()
        engine = RenameEngine(default_rules(enabled={"pointer_prefix": rng.random() < 0.5}))
        result = engine.run(func)
        check_result(func, result)
        table = func.table()
        assert all(table[rename.old].is_auto for rename in result.renames)
        assert engine.run(func) == result  # deterministic
        assert RenameEngine(default_rules(enabled={"pointer_prefix": engine.rules[-1].enabled})).run(func.normalized()) == result
        if result.converged:
            assert engine.run(result.apply(func)).renames == ()  # idempotent


def test_copy_rule_alone_never_invents_names():
    rng = random.Random(7)
    generator = ModelGenerator(rng)
    for _ in range(50):
        func = generator.model()
        result = RenameEngine([CopyPropRule()]).run(func)
        sources = {var.name for var in func.table().values() if not var.is_auto}
        for rename in result.renames:
            stem = rename.new.rsplit("_", 1)[0] if rename.new.rsplit("_", 1)[-1].isdigit() else rename.new
            assert rename.new in sources or stem in sources or any(rename.new.startswith(sanitize_name(s)) for s in sources)
