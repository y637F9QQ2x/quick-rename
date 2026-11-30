"""Recognition of generated variable, field and function names."""

from __future__ import annotations

import pytest

from quick_rename.core.detector import (
    ARCH_FAMILIES,
    is_auto_field_name,
    is_auto_function_name,
    is_auto_name,
    normalize_arch,
    register_names,
)

# Binary Ninja's default variable names (stack offsets are hexadecimal, splits get _N).
GENERIC_AUTO = [
    "var_8", "var_18", "var_1c", "var_10c", "var_10c_1", "var_18_12", "var_A0",
    "arg_4", "arg_8_1", "arg1", "arg2", "arg12", "arg1_2",
    "temp0", "temp3_1", "cond:0", "cond:1_2",
]


@pytest.mark.parametrize("name", GENERIC_AUTO)
@pytest.mark.parametrize("arch", ["", "x86_64", "aarch64", "mips32", "unknown"])
def test_generic_names_on_every_architecture(name, arch):
    assert is_auto_name(name, arch)


@pytest.mark.parametrize(
    "arch, names",
    [
        ("x86_64", ["rax", "rax_1", "eax_12", "rdi_3", "r8", "r8d", "r8d_1", "r15b", "xmm0", "xmm0_3", "zmm31", "st0", "cl", "al_2", "rax1", "eflags"]),
        ("x86", ["eax", "eax_1", "ecx_2", "esi", "xmm7_1", "dl", "bl_3"]),
        ("aarch64", ["x0", "x0_1", "x29", "w8", "w8_2", "d0", "q31", "v7", "s0_1", "xzr", "nzcv", "tpidr_el0", "x10", "x10_1"]),
        ("thumb2", ["r0", "r0_1", "r12_3", "s8", "d15", "q7", "lr_1", "sp_2", "cpsr"]),
        ("mipsel32", ["$v0", "$v0_1", "$a0", "$a3_2", "$sp_1", "$ra", "v0", "a0_1", "t9", "s8", "hi_1", "lo_2", "f12"]),
        ("ppc64", ["r3", "r3_1", "r31", "cr0_1", "f1", "ctr_1"]),
        ("rv64gc", ["a0", "a7_1", "s11", "t6", "x31", "ft0", "fa7_2"]),
    ],
)
def test_register_names_per_architecture(arch, names):
    for name in names:
        assert is_auto_name(name, arch), name


@pytest.mark.parametrize(
    "name, arch",
    [
        ("x0", "x86_64"),  # x0 is not an x86 register
        ("rax", "aarch64"),
        ("rax_1", "armv7"),
        ("$v0", "x86_64"),
        ("eax", "ppc"),
    ],
)
def test_registers_of_other_architectures_are_not_generated(name, arch):
    assert not is_auto_name(name, arch)


def test_unknown_architecture_accepts_every_register():
    for name in ("x0", "rax", "$v0", "r3_1", "cr7"):
        assert is_auto_name(name)
        assert is_auto_name(name, "msp430")


@pytest.mark.parametrize("name", ["fp", "lo", "hi", "ip", "ch", "si", "di", "fs", "gs", "sp", "lr", "pc", "zero", "ctr", "c", "z"])
def test_ambiguous_register_names_need_a_suffix(name):
    assert not is_auto_name(name)
    assert is_auto_name(name + "_1")
    assert is_auto_name(name + "2")


@pytest.mark.parametrize(
    "name",
    [
        "hFile", "buffer", "count", "argc", "argv", "result", "str_etc_fstab", "var", "arg", "args", "temp",
        "cond", "variable_8", "var_xyz", "arg_", "var_", "argument1", "rax_value", "x0_y", "lpBuffer",
        "var_8x", "temp_1", "cond:a", "_var_8", "Var_8", "r8_1x",
    ],
)
def test_meaningful_names_are_not_generated(name):
    assert not is_auto_name(name, "x86_64")
    assert not is_auto_name(name, "")


def test_odd_inputs():
    assert not is_auto_name(None)
    assert not is_auto_name(5)
    assert not is_auto_name("")
    assert not is_auto_name("var_" + "1" * 300)
    assert not is_auto_name("var_١٢")  # Arabic-Indic digits are not offsets
    assert not is_auto_name("arg١")
    assert not is_auto_name("rax_١", "x86_64")
    assert not is_auto_name("x١", "aarch64")
    assert is_auto_name("rax", 123)  # unusable architecture means "unknown"


@pytest.mark.parametrize(
    "arch, family",
    [
        ("x86_64", "x86_64"), ("X86_64", "x86_64"), ("amd64", "x86_64"), ("x86", "x86"), ("i686", "x86"),
        ("aarch64", "aarch64"), ("arm64e", "aarch64"), ("armv7", "arm"), ("armv7eb", "arm"), ("thumb2", "arm"),
        ("thumb2eb", "arm"), ("mips32", "mips"), ("mipsel32", "mips"), ("mips64", "mips"), ("nanomips", "mips"),
        ("ppc", "ppc"), ("ppc64_le", "ppc"), ("powerpc", "ppc"), ("rv32gc", "riscv"), ("rv64gc", "riscv"),
        ("riscv64", "riscv"), ("", ""), ("msp430", ""), (None, ""), (7, ""),
    ],
)
def test_normalize_arch(arch, family):
    assert normalize_arch(arch) == family


def test_register_tables():
    assert set(ARCH_FAMILIES) == {"x86", "x86_64", "aarch64", "arm", "mips", "ppc", "riscv"}
    assert "rax" in register_names("x86_64") and "rax" not in register_names("x86")
    assert register_names("") >= register_names("x86_64") | register_names("mips")


@pytest.mark.parametrize(
    "name",
    ["field_8", "field_0x10", "field_1c", "field0", "__offset(0x8).q", "__offset(0x10)", "__offset", "_4",
     "unk_10", "unk", "padding_2", "__padding", "gap8", "anonymous", "__inner0", "baseclass_0", "member_3",
     "var_8", "", None, 7],
)
def test_generated_field_names(name):
    assert is_auto_field_name(name)


@pytest.mark.parametrize("name", ["name", "hWnd", "m_count", "lpVtbl", "next", "field", "fields", "size", "x" * 300])
def test_meaningful_field_names(name):
    assert not is_auto_field_name(name)


@pytest.mark.parametrize(
    "name",
    ["sub_401000", "sub_abc1", "j_sub_401000", "j_j_sub_10", "nullsub_1", "data_1234", "fcn_5", "FUN_00401000",
     "thunk_FUN_00401000", "LAB_00401000", "fcn.00401000", "unknown_libname_12", "0x401000", "deadbeef1",
     "loc_4010a0", "", None, 3],
)
def test_generated_function_names(name):
    assert is_auto_function_name(name)


@pytest.mark.parametrize(
    "name",
    ["printf", "CreateFileW", "face", "beef", "fn_add", "sub_add", "data", "main", "deadbeef", "x" * 300],
)
def test_meaningful_function_names(name):
    assert not is_auto_function_name(name)
