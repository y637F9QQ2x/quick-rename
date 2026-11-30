"""Seeded generators of random function models and signature files for property and fuzz tests."""

from __future__ import annotations

import random
import string
from typing import List

from quick_rename.core.models import AddrOf, Assign, BinOp, Call, Const, FieldAccess, FuncModel, StrConst, UnaryOp, Var
from quick_rename.core.signatures import Param, Signature

ARCHES = ["x86_64", "x86", "aarch64", "thumb2", "mipsel32", "ppc", "rv64gc", "", "msp430"]
AUTO_NAMES = [
    "var_8", "var_10", "var_18", "var_1c", "var_20_1", "arg_4", "arg1", "arg2", "arg3", "rax", "rax_1", "eax_2",
    "rcx", "rdx_3", "r8d", "xmm0_1", "x0", "x1_2", "w8", "$v0", "$a0_1", "r0", "r3_1", "temp0", "cond:0",
    "a0", "s1_2", "lo_1", "fp_2",
]
USER_NAMES = ["hFile", "count", "buffer", "argc", "argv", "result", "ctx", "len", "lo", "fp", "var_99", "x", "p", "self"]
AUTO_MEANINGFUL = ["tmp", "value", "hFile", "buf_2", "len"]
TYPES = [None, "char*", "int32_t", "void**", "LPCWSTR", "struct foo*", "char [16]", "void (*)(int32_t)", "HANDLE", "uint64_t"]
TARGETS = [
    "CreateFileW", "CreateFileA", "ReadFile", "WriteFile", "CloseHandle", "malloc", "free", "strcpy", "memcpy", "strlen",
    "socket", "connect", "recv", "send", "GetProcAddress", "LoadLibraryA", "printf", "snprintf", "fopen", "getenv",
    "sub_401000", "", "my_func", "OpenThing", "GetThing", "__imp_VirtualAlloc", "j_sub_10", "operator new",
    "std::string::append", "main", "lstrcpyW",
]
FIELDS = ["hWnd", "m_count", "field_8", "__offset(0x8).q", "", "next", "name", "x", "_4", "buffer"]
OPS = ["+", "-", "*", "==", "index", "store", "split"]
UNARY = ["cast", "neg", "deref", "zx", "not"]
STRINGS = ["/etc/fstab", "C:\\Windows\\win.ini", "%s: %d\n", "", "hello world", "日本語", "GET / HTTP/1.0\r\n", "a" * 80, "%", "x"]


def random_text(rng: random.Random, limit: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "_ :/\\%$.-\t\n" + "éß名\u0661\x00"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, limit)))


class ModelGenerator:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def variables(self) -> List[Var]:
        rng = self.rng
        names = rng.sample(AUTO_NAMES, rng.randint(1, 10))
        result = [Var(name, True, rng.choice(TYPES)) for name in names]
        for name in rng.sample(USER_NAMES, rng.randint(0, 4)):
            if name not in names:
                result.append(Var(name, False, rng.choice(TYPES)))
                names.append(name)
        for name in rng.sample(AUTO_MEANINGFUL, rng.randint(0, 2)):
            if name not in names:
                result.append(Var(name, True, rng.choice(TYPES)))
                names.append(name)
        rng.shuffle(result)
        return result

    def expr(self, variables: List[Var], depth: int) -> object:
        rng = self.rng
        choice = rng.random()
        if depth <= 0 or choice < 0.3:
            pick = rng.random()
            if pick < 0.6:
                return rng.choice(variables)
            if pick < 0.8:
                return Const(rng.randint(-(1 << 40), 1 << 40))
            return StrConst(rng.choice(STRINGS) if rng.random() < 0.7 else random_text(rng))
        if choice < 0.5:
            args = [self.expr(variables, depth - 1) for _ in range(rng.randint(0, 5))]
            ret = rng.choice(variables) if rng.random() < 0.2 else None
            target = rng.choice(TARGETS) if rng.random() < 0.85 else random_text(rng, 12)
            return Call(target, args, ret)
        if choice < 0.6:
            return FieldAccess(self.expr(variables, depth - 1), rng.choice(FIELDS), rng.randint(0, 64))
        if choice < 0.7:
            return AddrOf(rng.choice(variables) if rng.random() < 0.8 else self.expr(variables, depth - 1))
        if choice < 0.85:
            return UnaryOp(rng.choice(UNARY), self.expr(variables, depth - 1))
        return BinOp(rng.choice(OPS), self.expr(variables, depth - 1), self.expr(variables, depth - 1))

    def statement(self, variables: List[Var]) -> object:
        rng = self.rng
        choice = rng.random()
        if choice < 0.55:
            return Assign(rng.choice(variables), self.expr(variables, rng.randint(0, 4)))
        if choice < 0.85:
            target = rng.choice(TARGETS)
            args = [self.expr(variables, rng.randint(0, 2)) for _ in range(rng.randint(0, 7))]
            return Call(target, args, rng.choice(variables) if rng.random() < 0.3 else None)
        return self.expr(variables, rng.randint(0, 3))

    def model(self) -> FuncModel:
        rng = self.rng
        variables = self.variables()
        params = [var for var in variables if var.name.startswith("arg") and rng.random() < 0.8]
        stmts = [self.statement(variables) for _ in range(rng.randint(0, 25))]
        declared = [var for var in variables if rng.random() < 0.9]
        name = rng.choice(["main", "sub_401000", "WinMain", "DllMain", "handler", "", "_main", "parse"])
        return FuncModel(name, params, stmts, declared, rng.choice(ARCHES))


DECL_TYPES = ["int", "char *", "const char *", "HANDLE", "unsigned long", "struct stat *", "void **", "LPCWSTR", "size_t"]


def random_signature(rng: random.Random) -> Signature:
    name = rng.choice(["f", "Create", "read_all", "ns::method", "$x", "GetThingW"]) + str(rng.randint(0, 999))
    params = []
    used = set()
    for index in range(rng.randint(0, 8)):
        kind = rng.random()
        param_name = f"p{index}_{rng.choice(['buf', 'len', 'lpName', 'hFile', 'n'])}"
        if kind < 0.6:
            params.append(Param(param_name, f"{rng.choice(DECL_TYPES)} {param_name}".replace("* ", "*")))
        elif kind < 0.75:
            params.append(Param(param_name, f"void (*{param_name})(int, char *)"))
        elif kind < 0.85:
            params.append(Param(param_name, f"char {param_name}[{rng.randint(1, 64)}]"))
        else:
            params.append(Param(None, rng.choice(DECL_TYPES).rstrip()))
        used.add(param_name)
    return_name = rng.choice([None, None, "res", "hThing", "mem"])
    return_type = rng.choice(["int", "void *", "HANDLE", "", "const char *", "unsigned long long"])
    return Signature(name, tuple(params), rng.random() < 0.3, return_type, return_name)
