"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "quick_rename")


def _python_files(base: str) -> list:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name != "__pycache__"]
        found.extend(os.path.join(directory, name) for name in files if name.endswith(".py"))
    return sorted(found)


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
BN_FILES = {os.path.join(PACKAGE, "bn_adapter.py"), os.path.join(PACKAGE, "plugin.py")}


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                result.append((0, alias.name, []))
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_file_lists_are_complete():
    names = {_rel(path) for path in CORE_FILES}
    assert {
        "quick_rename/core/models.py",
        "quick_rename/core/rules.py",
        "quick_rename/core/engine.py",
        "quick_rename/core/detector.py",
        "quick_rename/core/naming.py",
        "quick_rename/core/signatures.py",
        "quick_rename/core/serialize.py",
        "quick_rename/core/reader.py",
    } <= names
    assert TEST_FILES


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports non-stdlib {module}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "quick_rename", f"{_rel(path)} uses an absolute import of the package"
        if top == "binaryninja":
            assert path in BN_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_matches_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1
    assert first.module == "quick_rename.plugin" and [(a.name, a.asname) for a in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (except_handler,) = handler.handlers
    assert isinstance(except_handler.type, ast.Name) and except_handler.type.id == "ImportError"
    # only a missing Binary Ninja is ignored: the handler binds the error and re-raises anything else
    assert except_handler.name
    (check,) = except_handler.body
    assert isinstance(check, ast.If)
    assert [node for node in check.body if isinstance(node, ast.Raise) and node.exc is None]


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc", "requests",
    "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio",
}
DANGEROUS_OS = {"system", "popen", "startfile", "fork", "remove", "unlink"}
"""Plus every os.spawn* and os.exec* function."""


def _dangerous_os_name(name: str) -> bool:
    return name in DANGEROUS_OS or name.startswith(("spawn", "exec"))


def test_the_os_check_knows_the_dangerous_names():
    for name in ("system", "popen", "spawnv", "spawnlpe", "execv", "execvpe", "startfile", "fork", "remove", "unlink"):
        assert _dangerous_os_name(name), name
    for name in ("open", "fstat", "fdopen", "close", "stat", "path"):
        assert not _dangerous_os_name(name), name


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    tree = _tree(path)
    for level, module, names in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
        if not level and module == "os":
            assert not [name for name in names if _dangerous_os_name(name)], f"{_rel(path)} imports {names} from os"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
                assert not _dangerous_os_name(func.attr), f"{_rel(path)}:{node.lineno} calls os.{func.attr}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_mutable_module_state(path):
    """Module-level assignments in the core bind immutable values (or private compiled patterns)."""
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if value is None or [getattr(target, "id", None) for target in targets] == ["__all__"]:
                continue
            assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
                f"{_rel(path)}:{node.lineno} binds a mutable container at module level"
            )
        if isinstance(node, ast.Global):
            raise AssertionError(f"{_rel(path)}:{node.lineno} uses global")
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{_rel(path)}:{node.lineno} uses global"


FILE_IO_MODULES = {"os", "io", "pathlib", "shutil", "tempfile", "glob", "fileinput", "mmap", "zipfile", "tarfile"}
FILE_IO_CALLS = {"open"}


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    """Reading and writing files belongs to bn_adapter.py and plugin.py; the core works on values only."""
    tree = _tree(path)
    for level, module, _ in _imports(tree):
        assert level or module.split(".")[0] not in FILE_IO_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FILE_IO_CALLS, f"{_rel(path)}:{node.lineno} calls {node.func.id}"


def _shipped_text_files() -> list:
    skipped_dirs = {".git", "__pycache__", ".pytest_cache", "htmlcov", "dist", ".venv"}
    found = []
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = sorted(name for name in subdirectories if name not in skipped_dirs)
        for name in sorted(files):
            if name == ".coverage" or name.endswith((".pyc", ".bndb")):
                continue
            found.append(os.path.join(directory, name))
    return found


# spelled in pieces so that this file does not match itself
PERSONAL_PATH_PATTERNS = (
    r"[A-Za-z]:[\\/]+(?:" + "Us" + "ers|" + "To" + "ols)[\\/]",
    r"/(?:" + "ho" + "me|" + "Us" + "ers)/[A-Za-z0-9_.-]+/",
    r"App" + r"Data[\\/]",
)


@pytest.mark.parametrize("path", _shipped_text_files(), ids=_rel)
def test_no_personal_or_machine_paths_are_shipped(path):
    with open(path, "rb") as handle:
        text = handle.read().decode("utf-8", errors="replace")
    for pattern in PERSONAL_PATH_PATTERNS:
        match = re.search(pattern, text)
        assert match is None, f"{_rel(path)} contains the machine path {match.group(0)!r}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


NEWER_NAMES = {
    ("typing", "Self"), ("typing", "override"), ("typing", "Never"), ("typing", "LiteralString"),
    ("typing", "assert_never"), ("typing", "reveal_type"), ("typing", "TypeVarTuple"), ("typing", "Unpack"),
    ("datetime", "UTC"), ("itertools", "batched"), ("enum", "StrEnum"), ("contextlib", "chdir"),
    ("hashlib", "file_digest"), ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno} uses {node.value.id}.{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_modules_with_code_use_postponed_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(
        isinstance(node, ast.ImportFrom) and node.module == "__future__" and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    ), f"{_rel(path)} lacks 'from __future__ import annotations'"


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))


CLOCKS = {"perf_counter", "monotonic", "process_time", "time", "perf_counter_ns", "monotonic_ns"}


def _uses_a_clock(node: ast.AST, timed: set) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr in CLOCKS:
            return True
        if isinstance(child, ast.Name) and child.id in timed:
            return True
    return False


@pytest.mark.parametrize("path", TEST_FILES, ids=_rel)
def test_timing_asserts_are_opt_in(path):
    """No elapsed-time comparison runs in the default suite: each is gated behind QUICK_RENAME_PERF."""
    tree = _tree(path)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    timed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _uses_a_clock(node.value, set()):
            timed.update(target.id for target in node.targets if isinstance(target, ast.Name))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assert) or not _uses_a_clock(node.test, timed):
            continue
        if not any(isinstance(child, ast.Compare) for child in ast.walk(node.test)):
            continue
        gated = False
        current = parents.get(node)
        while current is not None and not gated:
            gated = isinstance(current, ast.If) and "QUICK_RENAME_PERF" in ast.dump(current.test)
            current = parents.get(current)
        assert gated, f"{_rel(path)}:{node.lineno}: timing assert outside an `if os.environ.get(\"QUICK_RENAME_PERF\")` block"
