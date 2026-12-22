"""Seeded fuzzing of every parser and of the engine (random.Random(42), 2000+ iterations each).

Parsers may only ever raise their own ParseError; the engine and the helpers
never raise on any model or string and always keep their invariants.
"""

from __future__ import annotations

import json
import os
import random
import time

import pytest

from _gen import ModelGenerator, random_signature, random_text
from quick_rename.core.detector import is_auto_field_name, is_auto_function_name, is_auto_name, normalize_arch
from quick_rename.core.engine import RenameEngine, check_result
from quick_rename.core.errors import ParseError
from quick_rename.core.models import FuncModel
from quick_rename.core.naming import (
    NAME_MAX_LENGTH,
    RESERVED_WORDS,
    callee_base_name,
    has_pointer_prefix,
    is_identifier,
    pointee_name,
    pointer_depth,
    sanitize_name,
    split_words,
    string_slug,
    strip_decorations,
    strip_verb_prefix,
)
from quick_rename.core.reader import ByteReader, decode_c_string, decode_text
from quick_rename.core.rules import default_rules
from quick_rename.core.serialize import dumps_model, loads_model, model_to_dict
from quick_rename.core.signatures import SignatureDB, candidate_keys, format_signatures, parse_signatures

ITERATIONS = 2000
SEED = 42

FRAGMENTS = [
    "int", "char", "void", "const", "struct", "stat", "unsigned", "HANDLE", "LPCWSTR", "f", "g", "name", "x",
    "(", ")", "(", ")", "[", "]", "{", "}", ",", ",", ";", ";", "*", "&", "...", "->", "::", "<", ">", ">>", "=",
    "0", "42", "0x10", "\"C\"", "'c'", "\"unterminated", "/*", "*/", "//", "\n", "\n#define X(a) a\n", "#", "\\\n",
    "__attribute__((x))", "__declspec(dllimport)", "_In_", "_Out_writes_(n)", "[[nodiscard]]", "extern",
    "typedef", "namespace", "template", "operator", "~", "@", "`", "\x00", "�", "é", "名", "\t", " ", " ", " ",
    "->res", "-> int", "noexcept", "throw()", "WINAPI", "IN", "OPTIONAL",
]


def token_soup(rng: random.Random) -> str:
    return "".join(rng.choice(FRAGMENTS) for _ in range(rng.randint(0, 60)))


def random_bytes(rng: random.Random, limit: int = 64) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, limit)))


def test_fuzz_signature_parser():
    rng = random.Random(SEED)
    for iteration in range(ITERATIONS):
        kind = iteration % 4
        if kind == 0:
            data: object = token_soup(rng)
        elif kind == 1:
            data = random_bytes(rng, 200)
        elif kind == 2:
            data = token_soup(rng).encode("utf-16-le")
            data = b"\xff\xfe" + data if rng.random() < 0.5 else data
        else:
            data = "int f(" + token_soup(rng) + ");" + token_soup(rng)
        result = parse_signatures(data)  # lenient mode never raises below the size limit
        assert result.error_count >= len(result.errors)
        for signature in result.signatures:
            assert signature.name
        try:
            strict = parse_signatures(data, strict=True)
        except ParseError as exc:
            assert exc.message
        else:
            assert strict.error_count == 0 and strict.signatures == result.signatures


def test_fuzz_model_loader():
    rng = random.Random(SEED)
    generator = ModelGenerator(random.Random(SEED + 1))
    documents = [model_to_dict(generator.model()) for _ in range(20)]
    for iteration in range(ITERATIONS):
        kind = iteration % 4
        if kind == 0:
            data: object = random_bytes(rng, 120)
        elif kind == 1:
            data = random_text(rng, 80)
        elif kind == 2:
            text = json.dumps(rng.choice(documents))
            position = rng.randrange(len(text))
            data = text[:position] + rng.choice(["", "x", "{", "]", "\"", "1", "null", "-", "\\"]) + text[position + rng.randint(0, 3):]
        else:
            document = json.loads(json.dumps(rng.choice(documents)))
            _mutate(rng, document)
            data = json.dumps(document)
        try:
            model = loads_model(data)  # type: ignore[arg-type]
        except ParseError:
            continue
        assert isinstance(model, FuncModel)
        assert loads_model(dumps_model(model)) == model


def _mutate(rng: random.Random, node: object, depth: int = 0) -> None:
    """Change one value somewhere inside a JSON document."""
    replacements = [None, True, 0, -1, 1 << 70, "", "x", "var_8", [], {}, {"k": "var", "name": "ghost"}, 1.5]
    if isinstance(node, dict) and node:
        key = rng.choice(sorted(node))
        if depth > 3 or rng.random() < 0.4 or not isinstance(node[key], (dict, list)):
            node[key] = rng.choice(replacements)
        else:
            _mutate(rng, node[key], depth + 1)
    elif isinstance(node, list) and node:
        index = rng.randrange(len(node))
        if rng.random() < 0.4 or not isinstance(node[index], (dict, list)):
            node[index] = rng.choice(replacements)
        else:
            _mutate(rng, node[index], depth + 1)


def test_fuzz_byte_reader_and_decoders():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        data = random_bytes(rng, 48)
        reader = ByteReader(data)
        for _ in range(rng.randint(0, 8)):
            operation = rng.choice(["u8", "u16le", "u16be", "u32le", "read", "skip", "peek"])
            try:
                if operation == "read":
                    assert len(reader.read(rng.randint(-2, 20))) >= 0
                elif operation == "skip":
                    reader.skip(rng.randint(0, 10))
                elif operation == "peek":
                    assert len(reader.peek(rng.randint(0, 10))) <= 10
                else:
                    getattr(reader, "read_" + operation)()
            except ParseError:
                pass
            assert 0 <= reader.position <= reader.size
        for errors in ("strict", "replace"):
            try:
                text = decode_text(data, limit=40, errors=errors)
            except ParseError:
                assert errors == "strict" or len(data) > 40 or data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[:4] in (b"\x00\x00\xfe\xff",)
            else:
                assert isinstance(text, str)
        value = decode_c_string(data)
        assert value is None or (isinstance(value, str) and value and "\x00" not in value)


def test_fuzz_naming_helpers():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        text = random_text(rng, 40) if rng.random() < 0.7 else token_soup(rng)
        name = sanitize_name(text)
        assert name == "" or (is_identifier(name) and len(name) <= NAME_MAX_LENGTH and name not in RESERVED_WORDS)
        assert sanitize_name(name) == name
        assert all(word.isascii() and word.isalnum() for word in split_words(text))
        slug = string_slug(text)
        assert len(slug) <= 32 and (slug == "" or is_identifier("s" + slug))
        base = callee_base_name(text)
        assert base is None or is_identifier(base)
        assert isinstance(strip_decorations(text), str)
        stripped = strip_verb_prefix(text)
        assert stripped is None or len(stripped) >= 2
        assert pointer_depth(text) >= 0
        assert isinstance(pointee_name(text), str) and isinstance(has_pointer_prefix(text), bool)
        assert all(isinstance(key, str) and key for key in candidate_keys(text))
        arch = rng.choice(["x86_64", "aarch64", "mips32", "", text])
        assert isinstance(is_auto_name(text, arch), bool)
        assert isinstance(normalize_arch(text), str)
        assert isinstance(is_auto_field_name(text), bool) and isinstance(is_auto_function_name(text), bool)


def test_fuzz_engine_on_random_models():
    rng = random.Random(SEED)
    generator = ModelGenerator(rng)
    engines = [
        RenameEngine(default_rules()),
        RenameEngine(default_rules(enabled={"pointer_prefix": True}, return_fallback=False)),
        RenameEngine(default_rules(enabled={"callee_param": False, "copy_prop": False}), max_passes=1),
    ]
    renamed = 0
    for iteration in range(ITERATIONS):
        func = generator.model()
        engine = engines[iteration % len(engines)]
        result = engine.run(func)
        check_result(func, result)
        assert result.errors == ()
        assert 0 <= result.passes <= engine.max_passes
        renamed += len(result.renames)
        if iteration % 10 == 0:
            assert engine.run(func) == result
            if result.converged:
                assert engine.run(result.apply(func)).renames == ()
    assert renamed > ITERATIONS  # the generator exercises the rules


def test_fuzz_signature_round_trip():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS // 4):
        signatures = [random_signature(rng) for _ in range(rng.randint(1, 4))]
        database = SignatureDB(signatures)
        text = format_signatures(database)
        again = parse_signatures(text, strict=True).database()
        assert again.names() == database.names()
        for name in database.names():
            assert again.get(name) == database.get(name), (name, text)
    for _ in range(ITERATIONS):
        signature = random_signature(rng)
        again = parse_signatures(format_signatures([signature]), strict=True).signatures
        assert again == (signature,)


def test_fuzz_model_round_trip():
    generator = ModelGenerator(random.Random(SEED))
    for _ in range(ITERATIONS):
        model = generator.model()
        assert loads_model(dumps_model(model)) == model.normalized()


def test_repeated_fragments_parse_in_bounded_time():
    """Every fragment (and lone quotes) repeated 1000-5000 times: lenient parsing never raises, strict
    parsing raises only ParseError, and the whole run stays far below an algorithmic bound of 30 s."""
    rng = random.Random(SEED)
    start = time.perf_counter()
    for fragment in FRAGMENTS + ['"', "'", '\\"\\\n', "'\\\n"]:
        text = fragment * rng.randint(1000, 5000)
        result = parse_signatures(text)
        assert result.error_count >= len(result.errors)
        try:
            parse_signatures(text, strict=True)
        except ParseError as exc:
            assert exc.message
    elapsed = time.perf_counter() - start
    if os.environ.get("QUICK_RENAME_PERF"):
        assert elapsed < 30


@pytest.mark.parametrize("size", [0, 1, 1000])
def test_huge_repetitive_inputs_stay_bounded(size):
    text = ("int f(" * size) + (")" * size) + ";"
    result = parse_signatures(text)
    assert result.error_count == (1 if size > 31 else 0)
    assert sanitize_name("é" * 100_000) == "e" * 64
    assert string_slug("/" * 100_000) == ""
    assert pointer_depth("(" * 100_000 + "*") == 0
