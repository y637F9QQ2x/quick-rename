"""Signatures of known functions and the C prototype format they are read from.

A signature file is C source: function prototypes ending in ``;``, optionally
followed by ``-> name`` to say what to call the variable that receives the
return value, or by ``-> =param`` to say that the function returns that
parameter (the variable receiving the result is then a copy of the argument)::

    # comment (so are // and /* */ comments and preprocessor lines)
    HANDLE WINAPI CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, ...) -> hFile;
    char *strcpy(char *dest, const char *src) -> =dest;

Other declarations (typedefs, variables, structure definitions) and function
bodies are skipped, so a header file can be used as it is.  Malformed
prototypes are reported with their line and column.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

from .errors import ModelError, ParseError
from .naming import RESERVED_WORDS, is_identifier, strip_decorations
from .reader import BytesLike, decode_text

__all__ = [
    "MAX_PARAMS",
    "MAX_SIGNATURES",
    "MAX_SIGNATURE_FILE_BYTES",
    "Param",
    "ParseIssue",
    "ParseResult",
    "Signature",
    "SignatureDB",
    "candidate_keys",
    "format_signature",
    "format_signatures",
    "parse_signatures",
]

MAX_SIGNATURE_FILE_BYTES = 8 * 1024 * 1024
MAX_SIGNATURES = 100_000
MAX_PARAMS = 128
MAX_TOKENS = 2_000_000
MAX_STATEMENT_TOKENS = 4096
MAX_IDENTIFIER_LENGTH = 256
MAX_NESTING = 32
MAX_DECL_LENGTH = 1024
MAX_ERRORS = 100
MAX_LAYERS = 16
MAX_STRING_LITERAL = 4096
"""Characters (or escape sequences) a string literal may hold; a longer one counts as unterminated."""
_MAX_RETURN_NAME = 64

_QUALIFIED = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:::[A-Za-z_$][A-Za-z0-9_$]*)*\Z", re.ASCII)
_FUNCTION_POINTER = re.compile(r"(?:lp|p)fn(?:_(?=[A-Za-z])|(?=[A-Z]))", re.ASCII)
_NATIVE_PAIR = re.compile(r"(?:Nt|Zw)[A-Z]", re.ASCII)
"""``NtCreateFile``/``ZwCreateFile``: documented as two entry points of one routine (not ``Ntfs...``)."""


# ---------------------------------------------------------------- data model


@dataclass(frozen=True)
class Param:
    """One parameter: its name (None when unnamed) and its declaration text."""

    name: Optional[str] = None
    decl: str = ""

    def __post_init__(self) -> None:
        if self.name is not None:
            if not isinstance(self.name, str) or not is_identifier(self.name):
                raise ModelError(f"parameter name {self.name!r} is not an identifier")
            if len(self.name) > MAX_IDENTIFIER_LENGTH:
                raise ModelError("parameter name is too long")
        if not isinstance(self.decl, str) or len(self.decl) > MAX_DECL_LENGTH:
            raise ModelError("parameter declaration must be a str of at most %d characters" % MAX_DECL_LENGTH)


def _check_signature_name(name: object) -> None:
    if not isinstance(name, str) or not name.strip():
        raise ModelError("signature name must be a non-empty str")
    if len(name) > MAX_IDENTIFIER_LENGTH:
        raise ModelError("signature name is too long")
    if not name.isprintable():
        raise ModelError("signature name contains unprintable characters")


@dataclass(frozen=True)
class Signature:
    """Parameters of a function, optionally the name for its return value.

    ``returns_arg`` is the index of the parameter the function returns
    (``strcpy`` returns ``dest``), or None.
    """

    name: str
    params: Tuple[Param, ...] = ()
    variadic: bool = False
    return_type: str = ""
    return_name: Optional[str] = None
    returns_arg: Optional[int] = None

    def __post_init__(self) -> None:
        _check_signature_name(self.name)
        params = self.params
        if not isinstance(params, (list, tuple)):
            raise ModelError("Signature.params must be a list or tuple")
        if len(params) > MAX_PARAMS:
            raise ModelError(f"a signature has at most {MAX_PARAMS} parameters")
        params = tuple(params)
        for param in params:
            if not isinstance(param, Param):
                raise ModelError("Signature.params must contain Param objects")
        object.__setattr__(self, "params", params)
        if not isinstance(self.variadic, bool):
            raise ModelError("Signature.variadic must be a bool")
        if not isinstance(self.return_type, str) or len(self.return_type) > MAX_DECL_LENGTH:
            raise ModelError("Signature.return_type must be a str of at most %d characters" % MAX_DECL_LENGTH)
        if self.return_name is not None:
            if (
                not is_identifier(self.return_name)
                or self.return_name in RESERVED_WORDS
                or len(self.return_name) > _MAX_RETURN_NAME
            ):
                raise ModelError(f"return name {self.return_name!r} is not a usable identifier")
        if self.returns_arg is not None:
            if isinstance(self.returns_arg, bool) or not isinstance(self.returns_arg, int):
                raise ModelError("Signature.returns_arg must be an int or None")
            if not 0 <= self.returns_arg < len(params):
                raise ModelError(f"Signature.returns_arg {self.returns_arg} is not a parameter index")

    @property
    def param_names(self) -> Tuple[Optional[str], ...]:
        return tuple(param.name for param in self.params)


def candidate_keys(callee: object) -> Tuple[str, ...]:
    """Names to look ``callee`` up under, most specific first.

    >>> candidate_keys("__imp_CreateFileA")
    ('__imp_CreateFileA', 'CreateFileA', 'CreateFile', 'CreateFileW')

    The native API's ``Zw`` and ``Nt`` forms of a routine share one prototype,
    so the other form is tried last:

    >>> candidate_keys("ZwCreateFile")
    ('ZwCreateFile', 'NtCreateFile')
    """
    if not isinstance(callee, str):
        return ()
    name = callee.strip()[:MAX_IDENTIFIER_LENGTH]
    if not name:
        return ()
    keys: List[str] = []

    def add(key: str) -> None:
        if key and key not in keys:
            keys.append(key)

    add(name)
    base = strip_decorations(name)
    add(base)
    if base.startswith("_") and not base.startswith("__") and len(base) > 1:
        add(base[1:])
    pointer = _FUNCTION_POINTER.match(base)
    if pointer and len(base) > pointer.end() + 1:
        add(base[pointer.end() :])
    for key in list(keys):
        if strip_decorations(key) != key:
            continue  # only undecorated names have A/W variants worth trying
        if len(key) >= 3 and key[-1] in "AW" and (key[-2].islower() or key[-2].isdigit()):
            stem = key[:-1]
            add(stem)
            add(stem + ("W" if key[-1] == "A" else "A"))
    for key in list(keys):
        if strip_decorations(key) == key and _NATIVE_PAIR.match(key):
            add(("Zw" if key[:2] == "Nt" else "Nt") + key[2:])
    return tuple(keys)


class SignatureDB:
    """An immutable set of signatures, optionally layered over a parent database.

    Entries of a layer hide the parent's entries of the same name; an entry
    without a return name (``-> name`` or ``-> =param``) keeps the parent's.
    :meth:`lookup` searches the layers from the top, trying every candidate
    name of the callee in a layer before going on to its parent.
    """

    __slots__ = ("_entries", "_parent")

    def __init__(self, signatures: Iterable[Signature] = (), *, parent: Optional[SignatureDB] = None) -> None:
        entries: dict[str, Signature] = {}
        for count, signature in enumerate(signatures, 1):
            if count > MAX_SIGNATURES:
                raise ModelError(f"a signature database holds at most {MAX_SIGNATURES} entries")
            if not isinstance(signature, Signature):
                raise ModelError(f"expected a Signature, not {type(signature).__name__}")
            entries[signature.name] = signature
        if parent is not None:
            if not isinstance(parent, SignatureDB):
                raise ModelError("parent must be a SignatureDB")
            if parent.depth >= MAX_LAYERS:
                raise ModelError(f"signature databases nest at most {MAX_LAYERS} levels")
        self._entries: Mapping[str, Signature] = MappingProxyType(entries)
        self._parent = parent

    @property
    def parent(self) -> Optional[SignatureDB]:
        return self._parent

    @property
    def own(self) -> Mapping[str, Signature]:
        """The entries of this layer only."""
        return self._entries

    @property
    def depth(self) -> int:
        depth = 1
        layer = self._parent
        while layer is not None:
            depth += 1
            layer = layer._parent
        return depth

    @staticmethod
    def _inherit(own: Signature, inherited: Optional[Signature]) -> Signature:
        """``own`` with the return information of ``inherited`` when it has none itself."""
        if own.return_name is not None or own.returns_arg is not None or inherited is None:
            return own
        if inherited.return_name is not None:
            return replace(own, return_name=inherited.return_name)
        if inherited.returns_arg is not None and inherited.returns_arg < len(own.params):
            return replace(own, returns_arg=inherited.returns_arg)
        return own

    def get(self, name: object) -> Optional[Signature]:
        """The signature stored under exactly ``name``."""
        if not isinstance(name, str):
            return None
        own = self._entries.get(name)
        if own is None:
            return None if self._parent is None else self._parent.get(name)
        return self._inherit(own, None if self._parent is None else self._parent.get(name))

    def _find(self, keys: Sequence[str]) -> Optional[Signature]:
        """The first of ``keys`` found in the outermost layer that has any of them."""
        layer: Optional[SignatureDB] = self
        while layer is not None:
            for position, key in enumerate(keys):
                own = layer._entries.get(key)
                if own is None:
                    continue
                parent = layer._parent
                if parent is None or own.return_name is not None or own.returns_arg is not None:
                    return own
                # the parent's return information for the same function, under the name that matched first
                ordered = (key,) + tuple(keys[:position]) + tuple(keys[position + 1 :])
                return self._inherit(own, parent._find(ordered))
            layer = layer._parent
        return None

    def lookup(self, callee: object) -> Optional[Signature]:
        """The signature for a called function, trying the names from :func:`candidate_keys`.

        Layers decide before names: every candidate name is tried in a layer
        before its parent is consulted, so an entry of an upper layer (a
        signature file) wins over its parent's (Binary Ninja's types, the
        built-in list) even when the parent stores the callee under its exact
        decorated name (``_fopen``, ``__imp_CreateFileW``, ``CreateFileW@28``,
        ``j_fopen``) and the upper layer under the plain one.
        """
        keys = candidate_keys(callee)
        return self._find(keys) if keys else None

    def layered(self, signatures: Iterable[Signature]) -> SignatureDB:
        """A new database with ``signatures`` on top of this one."""
        return SignatureDB(signatures, parent=self)

    def rebase(self, parent: Optional[SignatureDB]) -> SignatureDB:
        """A database with this layer's entries on top of ``parent`` instead of this layer's parent.

        The entries are shared, not copied, so this is cheap even for large layers.
        """
        if parent is not None:
            if not isinstance(parent, SignatureDB):
                raise ModelError("parent must be a SignatureDB")
            if parent.depth >= MAX_LAYERS:
                raise ModelError(f"signature databases nest at most {MAX_LAYERS} levels")
        result = SignatureDB.__new__(SignatureDB)
        result._entries = self._entries
        result._parent = parent
        return result

    def names(self) -> List[str]:
        found: set[str] = set()
        layer: Optional[SignatureDB] = self
        while layer is not None:
            found.update(layer._entries)
            layer = layer._parent
        return sorted(found)

    def __iter__(self) -> Iterator[Signature]:
        for name in self.names():
            signature = self.get(name)
            if signature is not None:
                yield signature

    def __len__(self) -> int:
        return len(self.names())

    def __contains__(self, name: object) -> bool:
        return self.get(name) is not None

    def __repr__(self) -> str:
        return f"<SignatureDB: {len(self._entries)} entries, {self.depth} layer(s)>"


# ----------------------------------------------------------------- tokenizer


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str  # ident, number, string, punct, error
    value: str
    line: int
    column: int


# A string literal holds at most MAX_STRING_LITERAL elements, so no single match scans more than about
# 8 KiB.  An unterminated (or longer) literal is consumed by "badstring" over exactly the region the
# failed "string" scan covered, backslash-newline continuations included, so every character is scanned
# a bounded number of times.
_TOKEN = re.compile(
    r"""
     (?P<ws>[ \t\f\v\r]+)
    |(?P<nl>\n)
    |(?P<lcomment>//[^\n]*)
    |(?P<bcomment>/\*.*?\*/)
    |(?P<bopen>/\*)
    |(?P<ident>[A-Za-z_$][A-Za-z0-9_$]*)
    |(?P<number>[0-9][A-Za-z0-9_.']*)
    |(?P<string>"(?:[^"\\\n]|\\.){0,%(limit)d}"|'(?:[^'\\\n]|\\.){0,%(limit)d}')
    |(?P<badstring>"(?:[^"\\\n]|\\.){0,%(limit)d}\\?|'(?:[^'\\\n]|\\.){0,%(limit)d}\\?)
    |(?P<punct>\.\.\.|->|::|<<|>>|&&|[()\[\]{},;*&:<>=~!+\-/%%^|?.\#])
    """
    % {"limit": MAX_STRING_LITERAL},
    re.VERBOSE | re.DOTALL | re.ASCII,
)

# characters that may change where a preprocessor directive's line ends
_DIRECTIVE_STOP = re.compile(r"[\n/\"']")
_DIRECTIVE_LITERAL = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"?|'(?:[^'\\\n]|\\.)*'?")


def _tokenize(text: str, *, lenient: bool = False) -> Tuple[List[_Token], List[_Token], Optional[int]]:
    """Tokens of ``text``, the error tokens among them and the line where reading stopped early.

    Comments and preprocessor lines are dropped.  More than :data:`MAX_TOKENS`
    tokens raise :class:`ParseError`; with ``lenient`` the tokens read so far
    are returned instead, with the line where reading stopped (otherwise None).
    """
    tokens: List[_Token] = []
    errors: List[_Token] = []
    line = 1
    line_start = 0
    position = 0
    length = len(text)
    line_has_token = False
    while position < length:
        if len(tokens) > MAX_TOKENS:
            if not lenient:
                raise ParseError(f"more than {MAX_TOKENS} tokens", line=line)
            return tokens, errors, line
        column = position - line_start + 1
        match = _TOKEN.match(text, position)
        if match is None:
            token = _Token("error", text[position], line, column)
            tokens.append(token)
            errors.append(token)
            position += 1
            line_has_token = True
            continue
        kind = match.lastgroup
        value = match.group(0)
        end = match.end()
        if kind == "nl":
            line += 1
            line_start = end
            line_has_token = False
        elif kind == "bcomment":
            newlines = value.count("\n")
            if newlines:
                line += newlines
                line_start = position + value.rfind("\n") + 1
        elif kind == "bopen":
            token = _Token("error", "unterminated comment", line, column)
            tokens.append(token)
            errors.append(token)
            break
        elif kind == "badstring":
            token = _Token("error", "unterminated string", line, column)
            tokens.append(token)
            errors.append(token)
            line_has_token = True
            if "\n" in value:  # backslash-newline continuations inside the literal
                line += value.count("\n")
                line_start = position + value.rfind("\n") + 1
        elif kind == "punct" and value == "#" and not line_has_token:
            # preprocessor directive: skip to the end of the line, honouring continuations
            scan = end
            unclosed: Optional[_Token] = None  # a block comment the directive opens and never closes
            while True:
                # the line ends at the first newline outside a block comment (which the directive
                # may open and close lines later), a line comment's text or a quoted literal
                newline = -1
                index = scan
                while True:
                    stop = _DIRECTIVE_STOP.search(text, index)
                    if stop is None:
                        break
                    index = stop.start()
                    char = text[index]
                    if char == "\n":
                        newline = index
                        break
                    if text.startswith("/*", index):
                        close = text.find("*/", index + 2)
                        if close < 0:
                            unclosed = _Token("error", "unterminated comment", line, index - line_start + 1)
                            break
                        inner = text.count("\n", index, close)
                        if inner:
                            line += inner
                            line_start = text.rfind("\n", index, close) + 1
                        index = close + 2
                    elif text.startswith("//", index):
                        index = text.find("\n", index)
                        if index < 0:
                            break
                    elif char in "\"'":
                        literal = _DIRECTIVE_LITERAL.match(text, index)
                        index = literal.end() if literal is not None else index + 1
                    else:
                        index += 1
                if newline < 0 or unclosed is not None:
                    end = length
                    break
                if newline > 0 and text[newline - 1] == "\\" or (
                    newline > 1 and text[newline - 1] == "\r" and text[newline - 2] == "\\"
                ):
                    line += 1
                    line_start = newline + 1
                    scan = newline + 1
                    continue
                end = newline
                break
            if unclosed is not None:
                # reported like an unterminated comment outside a directive: reading stops here
                tokens.append(unclosed)
                errors.append(unclosed)
                break
        elif kind in ("ws", "lcomment"):
            pass
        else:
            if kind == "ident" and len(value) > MAX_IDENTIFIER_LENGTH:
                token = _Token("error", "identifier too long", line, column)
                errors.append(token)
            elif kind == "string" and "\n" in value:
                token = _Token("string", value, line, column)
                line += value.count("\n")
                line_start = position + value.rfind("\n") + 1
            else:
                token = _Token("punct" if kind == "punct" else kind, value, line, column)
            tokens.append(token)
            line_has_token = True
        position = end
    return tokens, errors, None


# -------------------------------------------------------------------- parser


class _StatementError(Exception):
    def __init__(self, message: str, token: Optional[_Token]) -> None:
        super().__init__(message)
        self.message = message
        self.token = token


_TYPE_KEYWORDS = frozenset(
    """
    void char short int long float double signed unsigned _Bool bool _Complex __int8 __int16
    __int32 __int64 __int128 wchar_t char8_t char16_t char32_t auto
    """.split()
)
_TAG_KEYWORDS = frozenset({"struct", "union", "enum", "class"})
_QUALIFIER_WORDS = frozenset(
    """
    const volatile restrict __restrict __restrict__ _Nonnull _Nullable _Null_unspecified __nonnull
    __nullable register IN OUT INOUT OPTIONAL CONST UNALIGNED __unaligned __ptr32 __ptr64 __sptr
    __uptr __w64 far near FAR NEAR __far __near huge typename static inline extern WINAPI WINAPIV
    CALLBACK APIENTRY NTAPI PASCAL STDMETHODCALLTYPE __stdcall __cdecl __fastcall __thiscall
    __vectorcall __pascal __clrcall _Atomic
    """.split()
)
_ATTRIBUTE_WORDS = frozenset(
    {
        "__attribute__", "__attribute", "__declspec", "alignas", "_Alignas", "__pragma", "_Pragma",
        "__asm__", "__asm", "asm", "__extension__", "__typeof__", "__typeof", "typeof", "decltype",
        "__alignof__", "_Alignof", "alignof", "sizeof", "throw", "noexcept",
    }
)
_SAL = re.compile(
    r"_[A-Z][A-Za-z0-9_]*_\Z"
    r"|__(?:in|out|inout|deref|reserved|range|success|checkReturn|nullterminated|callback|format_string)"
    r"(?:_[A-Za-z0-9_]*)?\Z"
    r"|__drv_[A-Za-z0-9_]+\Z",
    re.ASCII,
)
_NOT_A_NAME = RESERVED_WORDS | _TYPE_KEYWORDS | _TAG_KEYWORDS | _QUALIFIER_WORDS | _ATTRIBUTE_WORDS | {
    "if", "while", "for", "switch", "return", "do", "else", "case", "goto", "defined",
}
_SKIPPED_STATEMENTS = frozenset({"typedef", "using", "namespace", "template", "static_assert", "_Static_assert", "friend"})
_OPEN: Mapping[str, str] = MappingProxyType({"(": ")", "[": "]"})
_CLOSE: Mapping[str, str] = MappingProxyType({")": "(", "]": "["})


def _is_punct(token: _Token, value: str) -> bool:
    return token.kind == "punct" and token.value == value


def _matching(tokens: Sequence[_Token], start: int) -> int:
    """Index of the bracket closing ``tokens[start]`` (the statement is known to be balanced)."""
    depth = 0
    for index in range(start, len(tokens)):
        token = tokens[index]
        if token.kind != "punct":
            continue
        if token.value in _OPEN:
            depth += 1
        elif token.value in _CLOSE:
            depth -= 1
            if depth == 0:
                return index
    raise _StatementError("unbalanced brackets", tokens[start])


def _check_balance(tokens: Sequence[_Token]) -> None:
    stack: List[_Token] = []
    for token in tokens:
        if token.kind != "punct":
            continue
        if token.value in _OPEN:
            stack.append(token)
            if len(stack) > MAX_NESTING:
                raise _StatementError(f"brackets nest deeper than {MAX_NESTING} levels", token)
        elif token.value in _CLOSE:
            if not stack or stack[-1].value != _CLOSE[token.value]:
                raise _StatementError(f"unmatched {token.value!r}", token)
            stack.pop()
    if stack:
        raise _StatementError(f"unclosed {stack[-1].value!r}", stack[-1])


def _sal_name_index(tokens: Sequence[_Token]) -> Optional[int]:
    """Index of a SAL-looking identifier that heads the statement's last top-level parameter list.

    Such an identifier, with something (the return type) before it, is the
    declared function's name rather than an annotation (``void _Init_(int)``).
    """
    depth = 0
    candidate: Optional[int] = None
    for index, token in enumerate(tokens):
        if token.kind != "punct":
            continue
        if token.value in ("(", "[", "{"):
            if token.value == "(" and depth == 0:
                previous = tokens[index - 1] if index > 1 else None
                candidate = (
                    index - 1
                    if previous is not None and previous.kind == "ident" and previous.value not in _ATTRIBUTE_WORDS
                    and _SAL.match(previous.value)
                    else None
                )
            depth += 1
        elif token.value in (")", "]", "}"):
            depth -= 1
    return candidate


def _drop_attributes(tokens: List[_Token], *, keep: Optional[int] = None) -> List[_Token]:
    """Remove __attribute__((...)), __declspec(...), [[...]] and SAL annotations.

    The token at index ``keep`` stays even when it looks like an annotation.
    """
    out: List[_Token] = []
    index = 0
    count = len(tokens)
    while index < count:
        token = tokens[index]
        if index != keep and token.kind == "ident" and (token.value in _ATTRIBUTE_WORDS or _SAL.match(token.value)):
            index += 1
            if index < count and _is_punct(tokens[index], "("):
                index = _matching(tokens, index) + 1
            continue
        if (
            _is_punct(token, "[")
            and index + 1 < count
            and _is_punct(tokens[index + 1], "[")
        ):
            close = _matching(tokens, index)
            index = close + 1
            continue
        out.append(token)
        index += 1
    return out


def _merge_qualified(tokens: List[_Token]) -> List[_Token]:
    """Join ``a :: b`` into one identifier token ``a::b``."""
    out: List[_Token] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if _is_punct(token, "::"):
            if (
                out
                and out[-1].kind == "ident"
                and out[-1].value not in _NOT_A_NAME
                and index + 1 < len(tokens)
                and tokens[index + 1].kind == "ident"
            ):
                previous = out.pop()
                following = tokens[index + 1]
                out.append(_Token("ident", previous.value + "::" + following.value, previous.line, previous.column))
                index += 2
                continue
            if index + 1 < len(tokens) and tokens[index + 1].kind == "ident":
                index += 1  # leading "::name" means the global namespace
                continue
        out.append(token)
        index += 1
    return out


def _space_between(left: _Token, right: _Token) -> bool:
    lv, rv = left.value, right.value
    if right.kind == "punct" and rv in (",", ")", "]", ">", ";"):
        return False
    if left.kind == "punct" and lv in ("(", "[", "<", "~", "!"):
        return False
    if left.kind == "punct" and lv in ("*", "&", "&&", "^"):
        return not (right.kind == "ident" or (right.kind == "punct" and rv in ("*", "&", "&&", "^", "(", "[")))
    if right.kind == "punct" and rv in ("*", "&", "&&", "^"):
        return True
    if right.kind == "punct" and rv == "[":
        return False
    if right.kind == "punct" and rv == "(":
        return not (left.kind == "punct" and lv in (")", "]"))
    if right.kind == "punct" and rv == "<":
        return left.kind != "ident"
    return True


def _join(tokens: Sequence[_Token]) -> str:
    """Canonical text of a token sequence (re-tokenizing it gives the same tokens)."""
    out: List[str] = []
    previous: Optional[_Token] = None
    for token in tokens:
        if previous is not None and _space_between(previous, token):
            out.append(" ")
        out.append(token.value)
        previous = token
    return "".join(out)


def _split_top_level(tokens: Sequence[_Token], separator: str) -> List[List[_Token]]:
    groups: List[List[_Token]] = [[]]
    depth = 0
    for token in tokens:
        if token.kind == "punct":
            if token.value in ("(", "[", "<"):
                depth += 1
            elif token.value in (")", "]", ">"):
                depth = max(0, depth - 1)
            elif token.value == ">>":
                depth = max(0, depth - 2)
            elif token.value == separator and depth == 0:
                groups.append([])
                continue
        groups[-1].append(token)
    return groups


def _declarator_name(tokens: Sequence[_Token]) -> Tuple[bool, Optional[str]]:
    """For ``(*name)`` style groups at the top level: (found, name)."""
    depth = 0
    for index, token in enumerate(tokens):
        if token.kind == "punct" and token.value in ("(", "["):
            if depth == 0 and token.value == "(":
                close = _matching(tokens, index)
                inner = tokens[index + 1 : close]
                first = next((t for t in inner if not (t.kind == "ident" and t.value in _QUALIFIER_WORDS)), None)
                if first is not None and first.kind == "punct" and first.value in ("*", "&", "&&", "^"):
                    name = None
                    level = 0
                    for item in inner:
                        if item.kind == "punct" and item.value in ("(", "["):
                            level += 1
                        elif item.kind == "punct" and item.value in (")", "]"):
                            level -= 1
                        elif level == 0 and item.kind == "ident" and item.value not in _NOT_A_NAME:
                            name = item.value
                    if name is None:
                        # "(*(*name)(int))": the name sits in a nested declarator group
                        _, name = _declarator_name(inner)
                    return True, name
            depth += 1
        elif token.kind == "punct" and token.value in (")", "]"):
            depth -= 1
    return False, None


def _parse_param(group: List[_Token]) -> Param:
    level = 0
    for index, token in enumerate(group):
        if token.kind != "punct":
            continue
        if token.value in ("(", "["):
            level += 1
        elif token.value in (")", "]"):
            level -= 1
        elif token.value == "=" and level == 0:
            group = group[:index]
            break
    if not group:
        raise _StatementError("empty parameter", None)
    decl = _join(group)
    if len(decl) > MAX_DECL_LENGTH:
        raise _StatementError("parameter declaration is too long", group[0])
    found, name = _declarator_name(group)
    if found:
        return Param(name if name and is_identifier(name) else None, decl)
    candidates: List[Tuple[str, bool]] = []
    type_seen = False
    expect_tag = False
    depth = 0
    for token in group:
        if token.kind == "punct" and token.value in ("(", "[", "<"):
            depth += 1
            continue
        if token.kind == "punct" and token.value in (")", "]", ">"):
            depth -= 1
            continue
        if token.kind == "punct" and token.value == ">>":
            depth -= 2
            continue
        if depth > 0:
            continue
        if token.kind == "ident":
            value = token.value
            if expect_tag:
                expect_tag = False
                type_seen = True
                continue
            if value in _TAG_KEYWORDS:
                expect_tag = True
                continue
            if value in _QUALIFIER_WORDS:
                continue
            if value in _TYPE_KEYWORDS:
                type_seen = True
                continue
            candidates.append((value, type_seen))
            type_seen = True
        elif token.kind == "punct" and token.value in ("*", "&", "&&", "^"):
            type_seen = True
        elif token.kind == "punct" and token.value == "...":
            continue
        else:
            raise _StatementError(f"unexpected {token.value!r} in a parameter", token)
    name = None
    if len(candidates) >= 2:
        name = candidates[-1][0]
    elif len(candidates) == 1 and candidates[0][1]:
        name = candidates[0][0]
    if name is not None and (not is_identifier(name) or len(name) > MAX_IDENTIFIER_LENGTH):
        name = None
    return Param(name, decl)


def _parse_params(tokens: List[_Token], open_token: _Token) -> Tuple[Tuple[Param, ...], bool]:
    if not tokens:
        return (), False
    groups = _split_top_level(tokens, ",")
    if len(groups) == 1 and len(groups[0]) == 1 and groups[0][0].kind == "ident" and groups[0][0].value == "void":
        return (), False
    params: List[Param] = []
    variadic = False
    for index, group in enumerate(groups):
        if not group:
            raise _StatementError("empty parameter", open_token)
        if len(group) == 1 and _is_punct(group[0], "..."):
            if index != len(groups) - 1:
                raise _StatementError("'...' must be the last parameter", group[0])
            variadic = True
            continue
        if len(params) >= MAX_PARAMS:
            raise _StatementError(f"more than {MAX_PARAMS} parameters", group[0])
        try:
            params.append(_parse_param(group))
        except _StatementError as exc:
            raise _StatementError(exc.message, exc.token or group[0]) from None
    return tuple(params), variadic


def _find_name(tokens: Sequence[_Token], *, allow_sal: bool = False) -> Optional[int]:
    """Index of the function name: an identifier followed by a parameter list."""
    for index in range(len(tokens) - 1):
        token = tokens[index]
        if token.kind != "ident" or not _is_punct(tokens[index + 1], "("):
            continue
        if token.value in _NOT_A_NAME or (not allow_sal and _SAL.match(token.value)):
            continue
        if index > 0 and tokens[index - 1].kind == "punct" and tokens[index - 1].value in ("~", ".", "->"):
            continue
        if index + 2 < len(tokens) and tokens[index + 2].kind == "punct" and tokens[index + 2].value in ("*", "&", "^"):
            continue  # "T (*name(...))(...)": T is a type and the group is a declarator
        return index
    return None


def _parse_statement(tokens: List[_Token]) -> Optional[Signature]:
    """The signature declared by one statement, None for other declarations."""
    for token in tokens:
        if token.kind == "error":
            raise _StatementError(
                token.value if token.value in ("unterminated comment", "unterminated string", "identifier too long")
                else f"unexpected character {token.value!r}",
                token,
            )
    if not tokens:
        return None
    _check_balance(tokens)
    raw = tokens

    def prepare(keep: Optional[int]) -> Optional[List[_Token]]:
        dropped = _drop_attributes(raw, keep=keep)
        # extern "C" linkage specifications are the only strings a prototype may contain
        dropped = [
            token
            for index, token in enumerate(dropped)
            if not (token.kind == "string" and index > 0 and dropped[index - 1].kind == "ident" and dropped[index - 1].value == "extern")
        ]
        if not dropped or (dropped[0].kind == "ident" and dropped[0].value in _SKIPPED_STATEMENTS):
            return None
        return _merge_qualified(dropped)

    prepared = prepare(None)
    if prepared is None:
        return None
    tokens = prepared
    index = _find_name(tokens)
    if index is None:
        # a function whose name looks like a SAL annotation (_Init_, __out_of_memory)
        keep = _sal_name_index(raw)
        prepared = prepare(keep) if keep is not None else None
        if prepared is None:
            return None
        tokens = prepared
        index = _find_name(tokens, allow_sal=True)
    if index is None:
        return None
    name_token = tokens[index]
    close = _matching(tokens, index + 1)
    params, variadic = _parse_params(tokens[index + 2 : close], tokens[index + 1])
    trailer = tokens[close + 1 :]
    return_name = None
    returns_arg = None
    for position, token in enumerate(trailer):
        if _is_punct(token, "->"):
            after = trailer[position + 1 :]
            if (
                len(after) == 1
                and after[0].kind == "ident"
                and is_identifier(after[0].value)
                and after[0].value not in _NOT_A_NAME
                and len(after[0].value) <= _MAX_RETURN_NAME
            ):
                return_name = after[0].value
            elif len(after) >= 1 and _is_punct(after[0], "="):
                wanted = after[1].value if len(after) == 2 and after[1].kind == "ident" else None
                indexes = [index for index, param in enumerate(params) if wanted is not None and param.name == wanted]
                if not indexes:
                    raise _StatementError("'-> =' must be followed by the name of a parameter", after[0])
                returns_arg = indexes[0]
            trailer = trailer[:position]
            break
    if not _QUALIFIED.match(name_token.value):
        raise _StatementError(f"{name_token.value!r} is not a function name", name_token)
    return_type = _join(list(tokens[:index]) + list(trailer))
    if len(return_type) > MAX_DECL_LENGTH:
        raise _StatementError("return type is too long", tokens[0])
    try:
        return Signature(name_token.value, params, variadic, return_type, return_name, returns_arg)
    except ModelError as exc:
        raise _StatementError(str(exc), name_token) from None


def _statements(tokens: List[_Token], *, complete_only: bool = False) -> Iterator[Tuple[List[_Token], Optional[_Token]]]:
    """Split tokens at ``;`` and at ``{`` (bodies are skipped); yields (tokens, overflow token).

    With ``complete_only`` a last statement that no ``;``, ``{`` or ``}`` ends is
    not yielded (the tokens were cut off in the middle of it).
    """
    current: List[_Token] = []
    overflow: Optional[_Token] = None
    body_depth = 0
    for token in tokens:
        if body_depth:
            if _is_punct(token, "{"):
                body_depth += 1
            elif _is_punct(token, "}"):
                body_depth -= 1
            continue
        if _is_punct(token, ";"):
            yield current, overflow
            current, overflow = [], None
            continue
        if _is_punct(token, "{"):
            transparent = (len(current) == 2 and current[0].kind == "ident" and current[0].value == "extern"
                           and current[1].kind == "string") or (
                current and current[0].kind == "ident" and current[0].value == "namespace")
            if not transparent:
                yield current, overflow
                body_depth = 1
            current, overflow = [], None
            continue
        if _is_punct(token, "}"):
            if current:
                yield current, overflow
            current, overflow = [], None
            continue
        if len(current) >= MAX_STATEMENT_TOKENS:
            overflow = overflow or token
            continue
        current.append(token)
    if (current or overflow) and not complete_only:
        yield current, overflow


@dataclass(frozen=True)
class ParseIssue:
    line: int
    column: int
    message: str

    def __str__(self) -> str:
        return f"line {self.line}, column {self.column}: {self.message}"


@dataclass(frozen=True)
class ParseResult:
    """Signatures found in a signature file and the problems encountered."""

    signatures: Tuple[Signature, ...]
    errors: Tuple[ParseIssue, ...]
    error_count: int
    ignored: int

    @property
    def ok(self) -> bool:
        return self.error_count == 0

    def database(self, parent: Optional[SignatureDB] = None) -> SignatureDB:
        return SignatureDB(self.signatures, parent=parent)


def parse_signatures(data: Union[str, BytesLike], *, strict: bool = False) -> ParseResult:
    """Read the prototypes in ``data`` (text, or bytes in UTF-8/16/32 with or without a BOM).

    In strict mode the first problem raises :class:`ParseError`; otherwise
    malformed prototypes are skipped and reported in the result.  Input above
    :data:`MAX_SIGNATURE_FILE_BYTES` always raises.  Beyond :data:`MAX_TOKENS`
    tokens strict mode raises; otherwise the prototypes ended before that point
    are used and the rest of the input is reported and ignored.
    """
    text = decode_text(data, limit=MAX_SIGNATURE_FILE_BYTES, errors="strict" if strict else "replace")
    tokens, token_errors, stopped_line = _tokenize(text, lenient=not strict)
    if strict and token_errors:
        first = token_errors[0]
        message = first.value if len(first.value) > 1 else f"unexpected character {first.value!r}"
        raise ParseError(message, line=first.line, column=first.column)
    signatures: List[Signature] = []
    issues: List[ParseIssue] = []
    error_count = 0
    ignored = 0
    if stopped_line is not None:
        error_count += 1
        issues.append(ParseIssue(stopped_line, 0, f"more than {MAX_TOKENS} tokens; the rest of the file was not read"))
    for statement, overflow in _statements(tokens, complete_only=stopped_line is not None):
        try:
            if overflow is not None:
                raise _StatementError(f"declaration longer than {MAX_STATEMENT_TOKENS} tokens", overflow)
            signature = _parse_statement(statement)
        except _StatementError as exc:
            where = exc.token or (statement[0] if statement else None)
            line = where.line if where else 0
            column = where.column if where else 0
            if strict:
                raise ParseError(exc.message, line=line, column=column) from None
            error_count += 1
            if len(issues) < MAX_ERRORS:
                issues.append(ParseIssue(line, column, exc.message))
            continue
        if signature is None:
            if statement:
                ignored += 1
            continue
        if len(signatures) >= MAX_SIGNATURES:
            message = f"more than {MAX_SIGNATURES} prototypes"
            if strict:
                raise ParseError(message, line=statement[0].line, column=statement[0].column)
            error_count += 1
            if len(issues) < MAX_ERRORS:
                issues.append(ParseIssue(statement[0].line, statement[0].column, message))
            break
        signatures.append(signature)
    return ParseResult(tuple(signatures), tuple(issues), error_count, ignored)


# -------------------------------------------------------------------- writer


_UNSAFE_IN_DECL = frozenset({";", "{", "}", "->", "=", "#"})


def _clean_tokens(text: str) -> Optional[List[_Token]]:
    """Tokens of a declaration fragment, or None if it cannot be written back safely."""
    try:
        tokens, errors, _ = _tokenize(text)
    except ParseError:
        return None
    if errors or any(
        token.kind == "string" or (token.kind == "punct" and token.value in _UNSAFE_IN_DECL) for token in tokens
    ):
        return None
    if len(_split_top_level(tokens, ",")) != 1:
        return None
    try:
        _check_balance(tokens)
        return _merge_qualified(_drop_attributes(tokens))
    except _StatementError:
        return None


def _param_text(param: Param) -> str:
    """The declaration of ``param`` in canonical form, synthesised when its text does not name the parameter."""
    tokens = _clean_tokens(param.decl) if param.decl else None
    if tokens:
        try:
            parsed: Optional[Param] = _parse_param(tokens)
        except _StatementError:
            parsed = None
        if parsed is not None and parsed.name == param.name:
            return parsed.decl
    return f"int {param.name}" if param.name else "int"


def _return_type_text(signature: Signature) -> str:
    if not signature.return_type:
        return ""
    tokens = _clean_tokens(signature.return_type)
    if not tokens:
        return "int"
    probe = tokens + [_Token("ident", "f", 0, 0), _Token("punct", "(", 0, 0), _Token("punct", ")", 0, 0)]
    if _find_name(probe) != len(tokens):
        return "int"
    text = _join(tokens)
    return text if len(text) <= MAX_DECL_LENGTH else "int"


def format_signature(signature: Signature) -> Optional[str]:
    """One prototype line for ``signature``; None when its name cannot be written as C."""
    if not _QUALIFIED.match(signature.name) or signature.name in _NOT_A_NAME:
        return None
    params = [_param_text(param) for param in signature.params]
    if signature.variadic:
        params.append("...")
    params_text = ", ".join(params) if params else "void"
    return_type = _return_type_text(signature)
    if not return_type:
        text = f"{signature.name}({params_text})"
    elif return_type.endswith(("*", "&", "^")):
        text = f"{return_type}{signature.name}({params_text})"
    else:
        text = f"{return_type} {signature.name}({params_text})"
    if signature.return_name:
        text += f" -> {signature.return_name}"
    elif signature.returns_arg is not None and signature.params[signature.returns_arg].name:
        text += f" -> ={signature.params[signature.returns_arg].name}"
    return text + ";"


def format_signatures(signatures: Union[SignatureDB, Iterable[Signature]], *, header: bool = True) -> str:
    """A signature file holding ``signatures`` (sorted by name) that :func:`parse_signatures` reads back."""
    items = sorted(signatures, key=lambda signature: signature.name)
    lines: List[str] = []
    if header:
        lines += [
            "# Quick Rename signature file.",
            "# C prototypes; an optional '-> name' after the parameter list names the return value,",
            "# '-> =param' says that the function returns that parameter.",
            "",
        ]
    for signature in items:
        line = format_signature(signature)
        if line is not None:
            lines.append(line)
    return "\n".join(lines) + "\n"
