"""Building variable names: sanitising, unique suffixes, words, string slugs,
callee base names and pointer conventions.  All functions are pure."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from types import MappingProxyType
from typing import Callable, Mapping, Optional, Sequence

from .detector import is_auto_field_name, is_auto_function_name

__all__ = [
    "DEFAULT_VERB_PREFIXES",
    "NAME_MAX_LENGTH",
    "RESERVED_WORDS",
    "callee_base_name",
    "clean_field_name",
    "global_base_name",
    "has_pointer_prefix",
    "is_identifier",
    "objc_selector_name",
    "pointee_name",
    "pointer_depth",
    "sanitize_name",
    "singular",
    "split_words",
    "string_slug",
    "strip_decorations",
    "strip_verb_prefix",
    "unique_name",
]

NAME_MAX_LENGTH = 64
"""Longest name the engine produces."""

_INPUT_LIMIT = 1024
_MAX_SUFFIX_TRIES = 200_000

DEFAULT_VERB_PREFIXES = ("get", "create", "alloc", "allocate", "open")

RESERVED_WORDS = frozenset(
    """
    auto break case char const continue default do double else enum extern float for goto if
    inline int long register restrict return short signed sizeof static struct switch typedef
    union unsigned void volatile while _Alignas _Alignof _Atomic _Bool _Complex _Generic
    _Imaginary _Noreturn _Static_assert _Thread_local alignas alignof bool constexpr false
    nullptr static_assert thread_local true typeof typeof_unqual _BitInt _Decimal32
    _Decimal64 _Decimal128 and and_eq asm bitand bitor catch char8_t char16_t char32_t class
    co_await co_return co_yield compl concept const_cast consteval constinit decltype delete
    dynamic_cast explicit export friend mutable namespace new noexcept not not_eq operator or
    or_eq private protected public reinterpret_cast requires static_cast template this throw
    try typeid typename using virtual wchar_t xor xor_eq NULL int8_t int16_t int32_t int64_t
    int128_t uint8_t uint16_t uint32_t uint64_t uint128_t size_t ssize_t intptr_t uintptr_t
    ptrdiff_t wchar16 wchar32 float16 float32 float64 float80 float128 __int8 __int16 __int32
    __int64 __ptr32 __ptr64 __fastcall __stdcall __cdecl __thiscall
    """.split()
)

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z", re.ASCII)
_UNDERSCORES = re.compile(r"_+")


def is_identifier(text: object) -> bool:
    """True for an ASCII C identifier."""
    return isinstance(text, str) and bool(_IDENTIFIER.match(text))


def sanitize_name(raw: object, max_length: int = NAME_MAX_LENGTH) -> str:
    """``raw`` as a C identifier of letters, digits and underscores, at most ``max_length`` long.

    Accents are removed, other characters become underscores, runs of
    underscores collapse, leading and trailing underscores go, a leading digit
    gets an underscore in front and reserved words get an underscore appended.
    The result is "" when nothing usable is left.

    >>> sanitize_name("lpFileName"), sanitize_name("/etc/fstab"), sanitize_name("char")
    ('lpFileName', 'etc_fstab', 'char_')
    """
    if not isinstance(raw, str) or max_length < 2:
        return ""
    text = unicodedata.normalize("NFKD", raw[:_INPUT_LIMIT])
    pieces = []
    for ch in text:
        if ch.isascii() and (ch.isalnum() or ch == "_"):
            pieces.append(ch)
        elif not unicodedata.combining(ch):
            pieces.append("_")
    name = _UNDERSCORES.sub("_", "".join(pieces)).strip("_")
    if not name:
        return ""
    if name[0].isdigit():
        name = "_" + name
    name = name[:max_length].rstrip("_")
    if name in RESERVED_WORDS:
        name = name[: max_length - 1] + "_"
    return name if _IDENTIFIER.match(name) else ""


def _suffixed(stem: str, number: int, max_length: int = NAME_MAX_LENGTH) -> str:
    """``stem`` with the suffix ``_<number>``, shortened so the result is at most ``max_length`` long."""
    suffix = f"_{number}"
    return stem[: max(1, max_length - len(suffix))].rstrip("_") + suffix


def unique_name(
    base: str,
    is_taken: Callable[[str], bool],
    is_placeholder: Callable[[str], bool] = lambda name: False,
    *,
    max_length: int = NAME_MAX_LENGTH,
    max_tries: Optional[int] = None,
    start: int = 2,
) -> Optional[str]:
    """``base``, or ``base_2``, ``base_3`` ... : the first one that is not taken.

    Returns None when ``base`` is empty or looks like a generated name, when the
    suffixed names would look generated (``var`` would give ``var_2``), or when
    the suffixes up to ``max_tries + 1`` are all taken.  ``start`` is the first
    suffix tried (a caller that knows the lower ones are taken skips them).
    """
    if not base or is_placeholder(base):
        return None
    if not is_taken(base):
        return base
    stem = base.rstrip("_") or base
    limit = _MAX_SUFFIX_TRIES if max_tries is None else max(0, max_tries)
    for number in range(max(2, start), limit + 2):
        candidate = _suffixed(stem, number, max_length)
        if is_placeholder(candidate):
            return None
        if not is_taken(candidate):
            return candidate
    return None


_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])[0-9]*|[A-Z]?[a-z]+[0-9]*|[A-Z]+[0-9]*|[0-9]+", re.ASCII)
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+", re.ASCII)


def split_words(text: object) -> list[str]:
    """Words of an identifier or phrase: ``"GetHTTPHeader_v2"`` gives ``["Get", "HTTP", "Header", "v2"]``."""
    if not isinstance(text, str):
        return []
    words: list[str] = []
    for chunk in _NON_ALNUM.split(text[:_INPUT_LIMIT]):
        if chunk:
            words.extend(_WORD.findall(chunk))
    return words


_FORMAT_SPEC = re.compile(
    # The width starts with a nonzero digit: leading zeros are '0' flags, so the flags and the width
    # never compete for the same characters and a match attempt does not backtrack quadratically
    # over a run of zeros ("%000...0").  The strings matched are those of "[-+ #0']*(?:[0-9]+|\*)?".
    r"%(?:[0-9]+\$)?[-+ #0']*(?:[1-9][0-9]*|\*)?(?:\.(?:[0-9]+|\*))?"
    r"(?:hh|h|ll|l|L|q|j|z|Z|t|I64|I32|I|w)?[diouxXeEfFgGaAcCsSpn%]",
    re.ASCII,
)


_TRANSLITERATION: Mapping[str, str] = MappingProxyType(
    {
        # Cyrillic (Russian, Ukrainian, Belarusian, Bulgarian, Serbian and Macedonian letters)
        "\u0430": "a", "\u0431": "b", "\u0432": "v", "\u0433": "g", "\u0434": "d", "\u0435": "e",
        "\u0451": "e", "\u0436": "zh", "\u0437": "z", "\u0438": "i", "\u0439": "i", "\u043a": "k",
        "\u043b": "l", "\u043c": "m", "\u043d": "n", "\u043e": "o", "\u043f": "p", "\u0440": "r",
        "\u0441": "s", "\u0442": "t", "\u0443": "u", "\u0444": "f", "\u0445": "kh", "\u0446": "ts",
        "\u0447": "ch", "\u0448": "sh", "\u0449": "shch", "\u044a": "", "\u044b": "y", "\u044c": "",
        "\u044d": "e", "\u044e": "yu", "\u044f": "ya", "\u0454": "ye", "\u0456": "i", "\u0457": "yi",
        "\u0491": "g", "\u045e": "u", "\u0452": "dj", "\u0458": "j", "\u0459": "lj", "\u045a": "nj",
        "\u045b": "c", "\u045f": "dz", "\u0453": "gj", "\u045c": "kj", "\u0455": "dz",
        # Greek
        "\u03b1": "a", "\u03b2": "b", "\u03b3": "g", "\u03b4": "d", "\u03b5": "e", "\u03b6": "z",
        "\u03b7": "i", "\u03b8": "th", "\u03b9": "i", "\u03ba": "k", "\u03bb": "l", "\u03bc": "m",
        "\u03bd": "n", "\u03be": "x", "\u03bf": "o", "\u03c0": "p", "\u03c1": "r", "\u03c3": "s",
        "\u03c2": "s", "\u03c4": "t", "\u03c5": "y", "\u03c6": "f", "\u03c7": "ch", "\u03c8": "ps",
        "\u03c9": "o",
    }
)


def _transliterate(text: str) -> str:
    """Cyrillic and Greek letters spelled with Latin letters; everything else unchanged."""
    out = []
    for ch in text:
        lower = ch.lower()
        base = unicodedata.normalize("NFKD", lower)[:1]
        out.append(_TRANSLITERATION.get(lower, _TRANSLITERATION.get(base, ch)))
    return "".join(out)


def string_slug(value: object, *, max_words: int = 4, max_length: int = 32) -> str:
    """A short lowercase name fragment describing a string literal.

    printf conversions are dropped.  Paths keep their last words, other text its
    first words.  Cyrillic and Greek text is transliterated; other text without
    Latin letters or digits (Chinese, Japanese, Arabic ...) gives ``u`` followed
    by six hex digits of a hash of the text, so different literals get different
    names.

    >>> string_slug("/etc/fstab"), string_slug("Usage: %s <file>\\n"), string_slug("%d")
    ('etc_fstab', 'usage_file', '')
    >>> string_slug("Привет, мир"), string_slug("こんにちは")
    ('privet_mir', 'u125aea')
    """
    if not isinstance(value, str) or max_words < 1 or max_length < 1:
        return ""
    text = value[:_INPUT_LIMIT]
    path_like = ("/" in text or "\\" in text) and "://" not in text
    text = _FORMAT_SPEC.sub(" ", text)
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    words = [word.lower() for word in split_words(folded)]
    if not words and any(ch.isalnum() for ch in text):
        latin = unicodedata.normalize("NFKD", _transliterate(text)).encode("ascii", "ignore").decode("ascii")
        words = [word.lower() for word in split_words(latin)]
        if not words:
            digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
            return ("u" + digest[:6])[:max_length]
    if path_like:
        words.reverse()
    chosen: list[str] = []
    length = 0
    for word in words:
        if len(chosen) >= max_words:
            break
        extra = len(word) + (1 if chosen else 0)
        if length + extra > max_length:
            if not chosen:
                chosen.append(word[:max_length])
            break
        chosen.append(word)
        length += extra
    if path_like:
        chosen.reverse()
    return "_".join(chosen)


_DECORATION_PREFIXES = ("__imp__", "__imp_", "_imp__", "imp_", "j_", "__isoc99_", "__isoc23_", "__builtin_", ".")
_VERSION_SUFFIX = re.compile(r"@{1,2}[A-Za-z_][A-Za-z0-9_.]*\Z", re.ASCII)
_STDCALL = re.compile(r"[_@]?([A-Za-z_$][A-Za-z0-9_$]*)@[0-9]+\Z", re.ASCII)


def strip_decorations(name: object) -> str:
    """``name`` without import, thunk, version and calling-convention decorations.

    >>> strip_decorations("__imp_CreateFileW"), strip_decorations("printf@@GLIBC_2.2.5")
    ('CreateFileW', 'printf')
    >>> strip_decorations("_CreateFileW@28"), strip_decorations("__isoc99_sscanf")
    ('CreateFileW', 'sscanf')
    >>> strip_decorations("__builtin_memcpy")
    'memcpy'
    """
    if not isinstance(name, str):
        return ""
    text = name.strip()[:_INPUT_LIMIT]
    for _ in range(8):
        before = text
        for prefix in _DECORATION_PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix) :]
                break
        match = _STDCALL.fullmatch(text)
        if match:
            text = match.group(1)
        else:
            text = _VERSION_SUFFIX.sub("", text) or text
        if text == before:
            break
    return text


_WIDE_LOWERCASE_BASES = frozenset(
    {"lstrlen", "lstrcpy", "lstrcpyn", "lstrcat", "lstrcmp", "lstrcmpi", "wsprintf", "wvsprintf"}
)


def _strip_wide_suffix(name: str) -> str:
    """``CreateFileW`` -> ``CreateFile``, ``RegOpenKeyExA`` -> ``RegOpenKey``."""
    if len(name) < 3 or name[-1] not in "AW":
        return name
    head = name[:-1]
    if not (head[-1].islower() or head[-1].isdigit()):
        return name
    if not (any(ch.isupper() for ch in head) or head in _WIDE_LOWERCASE_BASES):
        return name
    if len(head) > 4 and head.endswith("Ex") and (head[-3].islower() or head[-3].isdigit()):
        head = head[:-2]
    return head


def _strip_templates(text: str) -> str:
    out = []
    depth = 0
    for ch in text:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


_OPERATOR = re.compile(r"operator(?![A-Za-z0-9_])", re.ASCII)
_OBJC_METHOD = re.compile(r"[-+]\[([A-Za-z_$][A-Za-z0-9_$]*)(?:\([A-Za-z0-9_$]*\))? +([A-Za-z_$][A-Za-z0-9_$:]*)\]\Z", re.ASCII)
_FUNCTION_POINTER_PREFIX = re.compile(r"(?:lp|p)fn(?:_(?=[A-Za-z])|(?=[A-Z]))", re.ASCII)
_CLASS_PREFIX = re.compile(r"(?:NS|UI|CF|CG|CA|CI|CL|CK|MK|AV|WK|SK|GK)(?=[A-Z][a-z])", re.ASCII)
_CREATING_SELECTORS = ("alloc", "new", "init", "copy", "mutableCopy")
_SELECTOR_STOP_WORDS = frozenset(
    {"With", "From", "For", "By", "Of", "At", "In", "To", "Using", "Named", "Containing", "Matching", "And", "On"}
)


def _lower_first(text: str) -> str:
    if len(text) > 1 and text[1].isupper():
        return text  # an acronym such as URL stays as it is
    return text[:1].lower() + text[1:]


def _is_creating_selector(piece: str) -> bool:
    for word in _CREATING_SELECTORS:
        if piece == word or (piece.startswith(word) and piece[len(word) : len(word) + 1].isupper()):
            return True
    return False


def objc_selector_name(selector: object, class_name: object = None) -> Optional[str]:
    """A variable name for the result of sending ``selector`` (to an instance of ``class_name``).

    The first selector piece is used up to a preposition (``dataWithContentsOfFile:``
    gives ``data``, ``objectForKey:`` gives ``object``), without a Get prefix.
    Creating selectors (``alloc``, ``new``, ``init...``, ``copy``) give the class
    name without its framework prefix (``-[NSString initWithFormat:]`` gives
    ``string``), or None when the class is unknown.

    >>> objc_selector_name("dataWithContentsOfFile:"), objc_selector_name("initWithFormat:", "NSString")
    ('data', 'string')
    """
    if not isinstance(selector, str) or not selector:
        return None
    piece = selector.split(":", 1)[0].strip()[:_INPUT_LIMIT]
    if not is_identifier(piece):
        return None
    if _is_creating_selector(piece):
        if not isinstance(class_name, str) or not is_identifier(class_name):
            return None
        name = sanitize_name(_lower_first(_CLASS_PREFIX.sub("", class_name, count=1)))
        return name if len(name) >= 2 else None
    kept = []
    for index, word in enumerate(split_words(piece)):
        if index and word in _SELECTOR_STOP_WORDS:
            break
        kept.append(word)
    joined = "".join(kept)
    joined = strip_verb_prefix(joined, ("get",)) or joined
    name = sanitize_name(_lower_first(joined))
    return name if len(name) >= 2 and not is_auto_function_name(name) else None


def callee_base_name(target: object) -> Optional[str]:
    """The plain name of a called function, or None when it is unknown or generated.

    Decorations, namespaces, template and parameter lists, leading underscores,
    a ``pfn`` function-pointer prefix and Windows ``A``/``W`` (and ``ExA``/``ExW``)
    suffixes are removed.  Objective-C methods (``-[NSData dataWithContentsOfFile:]``)
    give the name :func:`objc_selector_name` gives.  Keys of indirect calls
    (``*...``) give None.

    >>> callee_base_name("__imp_CreateFileW"), callee_base_name("std::vector<int>::push_back(int)")
    ('CreateFile', 'push_back')
    >>> callee_base_name("sub_401000") is None, callee_base_name("") is None
    (True, True)
    """
    if not isinstance(target, str):
        return None
    stripped = target.strip()[:_INPUT_LIMIT]
    if stripped.startswith("*"):
        return None
    method = _OBJC_METHOD.match(stripped)
    if method:
        return objc_selector_name(method.group(2), method.group(1))
    text = strip_decorations(target)
    if not text:
        return None
    paren = text.find("(")
    if paren > 0:
        text = text[:paren]
    text = _strip_templates(text)
    if "::" in text:
        text = text.rsplit("::", 1)[1]
    text = text.strip()
    if not text or text.startswith("~") or _OPERATOR.match(text) or is_auto_function_name(text):
        return None
    text = text.lstrip("_")
    pointer = _FUNCTION_POINTER_PREFIX.match(text)
    if pointer and len(text) > pointer.end() + 1:
        text = text[pointer.end() :]
    text = _strip_wide_suffix(text)
    name = sanitize_name(text)
    if not name or is_auto_function_name(name):
        return None
    return name


def strip_verb_prefix(name: object, prefixes: Sequence[str] = DEFAULT_VERB_PREFIXES) -> Optional[str]:
    """``name`` without a leading verb such as Get or Create, when it starts a separate word.

    >>> strip_verb_prefix("GetProcAddress"), strip_verb_prefix("get_config"), strip_verb_prefix("getenv")
    ('ProcAddress', 'config', None)
    """
    if not isinstance(name, str) or not name:
        return None
    wanted = {prefix.lower() for prefix in prefixes}
    head, separator, rest = name.partition("_")
    if separator and head.lower() in wanted:
        return rest if len(rest) >= 2 and rest[0].isalpha() else None
    match = re.match(r"[A-Za-z][a-z]*(?=[A-Z0-9])", name)
    if match and match.group(0).lower() in wanted:
        rest = name[match.end() :]
        if len(rest) >= 2 and rest[0].isalpha():
            return rest
    return None


_POINTER_BASES = frozenset(
    """
    VOID STR WSTR CSTR CWSTR TSTR CTSTR UTSTR BYTE BOOL BOOLEAN CHAR WCHAR UCHAR TCHAR SHORT USHORT
    WORD DWORD DWORD32 DWORD64 DWORDLONG QWORD INT UINT INT8 UINT8 INT16 UINT16 INT32 UINT32 INT64
    UINT64 LONG ULONG LONG32 ULONG32 LONG64 ULONG64 LONGLONG ULONGLONG SIZE_T SSIZE_T DWORD_PTR
    ULONG_PTR LONG_PTR INT_PTR UINT_PTR HANDLE HKEY HMODULE HINSTANCE HWND LARGE_INTEGER
    ULARGE_INTEGER GUID IID CLSID UNICODE_STRING ANSI_STRING STRING OVERLAPPED SECURITY_ATTRIBUTES
    CRITICAL_SECTION FILETIME SYSTEMTIME POINT RECT MSG LUID SID ACL FLOAT DOUBLE
    """.split()
)
_POINTER_PREFIXES = ("LPC", "LP", "PC", "NP", "P")
_QUALIFIERS = frozenset({"const", "volatile", "restrict", "__restrict", "__unaligned", "__ptr32", "__ptr64", "struct", "union", "enum", "class"})


def _typedef_depth(word: str, level: int = 0) -> int:
    """Pointer levels of a Windows pointer typedef such as LPCWSTR or PPVOID; -1 if it is not one."""
    if level > 4:
        return -1
    if word in _POINTER_BASES:
        return 0
    for prefix in _POINTER_PREFIXES:
        if word.startswith(prefix) and len(word) > len(prefix):
            depth = _typedef_depth(word[len(prefix) :], level + 1)
            if depth >= 0:
                return depth + 1
    return -1


def pointer_depth(type_hint: object) -> int:
    """Levels of pointer indirection of a C type written as text.

    >>> pointer_depth("char*"), pointer_depth("void (*)(int32_t*)"), pointer_depth("char* [4]")
    (1, 1, 0)
    >>> pointer_depth("LPCWSTR"), pointer_depth("PPVOID"), pointer_depth("int32_t")
    (1, 2, 0)
    """
    if not isinstance(type_hint, str):
        return 0
    text = type_hint.strip()[:_INPUT_LIMIT]
    level = 0
    stars = 0
    ends_with_array = False
    for index, ch in enumerate(text):
        if ch == "(":
            if level == 0 and _opens_declarator(text, index + 1):
                # "ret (*)(params)" or "elem (*)[n]": the declarator group decides.
                return _group_stars(text, index + 1)
            level += 1
        elif ch == "[":
            level += 1
        elif ch in ")]":
            if level:
                level -= 1
                if level == 0 and ch == "]":
                    ends_with_array = True
        elif level == 0:
            if ch == "*":
                stars += 1
                ends_with_array = False
            elif not ch.isspace():
                ends_with_array = False
    if ends_with_array:
        return 0
    if stars:
        return stars
    words = [word for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text) if word not in _QUALIFIERS]
    if len(words) == 1:
        return max(0, _typedef_depth(words[0]))
    return 0


def _opens_declarator(text: str, start: int) -> bool:
    """True when the group opened before ``start`` is ``(*``, ``(&`` or ``(__stdcall *``."""
    index = start
    while index < len(text) and (text[index].isalnum() or text[index] in "_ \t"):
        index += 1
    return index < len(text) and text[index] in "*&^"


def _group_stars(text: str, start: int) -> int:
    level = 0
    stars = 0
    for ch in text[start:]:
        if ch in "([":
            level += 1
        elif ch in ")]":
            if level == 0:
                break
            level -= 1
        elif ch == "*" and level == 0:
            stars += 1
    return stars


_HUNGARIAN = re.compile(r"([a-z]{1,5})(?=[A-Z])", re.ASCII)
_HUNGARIAN_TYPE_PREFIXES = frozenset(
    {
        "p", "pp", "lp", "lpp", "pv", "ppv", "lpv", "pb", "lpb", "pcb", "lpcb", "pdw", "lpdw", "pw", "lpw",
        "pn", "pfn", "lpfn", "psz", "lpsz", "pwsz", "lpwsz", "pch", "lpch", "pwch", "lpwch", "pst", "ph",
        "phk", "h", "hwnd",
    }
)
_HUNGARIAN_POINTER_PREFIXES = frozenset(
    prefix for prefix in _HUNGARIAN_TYPE_PREFIXES if prefix.startswith("p") or prefix.startswith("lp")
) | frozenset({"pul", "pi", "pf", "pc", "pu", "pl", "psa", "pqw", "pll", "pull"})
_SNAKE_POINTER = re.compile(r"(?:p|pp|ptr|lp)(?:_|\Z)", re.ASCII)


def has_pointer_prefix(name: object) -> bool:
    """True when ``name`` already says it is a pointer or handle (``pBuf``, ``lpName``, ``hFile``, ``p_buf``, ``buf_ptr``)."""
    if not isinstance(name, str) or not name:
        return False
    if _SNAKE_POINTER.match(name) or name.endswith("_ptr") or name.endswith("Ptr"):
        return True
    match = _HUNGARIAN.match(name)
    return bool(match) and match.group(1) in _HUNGARIAN_TYPE_PREFIXES


def pointee_name(param_name: object) -> str:
    """The name for a variable whose address is passed as parameter ``param_name``.

    One pointer level is removed from the name: ``lpNumberOfBytesRead`` becomes
    ``NumberOfBytesRead``, ``pdwSize`` becomes ``dwSize`` and ``p_len`` becomes
    ``len``.  Names without a pointer prefix are returned unchanged.
    """
    if not isinstance(param_name, str):
        return ""
    name = param_name
    match = _HUNGARIAN.match(name)
    if match and match.group(1) in _HUNGARIAN_POINTER_PREFIXES:
        prefix = match.group(1)
        rest = name[len(prefix) :]
        return (prefix[2:] if prefix.startswith("lp") else prefix[1:]) + rest
    for head in ("ptr_", "lp_", "p_", "pp_"):
        if name.startswith(head) and len(name) > len(head) + 1:
            return ("p_" if head == "pp_" else "") + name[len(head) :]
    for tail in ("_ptr", "_p"):
        if name.endswith(tail) and len(name) > len(tail) + 1:
            return name[: -len(tail)]
    return name


def clean_field_name(name: object) -> Optional[str]:
    """A variable name derived from a structure member name, or None for generated member names."""
    if not isinstance(name, str) or is_auto_field_name(name):
        return None
    text = name
    if text.startswith("m_") and len(text) > 3:
        text = text[2:]
    text = sanitize_name(text)
    if len(text) < 2 or is_auto_field_name(text):
        return None
    return text


_SINGULAR_EXCEPTIONS = frozenset(
    """
    status address process access class alias bias canvas news series species data analysis basis axis
    chassis corpus focus bonus virus campus radius gas lens plus minus bus success progress express
    """.split()
)


def singular(name: object) -> str:
    """``name`` with a regular English plural last word made singular.

    ``items`` gives ``item``, ``entries`` gives ``entry``, ``m_boxes`` gives
    ``m_box``; other names (``status``, ``data``, ``ID``) are returned unchanged.
    """
    if not isinstance(name, str) or not name:
        return ""
    words = split_words(name)
    last = words[-1] if words else ""
    if len(last) < 4 or not name.endswith(last) or last.isupper() or last.lower() in _SINGULAR_EXCEPTIONS:
        return name
    head = name[: len(name) - len(last)]
    lower = last.lower()
    if lower.endswith("ies") and len(last) > 4:
        return head + last[:-3] + ("Y" if last[-3].isupper() else "y")
    if lower.endswith(("sses", "shes", "ches", "xes", "zzes")):
        return head + last[:-2]
    if lower.endswith("s") and not lower.endswith(("ss", "us", "is", "os")):
        return head + last[:-1]
    return name


_GLOBAL_PREFIX = re.compile(r"(?:g_|s_|gp_|g(?=[A-Z][a-z]))", re.ASCII)


def global_base_name(name: object) -> Optional[str]:
    """A variable name derived from a global's name, or None for generated global names.

    Import decorations, namespaces, leading underscores and a ``g_``, ``s_`` or
    ``g`` prefix are removed: ``g_hInstance`` gives ``hInstance``,
    ``__security_cookie`` gives ``security_cookie`` and ``gConfig`` gives ``Config``.
    """
    if not isinstance(name, str) or not name:
        return None
    text = strip_decorations(name)
    if "::" in text:
        text = text.rsplit("::", 1)[1]
    text = text.lstrip("_")
    prefix = _GLOBAL_PREFIX.match(text)
    if prefix and len(text) > prefix.end() + 1:
        text = text[prefix.end() :]
    result = sanitize_name(text)
    if len(result) < 2 or is_auto_function_name(result) or is_auto_field_name(result):
        return None
    return result
