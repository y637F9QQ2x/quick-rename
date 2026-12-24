"""Bounds-checked reading of untrusted bytes.

:class:`ByteReader` never lets ``IndexError`` or ``struct.error`` escape: every
read past the end raises :class:`~.errors.ParseError` with the offending offset.
"""

from __future__ import annotations

import codecs
import unicodedata
from typing import Optional, Union

from .errors import ParseError

__all__ = ["ByteReader", "BytesLike", "decode_c_string", "decode_text", "decode_wide_string"]

BytesLike = Union[bytes, bytearray, memoryview]


class ByteReader:
    """Sequential reader over an immutable copy of ``data``."""

    __slots__ = ("_data", "_pos")

    def __init__(self, data: BytesLike, *, limit: Optional[int] = None) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ParseError(f"expected bytes, not {type(data).__name__}")
        if limit is not None and len(data) > limit:
            raise ParseError(f"input is {len(data)} bytes long; the limit is {limit} bytes")
        self._data = bytes(data)
        self._pos = 0

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def position(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def peek(self, count: int = 1) -> bytes:
        """Up to ``count`` bytes from the current position, without consuming them."""
        if count < 0:
            raise ParseError("negative peek length", offset=self._pos)
        return self._data[self._pos : self._pos + count]

    def startswith(self, prefix: bytes) -> bool:
        return self._data.startswith(prefix, self._pos)

    def read(self, count: int) -> bytes:
        """Exactly ``count`` bytes."""
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ParseError(f"invalid read length {count!r}", offset=self._pos)
        if count > self.remaining:
            raise ParseError(
                f"truncated input: {count} bytes needed, {self.remaining} available", offset=self._pos
            )
        start = self._pos
        self._pos += count
        return self._data[start : self._pos]

    def skip(self, count: int) -> None:
        self.read(count)

    def read_u8(self) -> int:
        return self.read(1)[0]

    def read_u16le(self) -> int:
        return int.from_bytes(self.read(2), "little")

    def read_u16be(self) -> int:
        return int.from_bytes(self.read(2), "big")

    def read_u32le(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def read_rest(self) -> bytes:
        return self.read(self.remaining)


_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)


def decode_text(data: Union[str, BytesLike], *, limit: int, errors: str = "strict") -> str:
    """Text from ``data``: a byte-order mark selects UTF-8, UTF-16 or UTF-32, otherwise UTF-8.

    ``errors`` is ``"strict"`` (undecodable bytes raise :class:`ParseError`) or
    ``"replace"``.  Input longer than ``limit`` bytes (or characters) is rejected.
    """
    if errors not in ("strict", "replace"):
        raise ValueError("errors must be 'strict' or 'replace'")
    if isinstance(data, str):
        if len(data) > limit:
            raise ParseError(f"input is {len(data)} characters long; the limit is {limit}")
        return data[1:] if data.startswith("\ufeff") else data
    reader = ByteReader(data, limit=limit)
    encoding = "utf-8"
    for bom, name in _BOMS:
        if reader.startswith(bom):
            reader.skip(len(bom))
            encoding = name
            break
    payload = reader.read_rest()
    try:
        return payload.decode(encoding, errors)
    except UnicodeDecodeError as exc:
        start = reader.size - len(payload) + exc.start
        raise ParseError(f"invalid {encoding} data", offset=start) from None


def _printable(text: str) -> bool:
    return all(ch.isprintable() or ch in "\t\r\n" for ch in text)


def _looks_utf16le(sample: bytes) -> bool:
    """True when ``sample`` starts with UTF-16LE text whose characters all have a zero high byte."""
    reader = ByteReader(sample)
    if reader.size < 4:
        return False
    characters = 0
    while reader.remaining >= 2:
        low, high = reader.read_u8(), reader.read_u8()
        if low == 0 and high == 0:
            break
        if high != 0 or low == 0:
            return False
        characters += 1
    return characters > 0


def _plausible(text: str, max_chars: int) -> Optional[str]:
    text = text[: max(0, max_chars)]
    if not text or "\ufffd" in text or not _printable(text):
        return None
    return text


def _wide_units(reader: ByteReader, max_chars: int) -> tuple[bytes, bool]:
    """UTF-16LE code units up to the first NUL unit: (their bytes, whether a NUL ended them)."""
    out = bytearray()
    while reader.remaining >= 2 and len(out) < max(0, max_chars) * 4:
        unit = reader.read(2)
        if unit == b"\x00\x00":
            return bytes(out), True
        out += unit
    return bytes(out), False


def decode_wide_string(data: object, *, max_chars: int = 4096) -> Optional[str]:
    """The text of a UTF-16LE string stored in ``data`` (up to a NUL character), or None.

    Any valid UTF-16 is accepted (surrogate pairs included); unpaired
    surrogates and control characters other than tab and line breaks make the
    data implausible.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    reader = ByteReader(bytes(data[: max(0, max_chars) * 4 + 4]))
    raw, _ = _wide_units(reader, max_chars)
    try:
        text = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        try:  # the length limit may have cut a surrogate pair in half
            text = raw[:-2].decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    return _plausible(text, max_chars)


_EAST_ASIAN = frozenset({"CJK", "HIRAGANA", "KATAKANA", "HANGUL", "HALFWIDTH", "FULLWIDTH", "IDEOGRAPHIC", "BOPOMOFO"})


def _script(ch: str) -> str:
    """A rough script name for a non-ASCII character ("" for punctuation, digits and spaces)."""
    if not ch.isalpha():
        return ""
    word = unicodedata.name(ch, "").split(" ", 1)[0]
    return "EAST ASIAN" if word in _EAST_ASIAN else word


def _single_script(text: str) -> bool:
    """True when the non-ASCII letters of ``text`` all belong to one script (Chinese and Japanese count as one)."""
    scripts = {_script(ch) for ch in text if not ch.isascii()} - {""}
    return len(scripts) == 1


def decode_c_string(data: object, *, max_chars: int = 4096) -> Optional[str]:
    """The text of a NUL-terminated string stored in ``data``, or None if it is not plausible text.

    UTF-16LE whose characters all have a zero high byte (Latin-1 text) is
    recognised first; otherwise the bytes up to the first NUL must be valid
    UTF-8.  When they are not, NUL-terminated UTF-16LE text of at least two
    characters whose letters are written in one script (Cyrillic, Greek, CJK
    ...) is accepted.  Control characters other than tab and line breaks make
    the data implausible.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    reader = ByteReader(bytes(data[: max(0, max_chars) * 4 + 4]))
    if reader.size == 0:
        return None
    if _looks_utf16le(reader.peek(128)):
        return decode_wide_string(reader.read_rest(), max_chars=max_chars)
    units = bytearray()
    while not reader.at_end() and len(units) < max_chars * 4:
        byte = reader.read_u8()
        if byte == 0:
            break
        units.append(byte)
    try:
        narrow = _plausible(bytes(units).decode("utf-8"), max_chars)
    except UnicodeDecodeError:
        narrow = None
    if narrow is not None:
        return narrow
    raw, terminated = _wide_units(ByteReader(bytes(data[: max(0, max_chars) * 4 + 4])), max_chars)
    if not terminated or len(raw) < 4:
        return None
    wide = decode_wide_string(raw, max_chars=max_chars)
    return wide if wide is not None and _single_script(wide) else None
