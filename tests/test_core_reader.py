"""Bounds-checked byte reading and text decoding."""

from __future__ import annotations

import codecs

import pytest

from quick_rename.core.errors import ParseError
from quick_rename.core.reader import ByteReader, decode_c_string, decode_text


def test_reads_and_positions():
    reader = ByteReader(bytearray(b"\x01\x02\x03\x04\x05\x06\x07\x08\x09"))
    assert reader.size == 9 and reader.position == 0 and reader.remaining == 9
    assert reader.peek(2) == b"\x01\x02" and reader.position == 0
    assert reader.startswith(b"\x01\x02")
    assert reader.read_u8() == 1
    assert reader.read_u16le() == 0x0302
    assert reader.read_u16be() == 0x0405
    assert reader.read_u32le() == 0x09080706
    assert reader.at_end() and reader.remaining == 0
    assert reader.peek(4) == b"" and reader.read(0) == b"" and reader.read_rest() == b""


def test_memoryview_input_is_copied():
    data = bytearray(b"abc")
    reader = ByteReader(memoryview(data))
    data[0] = ord("z")
    assert reader.read(3) == b"abc"


@pytest.mark.parametrize("count", [-1, 4, 1 << 40])
def test_reading_past_the_end_raises_parse_error(count):
    reader = ByteReader(b"abc")
    with pytest.raises(ParseError) as info:
        reader.read(count)
    assert info.value.offset == 0
    assert reader.position == 0


def test_truncated_integer_reads():
    reader = ByteReader(b"\x01")
    with pytest.raises(ParseError):
        reader.read_u16le()
    with pytest.raises(ParseError):
        reader.read_u32le()
    reader.skip(1)
    with pytest.raises(ParseError, match="truncated"):
        reader.read_u8()


def test_invalid_arguments():
    with pytest.raises(ParseError):
        ByteReader("text")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        ByteReader(b"abcd", limit=3)
    reader = ByteReader(b"abcd")
    with pytest.raises(ParseError):
        reader.peek(-1)
    with pytest.raises(ParseError):
        reader.read(True)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        reader.read(1.5)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "data",
    [
        "héllo".encode("utf-8"),
        codecs.BOM_UTF8 + "héllo".encode("utf-8"),
        codecs.BOM_UTF16_LE + "héllo".encode("utf-16-le"),
        codecs.BOM_UTF16_BE + "héllo".encode("utf-16-be"),
        codecs.BOM_UTF32_LE + "héllo".encode("utf-32-le"),
        codecs.BOM_UTF32_BE + "héllo".encode("utf-32-be"),
        "\ufeffhéllo",
        "héllo",
    ],
)
def test_decode_text_with_and_without_byte_order_marks(data):
    assert decode_text(data, limit=100) == "héllo"


def test_decode_text_errors():
    with pytest.raises(ParseError) as info:
        decode_text(b"ab\xffcd", limit=100)
    assert info.value.offset == 2
    with pytest.raises(ParseError) as info:
        decode_text(codecs.BOM_UTF8 + b"ab\xff", limit=100)
    assert info.value.offset == 5
    assert decode_text(b"ab\xffcd", limit=100, errors="replace") == "ab\ufffdcd"
    with pytest.raises(ParseError):
        decode_text(codecs.BOM_UTF16_LE + b"a", limit=100)  # odd length
    with pytest.raises(ParseError):
        decode_text(b"x" * 11, limit=10)
    with pytest.raises(ParseError):
        decode_text("x" * 11, limit=10)
    with pytest.raises(ValueError):
        decode_text(b"x", limit=10, errors="ignore")


@pytest.mark.parametrize(
    "data, text",
    [
        (b"/etc/fstab\x00garbage", "/etc/fstab"),
        (b"no terminator", "no terminator"),
        ("héllo".encode("utf-8") + b"\x00", "héllo"),
        ("C:\\Windows".encode("utf-16-le") + b"\x00\x00tail", "C:\\Windows"),
        (b"tab\tand\nnewline\x00", "tab\tand\nnewline"),
        (bytearray(b"abc\x00"), "abc"),
        (memoryview(b"abc"), "abc"),
    ],
)
def test_decode_c_string(data, text):
    assert decode_c_string(data) == text


@pytest.mark.parametrize("data", [b"", b"\x00abc", b"\x01\x02\x03", b"\xff\xfe\xfd", b"ok\x07bell", "text", None, 5])
def test_decode_c_string_rejects_implausible_data(data):
    assert decode_c_string(data) is None


def test_decode_c_string_length_cap():
    assert decode_c_string(b"a" * 100, max_chars=10) == "a" * 10
    assert decode_c_string("ab".encode("utf-16-le") * 50, max_chars=7) == "abababa"
    assert decode_c_string(b"abc", max_chars=0) is None
