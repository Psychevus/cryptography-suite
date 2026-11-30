"""The bounded COSE CBOR codec: deterministic encoding, well-formed decoding."""

from __future__ import annotations

import math

import pytest

from cryptography_suite.cose import _cbor
from cryptography_suite.errors import EnvelopeError, ErrorCode


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65_535, "19ffff"),
        (65_536, "1a00010000"),
        (2**32, "1b0000000100000000"),
        (2**64 - 1, "1bffffffffffffffff"),
        (-1, "20"),
        (-24, "37"),
        (-25, "3818"),
        (-(2**64), "3bffffffffffffffff"),
        (b"", "40"),
        (b"\x01\x02", "420102"),
        ("", "60"),
        ("aü", "6361c3bc"),
        ([], "80"),
        ([1, [2]], "82018102"),
        ({}, "a0"),
        (_cbor.Tag(16, [b""]), "d08140"),
    ],
)
def test_encoding_is_the_rfc_8949_examples(value: object, encoded: str) -> None:
    assert _cbor.encode(value).hex() == encoded
    assert _cbor.decode(bytes.fromhex(encoded)) == value


def test_byte_like_values_encode_as_byte_strings() -> None:
    assert _cbor.encode(bytearray(b"ab")) == _cbor.encode(b"ab")
    assert _cbor.encode(memoryview(b"ab")) == _cbor.encode(b"ab")
    assert _cbor.encode((1, 2)) == _cbor.encode([1, 2])


def test_map_keys_are_sorted_by_their_encoding() -> None:
    encoded = _cbor.encode({"a": 0, b"b": 0, -1: 0, 10: 0, 1: 0, 100: 0})
    assert encoded.hex() == "a601000a001864002000416200616100"
    assert _cbor.decode(encoded) == {1: 0, 10: 0, 100: 0, -1: 0, b"b": 0, "a": 0}


@pytest.mark.parametrize(
    "value",
    [2**64, -(2**64) - 1, 1.5, None, True, {1, 2}, {1.5: 0}, {True: 0}, object()],
)
def test_values_outside_the_codec_are_refused(value: object) -> None:
    with pytest.raises(ValueError):
        _cbor.encode(value)


def test_encoding_depth_is_bounded() -> None:
    value: object = 0
    for _ in range(16):
        value = [value]
    assert _cbor.decode(_cbor.encode(value)) == value
    with pytest.raises(ValueError):
        _cbor.encode([value])


@pytest.mark.parametrize(
    ("encoded", "value"),
    [
        ("1800", 0),  # arguments need not be in the shortest form
        ("190017", 23),
        ("1a00000001", 1),
        ("1b0000000000000002", 2),
        ("3900ff", -256),
        ("f4", False),
        ("f5", True),
        ("f6", None),
        ("f93c00", 1.0),
        ("fa3fc00000", 1.5),
        ("fb3ff8000000000000", 1.5),
        ("c11a514b67b0", _cbor.Tag(1, 1363896240)),
        ("a2626b7601416200", {"kv": 1, b"b": 0}),
    ],
)
def test_well_formed_items_decode(encoded: str, value: object) -> None:
    assert _cbor.decode(bytes.fromhex(encoded)) == value


def test_undefined_and_non_finite_floats_decode() -> None:
    assert isinstance(_cbor.decode(bytes.fromhex("f7")), _cbor.Undefined)
    infinity = _cbor.decode(bytes.fromhex("f97c00"))
    assert isinstance(infinity, float) and math.isinf(infinity)


@pytest.mark.parametrize(
    "encoded",
    [
        "",  # empty
        "1c",  # reserved additional information 28
        "1f",  # indefinite length on an integer
        "5f4100ff",  # indefinite-length byte string
        "9f00ff",  # indefinite-length array
        "18",  # truncated argument
        "4201",  # truncated byte string
        "5a00000005",  # length beyond the input
        "9a00000005",  # array length beyond the input
        "ba00000005",  # map length beyond the input
        "62c328",  # invalid UTF-8
        "a201000100",  # duplicate map key
        "a1f400",  # boolean map key
        "a1f600",  # null map key
        "a1800000",  # array map key
        "a1fa3fc0000000",  # float map key
        "f0",  # unassigned simple value
        "f818",  # one-byte simple value form
        "fc",  # reserved
        "ff",  # break outside an indefinite item
    ],
)
def test_malformed_items_are_invalid(encoded: str) -> None:
    with pytest.raises(EnvelopeError) as raised:
        _cbor.decode(bytes.fromhex(encoded))
    assert raised.value.code is ErrorCode.FORMAT_INVALID


def test_trailing_bytes_are_reported() -> None:
    with pytest.raises(EnvelopeError) as raised:
        _cbor.decode(bytes.fromhex("0000"))
    assert raised.value.code is ErrorCode.TRAILING_DATA


def test_depth_and_item_limits_hold() -> None:
    with pytest.raises(EnvelopeError) as raised:
        _cbor.decode(bytes.fromhex("818181818100"), max_depth=3)
    assert raised.value.code is ErrorCode.LIMIT_EXCEEDED
    with pytest.raises(EnvelopeError) as raised:
        _cbor.decode(bytes.fromhex("83000000"), max_items=3)
    assert raised.value.code is ErrorCode.LIMIT_EXCEEDED
    assert _cbor.decode(bytes.fromhex("83000000"), max_items=4) == [0, 0, 0]
