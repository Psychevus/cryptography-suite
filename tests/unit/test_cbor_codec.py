from __future__ import annotations

import pytest
from conftest import property_examples
from hypothesis import given, settings
from hypothesis import strategies as st

from cryptography_suite._internal import cbor

scalars = st.one_of(
    st.integers(min_value=0, max_value=(1 << 64) - 1),
    st.binary(max_size=64),
    st.text(max_size=32),
)
values = st.recursive(
    scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=6),
        st.dictionaries(
            st.one_of(st.integers(min_value=0, max_value=1 << 40), st.text(max_size=8)),
            children,
            max_size=6,
        ),
    ),
    max_leaves=24,
)


@settings(max_examples=property_examples(300), deadline=None)
@given(values)
def test_deterministic_round_trip_is_identity(value: object) -> None:
    encoded = cbor.encode(value)
    assert cbor.decode(encoded, max_depth=16, max_items=10_000) == value
    assert cbor.encode(cbor.decode(encoded, max_depth=16, max_items=10_000)) == encoded


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65536, "1a00010000"),
        (1 << 32, "1b0000000100000000"),
        (b"", "40"),
        ("a", "6161"),
        ([], "80"),
        ({1: 2, "a": 3, 10: 4, "b": 5}, "a4" + "0102" + "0a04" + "616103" + "616205"),
    ],
)
def test_known_encodings(value: object, expected: str) -> None:
    # Deterministic map order is the bytewise order of encoded keys:
    # 0x01 < 0x0a < 0x6161 < 0x6162.
    assert cbor.encode(value).hex() == expected


@pytest.mark.parametrize(
    "encoded",
    [
        "1817",  # non-shortest uint
        "190017",
        "1a000000ff",
        "1b00000000ffffffff",
        "20",  # negative integer
        "c000",  # tag
        "f4",  # false
        "f6",  # null
        "f93c00",  # half float
        "5f40ff",  # indefinite byte string
        "9fff",  # indefinite array
        "1c",  # reserved additional info
        "a20100" + "0100",  # duplicate map key
        "a20200" + "0100",  # unsorted map keys
        "a1f400",  # boolean map key
        "a14000",  # byte-string map key
        "62ff00",  # invalid UTF-8
        "0000",  # trailing data
        "42aa",  # truncated byte string
        "9b00000000ffffffff",  # array length beyond input
        "bb00000000ffffffff",  # map length beyond input
    ],
)
def test_rejects_non_deterministic_or_unsupported_input(encoded: str) -> None:
    with pytest.raises(cbor.CBORError):
        cbor.decode(bytes.fromhex(encoded))


def test_depth_and_item_limits_are_enforced() -> None:
    nested: object = 0
    for _ in range(10):
        nested = [nested]
    encoded = cbor.encode(nested)
    with pytest.raises(cbor.CBORError):
        cbor.decode(encoded, max_depth=8)
    assert cbor.decode(encoded, max_depth=10) == nested
    with pytest.raises(cbor.CBORError):
        cbor.decode(cbor.encode(list(range(50))), max_items=10)


@pytest.mark.parametrize("value", [-1, 1.5, True, None, object(), {b"k": 1}, 1 << 64])
def test_encoder_rejects_values_outside_the_subset(value: object) -> None:
    with pytest.raises(cbor.CBORError):
        cbor.encode(value)


def test_encoder_refuses_excessive_nesting() -> None:
    nested: object = 0
    for _ in range(18):
        nested = [nested]
    with pytest.raises(cbor.CBORError):
        cbor.encode(nested)


@pytest.mark.parametrize("encoded", ["9a7fffffff", "ba7fffffff", "a2010101"])
def test_forged_container_lengths_are_rejected_before_allocation(encoded: str) -> None:
    with pytest.raises(cbor.CBORError):
        cbor.decode(bytes.fromhex(encoded))
