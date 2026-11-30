"""Every parser limit at its exact boundary (RFC-0031, mutation-testing gaps).

Mutation testing showed that moving several bounds by one, or deleting some
checks, left the suite green. These tests pin each limit from both sides and
each structural rule on its own, so a regression in any of them fails.
"""

from __future__ import annotations

import io
from typing import Any

import pytest

from cryptography_suite import ErrorCode
from cryptography_suite._internal import cbor
from cryptography_suite._internal import limits as hard
from cryptography_suite.envelope import codec
from cryptography_suite.errors import EnvelopeError
from cryptography_suite.protector import inspect_envelope

LIMITS = codec.ParseLimits(
    max_header_bytes=hard.MAX_HEADER_BYTES,
    max_recipients=32,
    max_recipient_entry_bytes=hard.MAX_RECIPIENT_ENTRY_BYTES,
    max_chunk_size=hard.MAX_CHUNK_SIZE,
    max_plaintext_bytes=hard.MAX_ONE_SHOT_PLAINTEXT,
)


def _header(**changes: Any) -> dict[int, Any]:
    header: dict[int, Any] = {
        1: 1,
        2: bytes(32),
        3: 4,
        4: bytes(32),
        5: bytes(32),
        6: "cs4-policy",
        7: [],
        9: 0,
    }
    for label, value in changes.items():
        number = int(label.removeprefix("l"))
        if value is None:
            header.pop(number, None)
        else:
            header[number] = value
    return header


def _recipient(**changes: Any) -> dict[int, Any]:
    entry: dict[int, Any] = {
        1: "test.provider",
        2: "key",
        3: "1",
        4: "algorithm",
        5: b"wrapped",
    }
    for label, value in changes.items():
        entry[int(label.removeprefix("l"))] = value
    return entry


def _envelope(
    header: dict[int, Any] | bytes | None = None,
    recipients: dict[int, Any] | bytes | None = None,
    *,
    profile: int = codec.PROFILE_ONE_SHOT,
    records: bytes = b"",
    recipients_length: int | None = None,
) -> bytes:
    header_bytes = (
        header
        if isinstance(header, bytes)
        else cbor.encode(_header() if header is None else header)
    )
    section = (
        recipients
        if isinstance(recipients, bytes)
        else cbor.encode(
            {1: [_recipient()], 2: bytes(32)} if recipients is None else recipients
        )
    )
    preamble = codec.PREAMBLE.pack(
        codec.MAGIC,
        codec.MAJOR_VERSION,
        codec.MINOR_VERSION,
        profile,
        0,
        len(header_bytes),
        len(section) if recipients_length is None else recipients_length,
    )
    return preamble + header_bytes + section + records


def _parse(data: bytes, limits: codec.ParseLimits = LIMITS) -> codec.EnvelopePrefix:
    return codec.read_prefix(codec.ByteSource(data), limits)


def _code(data: bytes, limits: codec.ParseLimits = LIMITS) -> ErrorCode:
    with pytest.raises(EnvelopeError) as raised:
        _parse(data, limits)
    return raised.value.code


def _limits(**changes: int) -> codec.ParseLimits:
    values = {
        "max_header_bytes": LIMITS.max_header_bytes,
        "max_recipients": LIMITS.max_recipients,
        "max_recipient_entry_bytes": LIMITS.max_recipient_entry_bytes,
        "max_chunk_size": LIMITS.max_chunk_size,
        "max_plaintext_bytes": LIMITS.max_plaintext_bytes,
        **changes,
    }
    return codec.ParseLimits(**values)


def test_the_baseline_envelope_parses() -> None:
    prefix = _parse(_envelope())
    assert prefix.header.chunk_size == 4 and prefix.recipients[0].key_id == "key"


@pytest.mark.parametrize("label", [1, 2, 3, 4, 5, 6, 7])
def test_every_required_header_label_is_required(label: int) -> None:
    assert _code(_envelope(_header(**{f"l{label}": None}))) is ErrorCode.FORMAT_INVALID


def test_header_and_recipients_must_be_maps() -> None:
    assert _code(_envelope(cbor.encode([1, 2]))) is ErrorCode.FORMAT_INVALID
    assert _code(_envelope(recipients=cbor.encode([1]))) is ErrorCode.FORMAT_INVALID


def test_a_header_of_exactly_128_entries_is_accepted() -> None:
    header = _header()
    for label in range(100, 100 + hard.MAX_MAP_ENTRIES - len(header)):
        header[label] = 0
    assert len(header) == hard.MAX_MAP_ENTRIES
    _parse(_envelope(header))
    header[999] = 0
    assert _code(_envelope(header)) is ErrorCode.LIMIT_EXCEEDED


def test_the_header_length_limit_is_exact() -> None:
    data = _envelope()
    length = len(cbor.encode(_header()))
    _parse(data, _limits(max_header_bytes=length))
    assert _code(data, _limits(max_header_bytes=length - 1)) is ErrorCode.LIMIT_EXCEEDED


def test_the_recipients_length_limit_is_checked_before_reading() -> None:
    limits = _limits(max_recipients=1, max_recipient_entry_bytes=256)
    bound = limits.recipients_section_bound()
    # At the bound the claim is read (and found truncated); above it the
    # claim is refused before a byte is read.
    at_bound = _envelope(recipients_length=bound)
    assert _code(at_bound, limits) is ErrorCode.FORMAT_INVALID
    above = _envelope(recipients_length=bound + 1)
    assert _code(above, limits) is ErrorCode.LIMIT_EXCEEDED


def test_text_fields_at_their_limits() -> None:
    _parse(_envelope(_header(l6="p" * hard.MAX_POLICY_ID_LENGTH)))
    too_long = _envelope(_header(l6="p" * (hard.MAX_POLICY_ID_LENGTH + 1)))
    assert _code(too_long) is ErrorCode.FORMAT_INVALID
    section = {1: [_recipient(l2="k" * 2048)], 2: bytes(32)}
    _parse(_envelope(recipients=section))
    section = {1: [_recipient(l2="k" * 2049)], 2: bytes(32)}
    assert _code(_envelope(recipients=section)) is ErrorCode.FORMAT_INVALID
    # A space is ordinary text; C0 controls and DEL are not.
    _parse(_envelope(recipients={1: [_recipient(l2="key one")], 2: bytes(32)}))
    for control in ("\x1f", "\x7f", "\x00"):
        section = {1: [_recipient(l2=f"key{control}")], 2: bytes(32)}
        assert _code(_envelope(recipients=section)) is ErrorCode.FORMAT_INVALID


def test_chunk_sizes_at_their_limits() -> None:
    for size in (hard.MIN_CHUNK_SIZE, hard.MAX_CHUNK_SIZE):
        assert _parse(_envelope(_header(l3=size))).header.chunk_size == size
    for size in (hard.MIN_CHUNK_SIZE - 1, hard.MAX_CHUNK_SIZE + 1):
        assert _code(_envelope(_header(l3=size))) is ErrorCode.FORMAT_INVALID
    _parse(_envelope(_header(l3=64)), _limits(max_chunk_size=64))
    over = _envelope(_header(l3=65))
    assert _code(over, _limits(max_chunk_size=64)) is ErrorCode.LIMIT_EXCEEDED


def test_the_declared_plaintext_length_limit_is_exact() -> None:
    _parse(_envelope(_header(l9=1000)), _limits(max_plaintext_bytes=1000))
    over = _envelope(_header(l9=1001))
    assert _code(over, _limits(max_plaintext_bytes=1000)) is ErrorCode.LIMIT_EXCEEDED


def test_metadata_values_at_their_limits() -> None:
    def with_metadata(value: str) -> bytes:
        return _envelope(recipients={1: [_recipient(l6={"k": value})], 2: bytes(32)})

    assert _parse(with_metadata("v" * 1024)).recipients[0].metadata["k"] == "v" * 1024
    assert _code(with_metadata("v" * 1025)) is ErrorCode.FORMAT_INVALID
    assert _parse(with_metadata("a value")).recipients[0].metadata["k"] == "a value"
    assert _code(with_metadata("bad\x1f")) is ErrorCode.FORMAT_INVALID


def test_the_recipient_entry_limit_is_exact() -> None:
    size = len(cbor.encode(_recipient()))
    _parse(_envelope(), _limits(max_recipient_entry_bytes=size))
    tight = _limits(max_recipient_entry_bytes=size - 1)
    assert _code(_envelope(), tight) is ErrorCode.LIMIT_EXCEEDED


def test_an_envelope_with_no_records_has_no_layout() -> None:
    data = _envelope(profile=codec.PROFILE_STREAMING, header=_header(l9=None))
    prefix = _parse(data)
    with pytest.raises(EnvelopeError) as raised:
        codec.record_layout(prefix, len(data))
    assert raised.value.code is ErrorCode.FORMAT_INVALID


def test_the_record_count_limit_is_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    data = _envelope(profile=codec.PROFILE_STREAMING, header=_header(l9=None))
    prefix = _parse(data)
    stride = codec.RECORD_HEADER.size + prefix.header.chunk_size + 16
    monkeypatch.setattr(hard, "MAX_CHUNK_COUNT", 3)
    layout = codec.record_layout(prefix, prefix.prefix_length + 3 * stride)
    assert layout.final_index == 2
    with pytest.raises(EnvelopeError) as raised:
        codec.record_layout(prefix, prefix.prefix_length + 4 * stride)
    assert raised.value.code is ErrorCode.LIMIT_EXCEEDED


def test_streams_must_return_bytes() -> None:
    with pytest.raises(TypeError):
        codec.StreamSource(io.StringIO("text")).read_exact(1)  # type: ignore[arg-type]


class _Fuse(io.BytesIO):
    """A stream that fails if read past ``limit`` bytes."""

    def __init__(self, data: bytes, limit: int) -> None:
        super().__init__(data)
        self._limit = limit

    def read(self, size: int | None = -1, /) -> bytes:
        if self.tell() >= self._limit:
            raise OSError("read past the point where the reader should stop")
        return super().read(size)


def test_records_beyond_the_declared_length_stop_the_reader_at_once() -> None:
    record = codec.encode_record(False, bytes(4 + 16))
    data = _envelope(
        _header(l9=5),
        records=record + record + codec.encode_record(True, bytes(2 + 16)),
    )
    prefix_length = _parse(data).prefix_length
    # The second record header (4 + 4 > 5 bytes) is the last byte to read.
    fuse = prefix_length + len(record) + codec.RECORD_HEADER.size
    with pytest.raises(EnvelopeError) as raised:
        inspect_envelope(_Fuse(data, fuse))
    assert raised.value.code is ErrorCode.FORMAT_INVALID


def test_more_header_and_recipient_limits_are_exact() -> None:
    # created_at: up to 9999-12-31T23:59:59Z.
    _parse(_envelope(_header(l8=253_402_300_799)))
    late = _envelope(_header(l8=253_402_300_800))
    assert _code(late) is ErrorCode.FORMAT_INVALID
    # A one-shot length of exactly the hard ceiling parses.
    _parse(_envelope(_header(l9=hard.MAX_ONE_SHOT_PLAINTEXT)))
    # Exactly max_recipients recipients, and one more.
    for count, limit in ((2, 2), (32, 32)):
        section = {1: [_recipient(l2=f"k{i}") for i in range(count)], 2: bytes(32)}
        _parse(_envelope(recipients=section), _limits(max_recipients=limit))
        section = {1: [_recipient(l2=f"k{i}") for i in range(count + 1)], 2: bytes(32)}
        over = _code(_envelope(recipients=section), _limits(max_recipients=limit))
        assert over is ErrorCode.LIMIT_EXCEEDED
    # Exactly 32 metadata entries, and one more.
    metadata = {f"m{i}": "v" for i in range(32)}
    section = {1: [_recipient(l6=metadata)], 2: bytes(32)}
    assert len(_parse(_envelope(recipients=section)).recipients[0].metadata) == 32
    metadata["m32"] = "v"
    section = {1: [_recipient(l6=metadata)], 2: bytes(32)}
    assert _code(_envelope(recipients=section)) is ErrorCode.FORMAT_INVALID


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65_535, "19ffff"),
        (65_536, "1a00010000"),
        (2**32 - 1, "1affffffff"),
        (2**32, "1b0000000100000000"),
    ],
)
def test_internal_cbor_uses_the_shortest_width_at_every_boundary(
    value: int, encoded: str
) -> None:
    assert cbor.encode(value).hex() == encoded
    assert cbor.decode(bytes.fromhex(encoded)) == value


@pytest.mark.parametrize(
    "encoded", ["1817", "1900ff", "1a0000ffff", "1b00000000ffffffff"]
)
def test_internal_cbor_rejects_each_non_shortest_width(encoded: str) -> None:
    with pytest.raises(cbor.CBORError):
        cbor.decode(bytes.fromhex(encoded))


def test_internal_cbor_depth_and_item_limits_are_exact() -> None:
    value: object = 0
    for _ in range(16):
        value = [value]
    assert cbor.decode(cbor.encode(value), max_depth=16) == value
    with pytest.raises(cbor.CBORError):
        cbor.encode([value])
    items = cbor.encode(list(range(10)))  # eleven items: the array and ten
    assert cbor.decode(items, max_items=11) == list(range(10))
    with pytest.raises(cbor.CBORError):
        cbor.decode(items, max_items=10)
