"""Every structural rule of the envelope codec rejects malformed input."""

from __future__ import annotations

import io
import struct
from typing import Any

import pytest

from cryptography_suite import EnvelopeError, ErrorCode
from cryptography_suite._internal import cbor
from cryptography_suite.envelope import codec
from cryptography_suite.errors import OperationalError

LIMITS = codec.ParseLimits(
    max_header_bytes=64 * 1024,
    max_recipients=4,
    max_recipient_entry_bytes=16 * 1024,
    max_chunk_size=1024 * 1024,
    max_plaintext_bytes=16 * 1024 * 1024,
)


def _header(**changes: Any) -> dict[Any, Any]:
    header: dict[Any, Any] = {
        1: 1,
        2: b"m" * 32,
        3: 16,
        4: b"k" * 32,
        5: b"c" * 32,
        6: "cs-policy-v1:test",
        7: [],
        9: 0,
    }
    for key, value in changes.items():
        label: Any = int(key[1:]) if key.startswith("L") else key
        if value is _DROP:
            header.pop(label, None)
        else:
            header[label] = value
    return header


_DROP = object()


def _recipient(**changes: Any) -> dict[int, Any]:
    entry: dict[int, Any] = {
        1: "test.static",
        2: "key",
        3: "1",
        4: "alg",
        5: b"wrapped",
    }
    for key, value in changes.items():
        entry[int(key[1:])] = value
    return entry


def _envelope(
    header: Any = None,
    recipients: Any = None,
    *,
    profile: int = codec.PROFILE_ONE_SHOT,
) -> bytes:
    header_bytes = (
        header
        if isinstance(header, bytes)
        else cbor.encode(_header() if header is None else header)
    )
    if isinstance(recipients, bytes):
        section = recipients
    else:
        section = cbor.encode(
            recipients if recipients is not None else {1: [_recipient()], 2: b"x" * 32}
        )
    preamble = struct.pack(
        ">4sBBBBII",
        codec.MAGIC,
        codec.MAJOR_VERSION,
        0,
        profile,
        0,
        len(header_bytes),
        len(section),
    )
    return preamble + header_bytes + section


def _parse(data: bytes, limits: codec.ParseLimits = LIMITS) -> codec.EnvelopePrefix:
    return codec.read_prefix(codec.ByteSource(data), limits)


def test_valid_baseline_parses() -> None:
    prefix = _parse(_envelope())
    assert prefix.header.plaintext_length == 0
    assert prefix.recipients[0].to_cbor_map()[1] == "test.static"


many_labels = {label: 0 for label in range(10, 140)}


@pytest.mark.parametrize(
    ("header", "code"),
    [
        (b"", ErrorCode.FORMAT_INVALID),
        (cbor.encode([1, 2]), ErrorCode.FORMAT_INVALID),
        (cbor.encode({**_header(), **many_labels}), ErrorCode.LIMIT_EXCEEDED),
        (_header(L1="one"), ErrorCode.FORMAT_INVALID),
        (_header(L2=b"m" * 31), ErrorCode.FORMAT_INVALID),
        (_header(L6=""), ErrorCode.FORMAT_INVALID),
        (_header(L6="bad\x01id"), ErrorCode.FORMAT_INVALID),
        ({**_header(), "text-key": 1}, ErrorCode.FORMAT_INVALID),
        (_header(L7=5), ErrorCode.FORMAT_INVALID),
        ({**_header(L7=[11, 10]), 10: 0, 11: 0}, ErrorCode.FORMAT_INVALID),
        (_header(L7=[1]), ErrorCode.FORMAT_INVALID),
        (_header(L7=[10]), ErrorCode.FORMAT_INVALID),
        ({**_header(L7=[10]), 10: 0}, ErrorCode.CRITICAL_FIELD_UNSUPPORTED),
        (_header(L1=2), ErrorCode.FORMAT_UNSUPPORTED),
        (_header(L3=0), ErrorCode.FORMAT_INVALID),
        (_header(L3=2 * 1024 * 1024), ErrorCode.LIMIT_EXCEEDED),
        (_header(L8=253_402_300_800), ErrorCode.FORMAT_INVALID),
        (_header(L9=_DROP), ErrorCode.FORMAT_INVALID),
        (_header(L9=64 * 1024 * 1024 + 1), ErrorCode.FORMAT_INVALID),
        (_header(L9=17 * 1024 * 1024), ErrorCode.LIMIT_EXCEEDED),
        (_header(L4=_DROP), ErrorCode.FORMAT_INVALID),
    ],
)
def test_header_rejections(header: Any, code: ErrorCode) -> None:
    with pytest.raises(EnvelopeError) as captured:
        _parse(_envelope(header))
    assert captured.value.code is code


def test_streaming_profile_forbids_a_declared_length() -> None:
    with pytest.raises(EnvelopeError) as captured:
        _parse(_envelope(_header(), profile=codec.PROFILE_STREAMING))
    assert captured.value.code is ErrorCode.FORMAT_INVALID
    prefix = _parse(_envelope(_header(L9=_DROP, L8=7), profile=codec.PROFILE_STREAMING))
    assert prefix.header.plaintext_length is None
    assert prefix.header.created_at == 7


@pytest.mark.parametrize(
    ("recipients", "code"),
    [
        (b"", ErrorCode.FORMAT_INVALID),
        ({1: [_recipient()]}, ErrorCode.FORMAT_INVALID),
        ({1: [], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: "entries", 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient()] * 5, 2: b"x" * 32}, ErrorCode.LIMIT_EXCEEDED),
        ({1: ["entry"], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [{1: "test.static"}], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [{**_recipient(), 9: 1}], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient(L1="Bad Provider")], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient(L5=b"")], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient(L5="text")], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient(L6={})], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient(L6="meta")], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        (
            {1: [_recipient(L6={str(i): "v" for i in range(33)})], 2: b"x" * 32},
            ErrorCode.FORMAT_INVALID,
        ),
        ({1: [_recipient(L6={"k": 1})], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        (
            {1: [_recipient(L6={"k": "v" * 1025})], 2: b"x" * 32},
            ErrorCode.FORMAT_INVALID,
        ),
        ({1: [_recipient(L6={"k": "a\nb"})], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient(L6={"": "v"})], 2: b"x" * 32}, ErrorCode.FORMAT_INVALID),
        ({1: [_recipient()], 2: b"x" * 31}, ErrorCode.FORMAT_INVALID),
    ],
)
def test_recipient_rejections(recipients: Any, code: ErrorCode) -> None:
    with pytest.raises(EnvelopeError) as captured:
        _parse(_envelope(recipients=recipients))
    assert captured.value.code is code


def test_recipient_metadata_round_trips() -> None:
    entry = _recipient(L6={"region": "eu-west-1", "empty": ""})
    prefix = _parse(_envelope(recipients={1: [entry], 2: b"x" * 32}))
    recipient = prefix.recipients[0]
    assert dict(recipient.metadata) == {"region": "eu-west-1", "empty": ""}
    assert recipient.to_cbor_map()[6] == {"region": "eu-west-1", "empty": ""}
    assert recipient.to_wrapped_key().metadata == {"region": "eu-west-1", "empty": ""}


def test_recipient_entry_size_is_bounded_by_policy() -> None:
    tight = codec.ParseLimits(
        max_header_bytes=64 * 1024,
        max_recipients=4,
        max_recipient_entry_bytes=64,
        max_chunk_size=1024,
        max_plaintext_bytes=1024,
    )
    entry = _recipient(L5=b"w" * 80)
    with pytest.raises(EnvelopeError) as captured:
        _parse(_envelope(recipients={1: [entry], 2: b"x" * 32}), tight)
    assert captured.value.code is ErrorCode.LIMIT_EXCEEDED


@pytest.mark.parametrize(
    ("record", "code"),
    [
        (struct.pack(">BI", 2, 16), ErrorCode.FORMAT_INVALID),
        (struct.pack(">BI", 1, 15), ErrorCode.FORMAT_INVALID),
        (struct.pack(">BI", 0, 16 + 15), ErrorCode.FORMAT_INVALID),
        (struct.pack(">BI", 1, 16 + 17), ErrorCode.FORMAT_INVALID),
    ],
)
def test_record_framing_rejections(record: bytes, code: ErrorCode) -> None:
    record_type, length = codec.RECORD_HEADER.unpack(record)
    with pytest.raises(EnvelopeError) as captured:
        codec.validate_record_header(record_type, length, 16)
    assert captured.value.code is code


def test_a_truncated_record_header_is_invalid() -> None:
    with pytest.raises(EnvelopeError) as captured:
        codec.ByteSource(b"\x01").read_exact(codec.RECORD_HEADER.size)
    assert captured.value.code is ErrorCode.FORMAT_INVALID


def test_byte_source_refuses_to_skip_past_the_end() -> None:
    source = codec.ByteSource(b"abc")
    source.skip(3)
    assert source.at_end()
    with pytest.raises(EnvelopeError):
        source.skip(1)


class _Stream:
    def __init__(self, result: Any) -> None:
        self._result = result

    def read(self, size: int = -1) -> Any:
        if isinstance(self._result, BaseException):
            raise self._result
        return self._result


@pytest.mark.parametrize(
    ("stream", "error"),
    [
        (_Stream(OSError(5, "I/O error")), OperationalError),
        (_Stream("text"), TypeError),
        (_Stream(b"far too many bytes"), OperationalError),
        (_Stream(None), OperationalError),
    ],
)
def test_stream_source_rejects_misbehaving_streams(
    stream: Any,
    error: type[Exception],
) -> None:
    with pytest.raises(error):
        codec.StreamSource(stream).read_exact(4)


def test_stream_source_accepts_short_reads() -> None:
    class Trickle(io.RawIOBase):
        def __init__(self) -> None:
            self._data = bytearray(b"abcdef")

        def readable(self) -> bool:
            return True

        def read(self, size: int = -1) -> bytes:
            chunk, self._data = bytes(self._data[:1]), self._data[1:]
            return chunk

    source = codec.StreamSource(Trickle())  # type: ignore[arg-type]
    assert source.read_exact(4) == b"abcd"
    assert source.offset == 4
    assert not source.at_end()
