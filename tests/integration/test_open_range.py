"""Authenticated random access: Protector.open_range."""

from __future__ import annotations

import io
from typing import Any

import pytest
from conftest import property_examples
from fake_provider import FakeKeyProvider, MemorySink
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cryptography_suite import (
    AuthenticationError,
    ContextMismatchError,
    EncryptionContext,
    Envelope,
    EnvelopeError,
    ErrorCode,
    Policy,
    Protector,
)
from cryptography_suite.errors import OperationalError

CHUNK = 16
STRIDE = 5 + CHUNK + 16
CONTEXT = EncryptionContext({"bucket": "media"}, purpose="video")
PROVIDER = FakeKeyProvider()
KEY = PROVIDER.add_key("media")
PROTECTOR = Protector(
    provider=PROVIDER,
    policy=Policy(chunk_size=CHUNK, max_chunk_size=1024),
    primary_key=KEY,
)


def _streamed(plaintext: bytes) -> bytes:
    sink = MemorySink()
    PROTECTOR.seal_stream(io.BytesIO(plaintext), sink, context=CONTEXT)
    assert sink.committed is not None
    return sink.committed


def _sealed(plaintext: bytes, streaming: bool) -> bytes:
    if streaming:
        return _streamed(plaintext)
    return PROTECTOR.seal(plaintext, context=CONTEXT).data


def _read(source: object, offset: int, length: int) -> bytes:
    return PROTECTOR.open_range(
        source,  # type: ignore[arg-type]
        offset=offset,
        length=length,
        context=CONTEXT,
    )


@settings(
    max_examples=property_examples(60),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    plaintext=st.binary(max_size=5 * CHUNK + 3),
    offset=st.integers(min_value=0, max_value=6 * CHUNK),
    length=st.integers(min_value=0, max_value=6 * CHUNK),
    streaming=st.booleans(),
    as_stream=st.booleans(),
)
def test_every_range_matches_slicing(
    plaintext: bytes, offset: int, length: int, streaming: bool, as_stream: bool
) -> None:
    envelope = _sealed(plaintext, streaming)
    source: object = io.BytesIO(envelope) if as_stream else envelope
    assert _read(source, offset, length) == plaintext[offset : offset + length]


def test_sources_of_every_supported_type() -> None:
    plaintext = bytes(range(100))
    envelope = PROTECTOR.seal(plaintext, context=CONTEXT)
    for source in (envelope, envelope.data, bytearray(envelope.data)):
        assert _read(source, 30, 20) == plaintext[30:50]
    assert _read(memoryview(envelope.data), 0, 5) == plaintext[:5]


def test_only_the_covering_records_are_authenticated() -> None:
    plaintext = bytes(range(80))
    envelope = bytearray(_streamed(plaintext))
    prefix_length = len(envelope) - (4 * STRIDE + 5 + 16 + 16)
    # Corrupt record 0's ciphertext.
    envelope[prefix_length + 5] ^= 1
    assert _read(bytes(envelope), 20, 30) == plaintext[20:50]
    with pytest.raises(AuthenticationError):
        _read(bytes(envelope), 10, 10)


def test_ranges_past_the_end_authenticate_the_end() -> None:
    plaintext = bytes(range(40))
    envelope = bytearray(_streamed(plaintext))
    assert _read(bytes(envelope), 35, 100) == plaintext[35:]
    assert _read(bytes(envelope), 400, 10) == b""
    assert _read(bytes(envelope), 400, 0) == b""
    envelope[-1] ^= 1
    with pytest.raises(AuthenticationError):
        _read(bytes(envelope), 400, 10)
    with pytest.raises(AuthenticationError):
        _read(bytes(envelope), 35, 100)
    assert _read(bytes(envelope), 0, 16) == plaintext[:16]


def test_truncation_and_extension_are_detected_at_the_end() -> None:
    plaintext = bytes(range(48))
    envelope = _streamed(plaintext)
    # Dropping the (full-size) final record leaves a non-final record where
    # the layout needs the final one.
    assert len(plaintext) % CHUNK == 0
    dropped = envelope[: len(envelope) - STRIDE]
    with pytest.raises(EnvelopeError) as captured:
        _read(dropped, 40, 100)
    assert captured.value.code is ErrorCode.FORMAT_INVALID
    for damaged in (
        envelope[:-3],
        envelope + b"\x00" * 5,
        envelope + b"\x01\x00\x00\x00\x10" + bytes(16),
    ):
        with pytest.raises((EnvelopeError, AuthenticationError)):
            _read(damaged, 0, 100)


def test_impossible_layouts_are_rejected() -> None:
    plaintext = bytes(range(32))
    one_shot = PROTECTOR.seal(plaintext, context=CONTEXT).data
    streaming = _streamed(plaintext)
    prefix_length = len(one_shot) - (STRIDE + 5 + CHUNK + 16)
    cases = (
        # Only the prefix remains.
        one_shot[:prefix_length],
        # A one-shot envelope whose size disagrees with its declared length.
        one_shot + bytes(STRIDE),
        # An empty final record after full ones.
        streaming + bytes(21),
    )
    for envelope in cases:
        with pytest.raises(EnvelopeError) as captured:
            _read(envelope, 0, 4)
        assert captured.value.code is ErrorCode.FORMAT_INVALID


class _LyingStream(io.BytesIO):
    """A seekable stream that reports a different size than it holds."""

    def __init__(self, data: bytes, extra: int) -> None:
        super().__init__(data)
        self.extra = extra

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        position = super().seek(offset, whence)
        return position + self.extra if whence == io.SEEK_END else position


def test_streams_that_misreport_their_size_fail_closed() -> None:
    envelope = _streamed(bytes(range(64)))
    with pytest.raises(EnvelopeError) as missing:
        _read(_LyingStream(envelope, STRIDE), 60, 10)
    assert missing.value.code is ErrorCode.FORMAT_INVALID
    with pytest.raises(EnvelopeError) as huge:
        _read(_LyingStream(envelope, (1 << 32) * STRIDE), 0, 1)
    assert huge.value.code is ErrorCode.LIMIT_EXCEEDED


class _BrokenStream(io.BytesIO):
    def __init__(self, data: bytes, fail_after: int) -> None:
        super().__init__(data)
        self.remaining = fail_after

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if self.remaining == 0:
            raise OSError("device lost: /secret/path")
        self.remaining -= 1
        return super().seek(offset, whence)


@pytest.mark.parametrize("fail_after", [0, 1, 2])
def test_seek_failures_are_operational_errors(fail_after: int) -> None:
    envelope = _streamed(bytes(range(64)))
    with pytest.raises(OperationalError) as captured:
        _read(_BrokenStream(envelope, fail_after), 20, 10)
    assert captured.value.code is ErrorCode.IO_FAILED


def test_policy_and_context_are_enforced() -> None:
    envelope = _streamed(bytes(range(64)))
    with pytest.raises(ContextMismatchError):
        PROTECTOR.open_range(
            envelope,
            offset=0,
            length=4,
            context=EncryptionContext({"bucket": "other"}, purpose="video"),
        )
    small = Protector(
        provider=PROVIDER,
        policy=Policy(chunk_size=CHUNK, max_chunk_size=1024, max_stream_bytes=32),
        primary_key=KEY,
    )
    with pytest.raises(EnvelopeError) as too_large:
        small.open_range(envelope, offset=0, length=4, context=CONTEXT)
    assert too_large.value.code is ErrorCode.LIMIT_EXCEEDED
    tiny = Protector(
        provider=PROVIDER,
        policy=Policy(chunk_size=CHUNK, max_chunk_size=1024, max_plaintext_bytes=8),
        primary_key=KEY,
    )
    with pytest.raises(EnvelopeError) as too_long:
        tiny.open_range(envelope, offset=0, length=9, context=CONTEXT)
    assert too_long.value.code is ErrorCode.LIMIT_EXCEEDED


class _Unseekable(io.BytesIO):
    def seekable(self) -> bool:
        return False


@pytest.mark.parametrize(
    ("source", "offset", "length", "error"),
    [
        (b"", True, 1, TypeError),
        (b"", 0, "1", TypeError),
        (b"", -1, 1, ValueError),
        (b"", 0, -1, ValueError),
        (object(), 0, 1, TypeError),
        (_Unseekable(b""), 0, 1, TypeError),
        (Envelope, 0, 1, TypeError),
    ],
)
def test_arguments_are_validated(
    source: Any, offset: Any, length: Any, error: type[Exception]
) -> None:
    with pytest.raises(error):
        _read(source, offset, length)


class _StaleSize(io.BytesIO):
    """An object whose reported size (seek to end) is older than its data."""

    def __init__(self, data: bytes, size: int) -> None:
        super().__init__(data)
        self._size = size

    def seek(self, position: int, whence: int = io.SEEK_SET) -> int:
        result = super().seek(position, whence)
        return self._size if whence == io.SEEK_END else result


@pytest.mark.parametrize("streaming", [False, True])
def test_a_size_with_no_room_for_a_record_is_refused(streaming: bool) -> None:
    """RFC-0035 CORE-4: no negative layout, and no key used for it."""
    from cryptography_suite.envelope import codec

    envelope = _sealed(b"x" * 100, streaming)
    prefix = codec.read_prefix(
        codec.ByteSource(envelope),
        codec.ParseLimits(1 << 16, 4, 1 << 14, 1 << 20, 1 << 24),
    )
    for size in (0, prefix.prefix_length - 1, prefix.prefix_length + 20):
        with pytest.raises(EnvelopeError) as raised:
            codec.record_layout(prefix, size)
        assert raised.value.code is ErrorCode.FORMAT_INVALID
        before = PROVIDER.calls.count("unwrap_data_key")
        with pytest.raises(EnvelopeError):
            _read(_StaleSize(envelope, size), 0, 10)
        assert PROVIDER.calls.count("unwrap_data_key") == before
