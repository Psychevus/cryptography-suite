"""Provider-free inspection and bounded-memory streaming rewrap."""

from __future__ import annotations

import io

import pytest
from fake_provider import FakeKeyProvider, MemorySink

from cryptography_suite import (
    EncryptionContext,
    Envelope,
    EnvelopeError,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.envelope import AuthenticationStatus
from cryptography_suite.errors import OperationalError
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers import retry as retry_module

CONTEXT = EncryptionContext({"archive": "2026"}, purpose="backup")
PLAINTEXT = bytes(range(256)) * 3


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


def _setup(**policy: object) -> tuple[Protector, FakeKeyProvider, KeyRef, bytes]:
    provider = FakeKeyProvider()
    key = provider.add_key("backup")
    protector = Protector(
        provider=provider,
        policy=Policy(chunk_size=64, max_chunk_size=1024, **policy),  # type: ignore[arg-type]
        primary_key=KeyRef(provider.provider_id, "backup"),
    )
    sink = MemorySink()
    protector.seal_stream(io.BytesIO(PLAINTEXT), sink, context=CONTEXT)
    assert sink.committed is not None
    return protector, provider, key, sink.committed


def test_inspection_needs_no_provider_and_reads_streams() -> None:
    protector, _, key, envelope = _setup()
    expected = protector.inspect(envelope)
    for source in (envelope, Envelope(envelope), io.BytesIO(envelope)):
        metadata = inspect_envelope(source)
        assert metadata == expected
        assert metadata.recipients == (key,)
        assert metadata.authentication_status is AuthenticationStatus.NOT_VERIFIED
    with pytest.raises(EnvelopeError) as too_large:
        inspect_envelope(envelope, policy=Policy(max_stream_bytes=100))
    assert too_large.value.code is ErrorCode.LIMIT_EXCEEDED
    with pytest.raises(TypeError):
        inspect_envelope(envelope, policy="enterprise")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        inspect_envelope(object())  # type: ignore[arg-type]
    with pytest.raises(EnvelopeError) as trailing:
        inspect_envelope(io.BytesIO(envelope + b"\x00"))
    assert trailing.value.code is ErrorCode.TRAILING_DATA


def test_streaming_rewrap_rotates_without_touching_records() -> None:
    protector, provider, _, envelope = _setup()
    rotated = provider.add_key("backup", "2")
    sink = MemorySink(max_write_size=50)
    metadata = protector.rewrap_stream(
        io.BytesIO(envelope), sink, destination_key=rotated
    )
    assert sink.committed is not None
    assert metadata.recipients == (rotated,)
    assert metadata.authentication_status is (
        AuthenticationStatus.PRESERVED_NOT_REVERIFIED
    )
    assert metadata.ciphertext_size == len(sink.committed)
    assert metadata.plaintext_size == len(PLAINTEXT)
    in_memory = protector.rewrap(envelope, destination_key=rotated)
    assert inspect_envelope(sink.committed) == inspect_envelope(in_memory)
    assert sink.committed[-200:] == envelope[-200:]
    assert protector.open(sink.committed, context=CONTEXT) == PLAINTEXT

    unchanged = MemorySink()
    protector.rewrap_stream(
        io.BytesIO(sink.committed), unchanged, destination_key=rotated
    )
    assert unchanged.committed == sink.committed


@pytest.mark.parametrize(
    ("damage", "code"),
    [
        (lambda data: data[:-1], ErrorCode.FORMAT_INVALID),
        (lambda data: data + b"\x00", ErrorCode.TRAILING_DATA),
    ],
)
def test_streaming_rewrap_aborts_on_framing_errors(
    damage: object, code: ErrorCode
) -> None:
    protector, provider, _, envelope = _setup()
    rotated = provider.add_key("backup", "2")
    sink = MemorySink()
    with pytest.raises(EnvelopeError) as captured:
        protector.rewrap_stream(
            io.BytesIO(damage(envelope)),  # type: ignore[operator]
            sink,
            destination_key=rotated,
        )
    assert captured.value.code is code
    assert sink.aborted and sink.committed is None


def test_streaming_rewrap_honours_limits_and_cancellation() -> None:
    protector, provider, _, envelope = _setup()
    small = Protector(
        provider=provider,
        policy=Policy(chunk_size=64, max_chunk_size=1024, max_stream_bytes=100),
        primary_key=KeyRef(provider.provider_id, "backup"),
    )
    sink = MemorySink()
    with pytest.raises(EnvelopeError) as too_large:
        small.rewrap_stream(
            io.BytesIO(envelope), sink, destination_key=provider.add_key("backup", "2")
        )
    assert too_large.value.code is ErrorCode.LIMIT_EXCEEDED
    assert sink.aborted

    for calls_before_cancel in (0, 1, 13):
        remaining = [calls_before_cancel]

        def cancel(state: list[int] = remaining) -> bool:
            state[0] -= 1
            return state[0] < 0

        cancelled = MemorySink()
        with pytest.raises(OperationalError) as captured:
            protector.rewrap_stream(
                io.BytesIO(envelope),
                cancelled,
                destination_key=KeyRef(provider.provider_id, "backup", "2"),
                cancel=cancel,
            )
        assert captured.value.code is ErrorCode.CANCELLED
        assert cancelled.aborted


def test_streaming_rewrap_validates_its_arguments() -> None:
    protector, _, _, envelope = _setup()
    with pytest.raises(TypeError):
        protector.rewrap_stream(
            io.BytesIO(envelope),
            MemorySink(),
            destination_key="backup",  # type: ignore[arg-type]
        )
    with pytest.raises(ProviderError) as foreign:
        protector.rewrap_stream(
            io.BytesIO(envelope),
            MemorySink(),
            destination_key=KeyRef("test.other", "backup"),
        )
    assert foreign.value.code is ErrorCode.CAPABILITY_UNSUPPORTED


def test_stream_sources_skip_in_bounded_pieces() -> None:
    mib = 1024 * 1024
    provider = FakeKeyProvider()
    key = provider.add_key("big")
    policy = Policy(chunk_size=2 * mib, max_chunk_size=4 * mib)
    big = Protector(provider=provider, policy=policy, primary_key=key)
    sink = MemorySink(max_write_size=4 * mib)
    plaintext = b"\x5a" * (2 * mib + 7)
    big.seal_stream(io.BytesIO(plaintext), sink, context=CONTEXT)
    assert sink.committed is not None
    # Each 2 MiB record is skipped in 1 MiB pieces.
    metadata = inspect_envelope(io.BytesIO(sink.committed), policy=policy)
    assert metadata.plaintext_size == len(plaintext)
    assert metadata.chunk_count == 2
