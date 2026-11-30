"""Every Protector limit admits its exact value and refuses one more.

Mutation testing (RFC-0031) moved each bound by one and found these
boundaries untested; each test pins one from both sides.
"""

from __future__ import annotations

import io

import pytest
from fake_provider import FakeKeyProvider, MemorySink

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    EnvelopeError,
    ErrorCode,
    KeyRef,
    Policy,
    PolicyError,
    Protector,
)
from cryptography_suite._internal import cbor
from cryptography_suite.context import canonical_context_bytes
from cryptography_suite.envelope import codec

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="limits")


def _protector(
    policy: Policy, *, extra_keys: tuple[str, ...] = ()
) -> tuple[Protector, KeyRef]:
    kms = FakeKeyProvider("test.kms")
    key = kms.add_key("k")
    extra = [kms.add_key(name) for name in extra_keys]
    return (
        Protector(provider=kms, policy=policy, primary_key=key, additional_keys=extra),
        key,
    )


def _limit_code(error: pytest.ExceptionInfo[EnvelopeError]) -> ErrorCode:
    return error.value.code


def _sealed_stream(protector: Protector, size: int) -> bytes:
    sink = MemorySink()
    protector.seal_stream(io.BytesIO(bytes(size)), sink, context=CONTEXT)
    assert sink.committed is not None
    return sink.committed


def test_plaintext_and_range_lengths() -> None:
    protector, _ = _protector(Policy(max_plaintext_bytes=100, chunk_size=16))
    sealed = protector.seal(bytes(100), context=CONTEXT)
    assert protector.open(sealed, context=CONTEXT) == bytes(100)
    assert protector.open_range(sealed, offset=0, length=100, context=CONTEXT) == (
        bytes(100)
    )
    with pytest.raises(EnvelopeError) as over:
        protector.seal(bytes(101), context=CONTEXT)
    assert _limit_code(over) is ErrorCode.LIMIT_EXCEEDED
    with pytest.raises(EnvelopeError) as over:
        protector.open_range(sealed, offset=0, length=101, context=CONTEXT)
    assert _limit_code(over) is ErrorCode.LIMIT_EXCEEDED


def test_stream_lengths() -> None:
    protector, _ = _protector(Policy(max_stream_bytes=100, chunk_size=16))
    sealed = _sealed_stream(protector, 100)
    assert protector.open_range(sealed, offset=90, length=10, context=CONTEXT) == (
        bytes(10)
    )
    with pytest.raises(EnvelopeError) as over:
        _sealed_stream(protector, 101)
    assert _limit_code(over) is ErrorCode.LIMIT_EXCEEDED


def test_context_size() -> None:
    size = len(canonical_context_bytes(CONTEXT))
    exact, _ = _protector(Policy(max_context_bytes=size))
    exact.seal(b"x", context=CONTEXT)
    tight, _ = _protector(Policy(max_context_bytes=size - 1))
    with pytest.raises(EnvelopeError) as over:
        tight.seal(b"x", context=CONTEXT)
    assert _limit_code(over) is ErrorCode.LIMIT_EXCEEDED


def test_recipient_count_and_entry_size() -> None:
    _protector(Policy(max_recipients=2), extra_keys=("e1",))
    with pytest.raises(PolicyError):
        _protector(Policy(max_recipients=2), extra_keys=("e1", "e2"))

    probe, _ = _protector(Policy())
    sealed = probe.seal(b"x", context=CONTEXT).data
    prefix = codec.read_prefix(
        codec.ByteSource(sealed),
        codec.ParseLimits(1 << 20, 32, 64 * 1024, 4 * 1024 * 1024, 1 << 26),
    )
    size = len(cbor.encode(prefix.recipients[0].to_cbor_map()))
    exact, _ = _protector(Policy(max_recipient_entry_bytes=size))
    exact.seal(b"x", context=CONTEXT)
    tight, _ = _protector(Policy(max_recipient_entry_bytes=size - 1))
    with pytest.raises(EnvelopeError) as over:
        tight.seal(b"x", context=CONTEXT)
    assert _limit_code(over) is ErrorCode.LIMIT_EXCEEDED


def test_two_hundred_fifty_six_decryption_keys() -> None:
    kms = FakeKeyProvider("test.kms")
    key = kms.add_key("k")
    keys = [KeyRef(kms.provider_id, f"d{index}") for index in range(256)]
    Protector(provider=kms, policy=Policy(), primary_key=key, decryption_keys=keys)


def test_a_range_at_or_past_the_end_authenticates_the_end() -> None:
    protector, _ = _protector(Policy(chunk_size=4))
    sealed = _sealed_stream(protector, 8)
    assert protector.open_range(sealed, offset=8, length=10, context=CONTEXT) == b""
    # Cut after the first record: that record was sealed as non-final, so
    # reporting "no bytes at offset 4" would hide the truncation.
    prefix_length = codec.read_prefix(
        codec.ByteSource(sealed),
        codec.ParseLimits(1 << 20, 32, 64 * 1024, 4 * 1024 * 1024, 1 << 26),
    ).prefix_length
    truncated = sealed[: prefix_length + codec.RECORD_HEADER.size + 4 + 16]
    with pytest.raises(EnvelopeError) as cut:
        protector.open_range(truncated, offset=4, length=10, context=CONTEXT)
    assert cut.value.code is ErrorCode.FORMAT_INVALID  # its header says non-final
    relabelled = bytearray(truncated)
    relabelled[prefix_length] = codec.RECORD_FINAL
    with pytest.raises(AuthenticationError):  # its tag says non-final
        protector.open_range(bytes(relabelled), offset=4, length=10, context=CONTEXT)
    # An empty range reveals nothing and reads nothing, even past the end.
    assert protector.open_range(truncated, offset=4, length=0, context=CONTEXT) == b""
