"""Exhaustive tampering: every single-bit change to an envelope is refused.

The envelopes here use real HPKE recipients (a primary and an escrow key, so
the recipient section has two entries) and several records. Every bit of
every byte is flipped in turn (one bit per byte, rotating, in the default
run; all eight in the scheduled deep run) and the result is opened three
ways: one-shot
``open``, ``open_stream`` into a transactional sink, and ``open_range`` over
the whole plaintext. Each attempt must fail with a typed error, never return
data, never publish to the sink, and never echo the plaintext in a message.
Every truncation length and an extension are checked the same way.
"""

from __future__ import annotations

import io
from collections import Counter
from collections.abc import Callable, Iterator
from functools import partial

import pytest
from conftest import property_examples
from fake_provider import MemorySink

from cryptography_suite import (
    CryptographySuiteError,
    EncryptionContext,
    KeyRef,
    Policy,
    Protector,
)
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers.hpke import (
    HpkeKem,
    HpkeRecipientProvider,
    generate_private_key,
    post_quantum_available,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="tamper-matrix")
# Three 8-byte records; distinctive so a leak into a message is detectable.
SECRET = b"TOPSECRET-payload-xyz!"
CHUNK = 8

KEMS = [
    HpkeKem.X25519,
    pytest.param(
        HpkeKem.MLKEM768_X25519,
        marks=pytest.mark.skipif(
            not post_quantum_available(), reason="backend has no ML-KEM"
        ),
    ),
]


def _protector(kem: HpkeKem) -> Protector:
    provider = HpkeRecipientProvider()
    primary = provider.add_identity("primary", generate_private_key(kem))
    escrow = provider.add_identity("escrow", generate_private_key(HpkeKem.P384))
    return Protector(
        provider=provider,
        policy=Policy(chunk_size=CHUNK, max_chunk_size=1024),
        primary_key=primary,
        additional_keys=[KeyRef(escrow.provider_id, escrow.key_id)],
    )


ALL_BITS = property_examples(1) > 1


def _bit_flips(data: bytes, *, all_bits: bool = ALL_BITS) -> Iterator[bytes]:
    for position in range(len(data)):
        for bit in range(8) if all_bits else (position % 8,):
            altered = bytearray(data)
            altered[position] ^= 1 << bit
            yield bytes(altered)


def _refuses(attempt: Callable[[], object], codes: Counter[str]) -> None:
    try:
        result = attempt()
    except CryptographySuiteError as error:
        assert SECRET not in str(error).encode()
        assert b"payload" not in repr(error).encode()
        codes[error.code.value] += 1
        return
    raise AssertionError(f"tampered envelope was accepted: {result!r}")


def _open_stream(protector: Protector, data: bytes) -> Callable[[], object]:
    def attempt() -> object:
        sink = MemorySink()
        try:
            return protector.open_stream(io.BytesIO(data), sink, context=CONTEXT)
        finally:
            # Nothing may be published from a refused stream.
            assert sink.committed is None

    return attempt


def _readers(protector: Protector, data: bytes) -> list[Callable[[], object]]:
    """The three readers: one-shot, streaming, and a whole-object range."""
    return [
        partial(protector.open, data, context=CONTEXT),
        _open_stream(protector, data),
        partial(
            protector.open_range, data, offset=0, length=len(SECRET), context=CONTEXT
        ),
    ]


@pytest.mark.parametrize("kem", KEMS)
def test_every_bit_flip_is_refused_by_every_reader(kem: HpkeKem) -> None:
    protector = _protector(kem)
    envelope = protector.seal(SECRET, context=CONTEXT).data
    assert protector.inspect(envelope).chunk_count == 3
    assert len(protector.inspect(envelope).recipients) == 2

    codes: Counter[str] = Counter()
    flips = 0
    for tampered in _bit_flips(envelope):
        flips += 1
        for reader in _readers(protector, tampered):
            _refuses(reader, codes)
    assert flips == len(envelope) * (8 if ALL_BITS else 1)
    assert sum(codes.values()) == flips * 3
    # Failures are reported through the small, stable taxonomy only.
    assert set(codes) <= {
        "AUTHENTICATION_FAILED",
        "FORMAT_INVALID",
        "FORMAT_UNSUPPORTED",
        "LIMIT_EXCEEDED",
    }, codes
    assert codes["AUTHENTICATION_FAILED"] > 0


@pytest.mark.parametrize("kem", KEMS)
def test_every_truncation_and_an_extension_are_refused(kem: HpkeKem) -> None:
    protector = _protector(kem)
    envelope = protector.seal(SECRET, context=CONTEXT).data
    codes: Counter[str] = Counter()
    candidates = [envelope[:length] for length in range(len(envelope))]
    candidates += [envelope + b"\x00", envelope + envelope[-21:]]
    for candidate in candidates:
        for reader in _readers(protector, candidate):
            _refuses(reader, codes)
    assert sum(codes.values()) == len(candidates) * 3


def test_inspection_of_tampered_bytes_raises_only_typed_errors() -> None:
    """``inspect_envelope`` authenticates nothing, but it never crashes."""
    protector = _protector(HpkeKem.X25519)
    envelope = protector.seal(SECRET, context=CONTEXT).data
    outcomes: Counter[str] = Counter()
    for tampered in _bit_flips(envelope, all_bits=True):
        try:
            metadata = inspect_envelope(tampered)
        except CryptographySuiteError as error:
            outcomes[error.code.value] += 1
        else:
            outcomes["parsed"] += 1
            assert metadata.ciphertext_size == len(tampered)
    # Flips inside ciphertext bodies still parse; structural flips do not.
    assert outcomes["parsed"] > 0
    assert sum(outcomes.values()) == len(envelope) * 8
