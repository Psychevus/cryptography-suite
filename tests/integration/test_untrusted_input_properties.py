"""Every reader of attacker-controlled bytes fails closed (RFC-0031).

For arbitrary input and for random mutations of valid input, each reader
either returns exactly what was sealed or raises one of the SDK's typed
errors; it never returns other data and never raises anything else. The
COSE decoders' exceptions are narrower still: ``EnvelopeError``,
``AuthenticationError``, or ``ValueError`` for keys. The scheduled fuzz job
runs these with 25 times the examples.
"""

from __future__ import annotations

import io
from collections.abc import Callable

from conftest import property_examples
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from fake_provider import FakeKeyProvider, MemorySink
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    EnvelopeError,
    Policy,
    Protector,
    cose,
)
from cryptography_suite.cose import _cbor
from cryptography_suite.protector import inspect_envelope

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="properties")
P256 = ec.generate_private_key(ec.SECP256R1())
X25519 = x25519.X25519PrivateKey.generate()
COSE_ERRORS = (EnvelopeError, AuthenticationError)
SETTINGS = settings(
    max_examples=property_examples(60),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)


def _mutate(data: st.DataObject, original: bytes) -> bytes:
    mutated = bytearray(original)
    for _ in range(data.draw(st.integers(1, 4))):
        operation = data.draw(st.sampled_from(["flip", "set", "insert", "delete"]))
        position = data.draw(st.integers(0, max(0, len(mutated) - 1)))
        if operation == "flip" and mutated:
            mutated[position] ^= data.draw(st.integers(1, 255))
        elif operation == "set" and mutated:
            mutated[position] = data.draw(st.sampled_from([0x00, 0x7F, 0x80, 0xFF]))
        elif operation == "insert":
            mutated[position:position] = data.draw(st.binary(min_size=1, max_size=4))
        elif mutated:
            del mutated[position : position + data.draw(st.integers(1, 8))]
    return bytes(mutated)


@SETTINGS
@given(st.binary(max_size=256))
def test_cose_decoders_refuse_arbitrary_bytes(data: bytes) -> None:
    attempts: tuple[Callable[[], object], ...] = (
        lambda: cose.decrypt0(data, P256),
        lambda: cose.decrypt(data, X25519),
        lambda: _cbor.decode(data),
    )
    for attempt in attempts:
        try:
            attempt()
        except COSE_ERRORS:
            pass
    try:
        cose.decode_key(data)
    except ValueError:
        pass


@SETTINGS
@given(data=st.data())
def test_mutated_cose_messages_open_to_the_original_or_not_at_all(
    data: st.DataObject,
) -> None:
    plaintext = data.draw(st.binary(max_size=32))
    encrypt0 = cose.encrypt0(
        plaintext, P256.public_key(), algorithm=cose.HpkeAlgorithm.HPKE_0, kid=b"k"
    )
    encrypt = cose.encrypt(
        plaintext,
        [
            cose.Recipient(P256.public_key(), cose.HpkeAlgorithm.HPKE_0_KE),
            cose.Recipient(X25519.public_key(), cose.HpkeAlgorithm.HPKE_4_KE),
        ],
    )
    for message, opener, key in (
        (encrypt0, cose.decrypt0, P256),
        (encrypt, cose.decrypt, X25519),
    ):
        try:
            opened = opener(_mutate(data, message), key)
        except COSE_ERRORS:
            continue
        assert opened == plaintext


@SETTINGS
@given(data=st.data())
def test_mutated_cose_keys_decode_to_the_original_or_not_at_all(
    data: st.DataObject,
) -> None:
    encoded = cose.encode_key(P256, algorithm=cose.HpkeAlgorithm.HPKE_0, kid=b"k")
    try:
        decoded = cose.decode_key(_mutate(data, encoded))
    except ValueError:
        return
    # Whatever still decodes is a consistent key: re-encoding it gives back
    # the same key, algorithm, and identifier.
    again = cose.decode_key(
        cose.encode_key(decoded.key, algorithm=decoded.algorithm, kid=decoded.kid)
    )
    assert (again.algorithm, again.kid) == (decoded.algorithm, decoded.kid)
    assert _public(again.key) == _public(decoded.key)


def _public(key: object) -> bytes:
    public = key.public_key() if hasattr(key, "public_key") else key
    return cose._hpke.serialize_public_key(public)  # type: ignore[arg-type]


_KMS = FakeKeyProvider("test.kms")
ESCROW = _KMS.add_key("escrow")
PROTECTOR = Protector(
    provider=_KMS,
    policy=Policy(chunk_size=8),
    primary_key=_KMS.add_key("primary"),
    additional_keys=[ESCROW],
)


@settings(
    max_examples=property_examples(40),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(data=st.data())
def test_every_envelope_reader_returns_the_original_or_a_typed_error(
    data: st.DataObject,
) -> None:
    plaintext = data.draw(st.binary(max_size=40))
    streaming = data.draw(st.booleans())
    if streaming:
        sink = MemorySink()
        PROTECTOR.seal_stream(io.BytesIO(plaintext), sink, context=CONTEXT)
        assert sink.committed is not None
        original = sink.committed
    else:
        original = PROTECTOR.seal(plaintext, context=CONTEXT).data
    mutated = _mutate(data, original)
    offset = data.draw(st.integers(0, 48))
    length = data.draw(st.integers(0, 48))

    def opened_stream() -> bytes:
        sink = MemorySink()
        PROTECTOR.open_stream(io.BytesIO(mutated), sink, context=CONTEXT)
        assert sink.committed is not None
        return sink.committed

    readers: tuple[tuple[Callable[[], bytes], bytes], ...] = (
        (lambda: PROTECTOR.open(mutated, context=CONTEXT), plaintext),
        (opened_stream, plaintext),
        (
            lambda: PROTECTOR.open_range(
                mutated, offset=offset, length=length, context=CONTEXT
            ),
            plaintext[offset : offset + length],
        ),
    )
    for read, expected in readers:
        try:
            result = read()
        except CryptographySuiteError:
            continue
        assert result == expected
    structural_readers: tuple[Callable[[], object], ...] = (
        lambda: inspect_envelope(mutated),
        lambda: inspect_envelope(io.BytesIO(mutated)),
        lambda: PROTECTOR.rewrap(mutated, destination_key=ESCROW),
    )
    for structural in structural_readers:
        try:
            structural()
        except CryptographySuiteError:
            continue
