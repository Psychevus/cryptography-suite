"""Quorum (k-of-n) recipients: split knowledge and dual control (RFC-0021)."""

from __future__ import annotations

import itertools
import struct
from dataclasses import replace

import pytest
from conftest import property_examples
from fake_provider import FakeKeyProvider
from hypothesis import given, settings
from hypothesis import strategies as st

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite._internal.secrets import SecretBytes
from cryptography_suite.envelope import codec
from cryptography_suite.providers import (
    KeyCapability,
    ProviderHealthStatus,
    ProviderRequest,
    WrappedKey,
)
from cryptography_suite.providers.conformance import CHECKS, verify_provider
from cryptography_suite.providers.hpke import (
    HpkeKem,
    PrivateKey,
    generate_private_key,
    post_quantum_available,
)
from cryptography_suite.providers.quorum import (
    DEFAULT_PROVIDER_ID,
    MAX_CUSTODIANS,
    WRAPPING_ALGORITHM,
    QuorumRecipientProvider,
    combine_shares,
    split_secret,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="payroll-archive")
REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_quorum")
BINDING = b"protected header"
SECRET = b"payroll 2027 - board eyes only"


def _custodians(count: int) -> list[PrivateKey]:
    kems = [HpkeKem.X25519, HpkeKem.P384]
    if post_quantum_available():
        kems.append(HpkeKem.MLKEM768_X25519)
    return [generate_private_key(kems[index % len(kems)]) for index in range(count)]


def _quorum(
    custodians: list[PrivateKey],
    threshold: int,
    identities: list[int] = (),  # type: ignore[assignment]
) -> tuple[QuorumRecipientProvider, KeyRef]:
    provider = QuorumRecipientProvider()
    key = provider.add_quorum(
        "board-recovery",
        [custodian.public_key() for custodian in custodians],
        threshold=threshold,
    )
    for index in identities:
        provider.add_custodian_identity(custodians[index])
    return provider, key


def _wrap(provider: QuorumRecipientProvider, key: KeyRef) -> WrappedKey:
    with SecretBytes(bytes(range(32))) as dek:
        return provider.wrap_data_key(dek, key=key, binding=BINDING, request=REQUEST)


def _unwrap(
    provider: QuorumRecipientProvider, wrapped: WrappedKey, binding: bytes = BINDING
) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=binding, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


def test_kms_primary_with_a_quorum_escrow_end_to_end() -> None:
    custodians = _custodians(3)
    kms = FakeKeyProvider("test.kms")
    primary = kms.add_key("payroll")
    sealer, escrow_key = _quorum(custodians, threshold=2)
    protector = Protector(
        providers=[kms, sealer],
        policy=Policy(),
        primary_key=primary,
        additional_keys=[KeyRef(DEFAULT_PROVIDER_ID, "board-recovery")],
    )
    envelope = protector.seal(SECRET, context=CONTEXT)
    assert protector.inspect(envelope).recipients == (primary, escrow_key)
    assert escrow_key.version is not None and escrow_key.version.startswith("q2of3-")

    # One custodian alone cannot recover; any two can.
    lone, _ = _quorum(custodians, threshold=2, identities=[1])
    lone_reader = Protector(provider=lone, policy=Policy(), primary_key=escrow_key)
    assert lone.describe_key(escrow_key, request=REQUEST).capabilities == {
        KeyCapability.WRAP
    }
    with pytest.raises(ProviderError) as refused:
        lone_reader.open(envelope, context=CONTEXT)
    assert refused.value.code is ErrorCode.CAPABILITY_UNSUPPORTED
    for pair in itertools.combinations(range(3), 2):
        ceremony, _ = _quorum(custodians, threshold=2, identities=list(pair))
        reader = Protector(provider=ceremony, policy=Policy(), primary_key=escrow_key)
        assert reader.open(envelope, context=CONTEXT) == SECRET


def test_every_threshold_subset_recovers_and_smaller_ones_do_not() -> None:
    custodians = _custodians(5)
    sealer, key = _quorum(custodians, threshold=3)
    wrapped = _wrap(sealer, key)
    for size in range(1, 6):
        for subset in itertools.combinations(range(5), size):
            ceremony, _ = _quorum(custodians, threshold=3, identities=list(subset))
            if size >= 3:
                assert _unwrap(ceremony, wrapped) == bytes(range(32))
            else:
                with pytest.raises(ProviderError):
                    _unwrap(ceremony, wrapped)


def test_the_conformance_kit_passes() -> None:
    custodians = _custodians(3)
    provider, key = _quorum(custodians, threshold=2, identities=[0, 2])
    assert verify_provider(provider, key) == CHECKS


def test_shares_are_bound_to_header_quorum_and_position() -> None:
    custodians = _custodians(3)
    provider, key = _quorum(custodians, threshold=2, identities=[0, 1, 2])
    wrapped = _wrap(provider, key)
    assert wrapped.wrapping_algorithm == WRAPPING_ALGORITHM
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")

    opaque = wrapped.opaque_bytes[:-32]
    tag = wrapped.opaque_bytes[-32:]
    entries: list[bytes] = []
    offset = 3
    while offset < len(opaque):
        (length,) = struct.unpack(">H", opaque[offset : offset + 2])
        entries.append(opaque[offset : offset + 2 + length])
        offset += 2 + length
    swapped = opaque[:3] + entries[1] + entries[0] + entries[2]
    header = opaque[:3]
    first_length = struct.unpack(">H", entries[0][:2])[0]
    for candidate in (
        swapped,  # shares moved between positions
        opaque[:2],  # no header
        b"\x02" + opaque[1:],  # unknown format version
        header[:1] + b"\x03" + header[2:] + b"".join(entries),  # other threshold
        opaque[:4],  # truncated length field
        header + b"\x00\x00" + b"".join(entries[1:]),  # empty share
        header + struct.pack(">H", 60_000) + entries[0][2:],  # oversized share
        header + struct.pack(">H", first_length + 1) + entries[0][2:],  # past end
        opaque + b"\x00",  # trailing data
    ):
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=candidate + tag))
    for short in (b"\x01", tag[:10]):
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=short))
    forged_tag = bytes(32)
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, opaque_bytes=opaque + forged_tag))

    # A share that recovery reads must authenticate.
    altered = bytearray(opaque)
    altered[3 + len(entries[0]) - 1] ^= 0x01
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, opaque_bytes=bytes(altered) + tag))


def test_every_byte_of_the_wrapped_key_is_authenticated() -> None:
    """Recovery reads only ``threshold`` shares; the integrity tag covers the
    rest, so changing any byte fails at the provider, read share or not."""
    custodians = _custodians(3)
    provider, key = _quorum(custodians, threshold=2, identities=[0, 2])
    wrapped = _wrap(provider, key)
    opaque = wrapped.opaque_bytes
    for position in range(len(opaque)):
        altered = bytearray(opaque)
        altered[position] ^= 1 << (position % 8)
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=bytes(altered)))
    assert _unwrap(provider, wrapped) == bytes(range(32))


def test_tampering_with_an_unread_share_is_caught_by_the_envelope() -> None:
    """End to end: a change to an unread share fails ``Protector.open``."""
    custodians = _custodians(3)
    provider, key = _quorum(custodians, threshold=2, identities=[0, 1])
    protector = Protector(provider=provider, policy=Policy(), primary_key=key)
    data = protector.seal(SECRET, context=CONTEXT).data
    prefix = codec.read_prefix(codec.ByteSource(data), protector._limits(1 << 20))
    opaque = prefix.recipients[0].wrapped_dek
    start = data.index(opaque)
    tampered = bytearray(data)
    tampered[start + len(opaque) - 1] ^= 0x01  # inside the third, unread share
    with pytest.raises(AuthenticationError):
        protector.open(bytes(tampered), context=CONTEXT)
    assert protector.open(data, context=CONTEXT) == SECRET


def test_rotation_adds_a_version_and_rewrap_moves_to_it() -> None:
    old = _custodians(3)
    new = _custodians(4)
    provider = QuorumRecipientProvider(provider_id="example.recovery")
    first = provider.add_quorum(
        "recovery", [key.public_key() for key in old], threshold=2
    )
    # Re-adding the same quorum is idempotent and keeps it current.
    assert (
        provider.add_quorum("recovery", [key.public_key() for key in old], threshold=2)
        == first
    )
    for identity in old[:2] + new[:3]:
        provider.add_custodian_identity(identity)
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef("example.recovery", "recovery"),
    )
    envelope = protector.seal(SECRET, context=CONTEXT)
    second = provider.add_quorum(
        "recovery", [key.public_key() for key in new], threshold=3
    )
    assert second.version is not None and second.version.startswith("q3of4-")
    moved = protector.rewrap(envelope, destination_key=second)
    assert protector.inspect(moved).recipients == (second,)
    assert protector.open(moved, context=CONTEXT) == SECRET
    assert protector.open(envelope, context=CONTEXT) == SECRET
    assert "quorums=2" in repr(provider) and "custodian_identities=5" in repr(provider)
    health = provider.health_check(request=REQUEST)
    assert health.status is ProviderHealthStatus.HEALTHY


def test_refusals() -> None:
    custodians = _custodians(3)
    provider, key = _quorum(custodians, threshold=2, identities=[0, 1])
    assert key.version is not None
    for candidate in (
        KeyRef("example.other", key.key_id, key.version),
        KeyRef(DEFAULT_PROVIDER_ID, "missing"),
        KeyRef(DEFAULT_PROVIDER_ID, key.key_id, "q2of3-unknown"),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(candidate, request=REQUEST)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    for candidate in (
        KeyRef("example.other", key.key_id, key.version),
        KeyRef(DEFAULT_PROVIDER_ID, key.key_id),
    ):
        with pytest.raises(ProviderError) as captured:
            _wrap(provider, candidate)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    wrapped = _wrap(provider, key)
    for refused, code in (
        (replace(wrapped, provider_id="example.other"), ErrorCode.KEY_NOT_FOUND),
        (
            replace(wrapped, wrapping_algorithm="other"),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
        (replace(wrapped, version="q2of3-unknown"), ErrorCode.KEY_NOT_FOUND),
    ):
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, refused)
        assert captured.value.code is code


def test_quorums_are_validated() -> None:
    publics = [key.public_key() for key in _custodians(3)]
    provider = QuorumRecipientProvider()
    for custodians, threshold, error in (
        (publics, 1, ValueError),
        (publics, 4, ValueError),
        (publics[:1], 2, ValueError),
        ([publics[0], publics[0], publics[1]], 2, ValueError),
        (publics, True, TypeError),
        (publics, "2", TypeError),
        ("not keys", 2, TypeError),
        (iter(publics), 2, TypeError),
        ([object(), object()], 2, TypeError),
    ):
        with pytest.raises(error):
            provider.add_quorum("k", custodians, threshold=threshold)  # type: ignore[arg-type]
    many = [generate_private_key().public_key() for _ in range(MAX_CUSTODIANS + 1)]
    with pytest.raises(ValueError):
        provider.add_quorum("k", many, threshold=2)
    with pytest.raises(TypeError):
        provider.add_custodian_identity(object())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        QuorumRecipientProvider(provider_id="Not Valid")


@settings(max_examples=property_examples(60), deadline=None)
@given(
    secret=st.binary(min_size=1, max_size=48),
    shape=st.integers(2, 8).flatmap(
        lambda count: st.tuples(st.integers(2, count), st.just(count))
    ),
    data=st.data(),
)
def test_shamir_recovers_from_any_threshold_subset(
    secret: bytes, shape: tuple[int, int], data: st.DataObject
) -> None:
    threshold, count = shape
    shares = split_secret(secret, threshold=threshold, count=count)
    chosen = data.draw(
        st.lists(
            st.integers(0, count - 1),
            min_size=threshold,
            max_size=count,
            unique=True,
        )
    )
    assert combine_shares([(index + 1, shares[index]) for index in chosen]) == secret


def test_shamir_inputs_are_validated() -> None:
    with pytest.raises(ValueError):
        split_secret(b"x", threshold=1, count=3)
    with pytest.raises(ValueError):
        split_secret(b"x", threshold=2, count=MAX_CUSTODIANS + 1)
    shares = split_secret(b"secret", threshold=2, count=3)
    for points in (
        [(1, shares[0])],
        [(1, shares[0]), (1, shares[1])],
        [(0, shares[0]), (2, shares[1])],
        [(1, shares[0]), (256, shares[1])],
        [(1, shares[0]), (2, shares[1][:-1])],
        [(True, shares[0]), (2, shares[1])],
    ):
        with pytest.raises(ValueError):
            combine_shares(points)
