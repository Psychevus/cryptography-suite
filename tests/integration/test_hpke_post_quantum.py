"""Post-quantum hybrid HPKE recipients (RFC-0017).

The hybrid kems pair ML-KEM with a classical key. These tests prove the
round trip through the whole stack, that each component is bound (replacing
either half of an identity breaks the unwrap), that keys and bundles encode
canonically, and that a backend without ML-KEM refuses cleanly instead of
degrading to a classical key.
"""

from __future__ import annotations

import base64
from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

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
from cryptography_suite.providers import ProviderRequest, WrappedKey
from cryptography_suite.providers import hpke as hpke_module
from cryptography_suite.providers.conformance import CHECKS, verify_provider
from cryptography_suite.providers.hpke import (
    HpkeKem,
    HpkeRecipientProvider,
    HybridPrivateKey,
    HybridPublicKey,
    generate_private_key,
    key_version,
    load_private_key_pem,
    load_public_key_text,
    post_quantum_available,
    private_key_pem,
    public_key_text,
)

requires_ml_kem = pytest.mark.skipif(
    not post_quantum_available(), reason="backend has no ML-KEM"
)

HYBRIDS = (HpkeKem.MLKEM768_X25519, HpkeKem.MLKEM1024_P384)
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="long-term-archive")
SECRET = b"records that must stay confidential past 2040"
REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_pq")
BINDING = b"protected header"
# kem: (ML-KEM private type, wrapped size, algorithm)
SHAPES = {
    HpkeKem.MLKEM768_X25519: (
        mlkem.MLKEM768PrivateKey,
        1120 + 32 + 16,
        "cs4-hpke-mlkem768-x25519-hkdf-sha256-aes-256-gcm",
    ),
    HpkeKem.MLKEM1024_P384: (
        mlkem.MLKEM1024PrivateKey,
        1568 + 97 + 32 + 16,
        "cs4-hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm",
    ),
}


def _hybrid(kem: HpkeKem) -> HybridPrivateKey:
    key = generate_private_key(kem)
    assert isinstance(key, HybridPrivateKey)
    return key


def _wrap(provider: HpkeRecipientProvider, key: KeyRef) -> WrappedKey:
    with SecretBytes(bytes(range(32))) as dek:
        return provider.wrap_data_key(dek, key=key, binding=BINDING, request=REQUEST)


def _unwrap(provider: HpkeRecipientProvider, wrapped: WrappedKey) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=BINDING, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


@requires_ml_kem
@pytest.mark.parametrize("kem", HYBRIDS)
def test_hybrid_round_trip_through_the_protector(kem: HpkeKem) -> None:
    identity = _hybrid(kem)
    assert identity.kem is kem
    assert repr(identity) == f"HybridPrivateKey(kem={kem.value!r})"
    assert repr(identity.public_key()) == f"HybridPublicKey(kem={kem.value!r})"

    provider = HpkeRecipientProvider()
    key = provider.add_identity("archive", identity)
    assert key.version is not None and key.version.startswith(f"{kem.value}-")
    protector = Protector(provider=provider, policy=Policy(), primary_key=key)
    envelope = protector.seal(SECRET, context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == SECRET

    wrapped = _wrap(provider, key)
    mlkem_type, size, algorithm = SHAPES[kem]
    assert isinstance(identity.mlkem_key, mlkem_type)
    assert wrapped.wrapping_algorithm == algorithm
    assert len(wrapped.opaque_bytes) == size
    assert _unwrap(provider, wrapped) == bytes(range(32))


@requires_ml_kem
@pytest.mark.parametrize("kem", HYBRIDS)
def test_hybrid_providers_pass_the_conformance_kit(kem: HpkeKem) -> None:
    provider = HpkeRecipientProvider()
    key = provider.add_identity("conformance", _hybrid(kem))
    assert verify_provider(provider, key) == CHECKS


@requires_ml_kem
@pytest.mark.parametrize("kem", HYBRIDS)
def test_both_components_are_bound(kem: HpkeKem) -> None:
    """Replacing either half of the identity makes decapsulation fail.

    The suite is driven directly with one fixed ``info``, so the only
    difference between the attempts is the key half that was swapped.
    """
    identity = _hybrid(kem)
    other = _hybrid(kem)
    spec = hpke_module._SPECS[kem]
    info = b"identical info for every attempt"
    sealed = spec.suite.encrypt(
        b"k" * 32, hpke_module._hpke_public(identity.public_key()), info=info
    )
    for impostor in (
        HybridPrivateKey(identity.mlkem_key, other.classical_key),
        HybridPrivateKey(other.mlkem_key, identity.classical_key),
    ):
        with pytest.raises(InvalidTag):
            spec.suite.decrypt(sealed, hpke_module._hpke_private(impostor), info=info)
    assert (
        spec.suite.decrypt(sealed, hpke_module._hpke_private(identity), info=info)
        == b"k" * 32
    )


@requires_ml_kem
@pytest.mark.parametrize("kem", HYBRIDS)
def test_tampered_hybrid_wraps_fail_authentication(kem: HpkeKem) -> None:
    provider = HpkeRecipientProvider()
    key = provider.add_identity("k", _hybrid(kem))
    wrapped = _wrap(provider, key)
    opaque = wrapped.opaque_bytes
    # The ML-KEM ciphertext, the classical share, and the AEAD body are each
    # covered: flip a bit in every region and truncate at several points.
    for position in (0, 700, len(opaque) - 49, len(opaque) - 17, len(opaque) - 1):
        altered = bytearray(opaque)
        altered[position] ^= 0x01
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=bytes(altered)))
    for cut in (1, len(opaque) // 2, len(opaque) - 1):
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=opaque[:cut]))


@requires_ml_kem
def test_hybrid_and_classical_algorithms_never_cross() -> None:
    provider = HpkeRecipientProvider()
    key = provider.add_identity("k", _hybrid(HpkeKem.MLKEM768_X25519))
    wrapped = _wrap(provider, key)
    for algorithm in (
        "cs4-hpke-x25519-hkdf-sha256-aes-256-gcm",
        "cs4-hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm",
    ):
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, replace(wrapped, wrapping_algorithm=algorithm))
        assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED


@requires_ml_kem
def test_hybrid_pairings_are_validated() -> None:
    m768 = mlkem.MLKEM768PrivateKey.generate()
    m1024 = mlkem.MLKEM1024PrivateKey.generate()
    x = x25519.X25519PrivateKey.generate()
    p384 = ec.generate_private_key(ec.SECP384R1())
    p256 = ec.generate_private_key(ec.SECP256R1())
    assert HybridPrivateKey(m768, x).kem is HpkeKem.MLKEM768_X25519
    assert HybridPublicKey(m1024.public_key(), p384.public_key()).classical_key
    for mlkem_key, classical in (
        (m768, p384),
        (m1024, x),
        (m768, p256),
        (x, m768),
        (m768.public_key(), x),
    ):
        with pytest.raises(TypeError):
            HybridPrivateKey(mlkem_key, classical)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HybridPublicKey(m768, x.public_key())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HybridPublicKey(m768.public_key(), p384.public_key())


@requires_ml_kem
@pytest.mark.parametrize("kem", HYBRIDS)
def test_hybrid_public_key_text(kem: HpkeKem) -> None:
    public = _hybrid(kem).public_key()
    text = public_key_text(public)
    loaded = load_public_key_text(text)
    assert isinstance(loaded, HybridPublicKey)
    assert key_version(loaded) == key_version(public)
    assert loaded.mlkem_key.public_bytes_raw() == public.mlkem_key.public_bytes_raw()

    prefix, payload = text.split(":", 1)
    raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    size = 1184 if kem is HpkeKem.MLKEM768_X25519 else 1568

    def spelled(data: bytes) -> str:
        return prefix + ":" + base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    broken = [
        spelled(raw[:-1]),  # classical half truncated
        spelled(raw + b"\x00"),  # trailing byte
        spelled(raw[:size]),  # classical half missing
        spelled(b"\xff" * size + raw[size:]),  # ML-KEM coefficients out of range
    ]
    if kem is HpkeKem.MLKEM1024_P384:
        # Any 32 bytes are an X25519 key; only P-384 has invalid points.
        broken.append(spelled(raw[:size] + b"\x05" + raw[size + 1 :]))
    for text in broken:
        with pytest.raises(ValueError):
            load_public_key_text(text)
    with pytest.raises(ValueError):
        load_public_key_text("cs4hpke1-x25519:" + "A" * 5000)


@pytest.mark.parametrize(
    "kem",
    [
        HpkeKem.X25519,
        HpkeKem.P384,
        *(pytest.param(kem, marks=requires_ml_kem) for kem in HYBRIDS),
    ],
)
@pytest.mark.parametrize("password", [None, b"correct horse battery staple"])
def test_private_key_pem_round_trips(kem: HpkeKem, password: bytes | None) -> None:
    identity = generate_private_key(kem)
    pem = private_key_pem(identity, password=password)
    expected_blocks = 2 if kem in HYBRIDS else 1
    assert pem.count(b"-----BEGIN ") == expected_blocks
    assert (b"ENCRYPTED" in pem) is (password is not None)
    loaded = load_private_key_pem(pem, password=password)
    assert key_version(loaded.public_key()) == key_version(identity.public_key())


def _pkcs8(key: object) -> bytes:
    return key.private_bytes(  # type: ignore[attr-defined, no-any-return]
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@requires_ml_kem
def test_hybrid_bundles_load_in_either_order_and_reject_mixtures() -> None:
    identity = _hybrid(HpkeKem.MLKEM768_X25519)
    mlkem_pem = _pkcs8(identity.mlkem_key)
    classical_pem = _pkcs8(identity.classical_key)
    expected = key_version(identity.public_key())
    for bundle in (mlkem_pem + classical_pem, classical_pem + b"\n" + mlkem_pem):
        assert key_version(load_private_key_pem(bundle).public_key()) == expected

    p384_pem = _pkcs8(ec.generate_private_key(ec.SECP384R1()))
    for bundle in (
        mlkem_pem,  # ML-KEM alone is not an identity
        mlkem_pem + p384_pem,  # ML-KEM-768 is paired with X25519 only
        classical_pem + classical_pem,
        mlkem_pem + mlkem_pem,
        mlkem_pem + classical_pem + classical_pem,
        mlkem_pem + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    ):
        with pytest.raises(ValueError):
            load_private_key_pem(bundle)
    with pytest.raises(TypeError):
        private_key_pem(object())  # type: ignore[arg-type]


def test_backends_without_ml_kem_refuse_hybrids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runs on every backend: hybrids are refused, never downgraded."""
    payload = base64.urlsafe_b64encode(bytes(1184 + 32)).rstrip(b"=").decode()
    text = f"cs4hpke1-mlkem768-x25519:{payload}"

    class NoMlKem:
        @staticmethod
        def mlkem_supported() -> bool:
            return False

    monkeypatch.setattr(hpke_module, "_backend", NoMlKem())
    assert post_quantum_available() is False
    for attempt in (
        lambda: generate_private_key(HpkeKem.MLKEM1024_P384),
        lambda: load_public_key_text(text),
    ):
        with pytest.raises(ProviderError) as captured:
            attempt()
        assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED
    # Classical recipients keep working; nothing silently downgrades.
    classical = HpkeRecipientProvider()
    classical.add_identity("k", generate_private_key(HpkeKem.X25519))
