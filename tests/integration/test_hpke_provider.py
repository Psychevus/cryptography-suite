"""HPKE public-key recipients: end to end, binding, rotation, and encodings."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from fake_provider import FakeKeyProvider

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
from cryptography_suite.providers import (
    KeyCapability,
    ProviderHealthStatus,
    ProviderRequest,
    WrappedKey,
)
from cryptography_suite.providers.hpke import (
    DEFAULT_PROVIDER_ID,
    HpkeKem,
    HpkeRecipientProvider,
    generate_private_key,
    key_version,
    load_private_key_pem,
    load_public_key_text,
    post_quantum_available,
    public_key_text,
)

CONTEXT = EncryptionContext({"dataset": "payroll"}, purpose="archive")
SECRET = b"salary bands 2027: confidential"
REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_test")
BINDING = b"protected header bytes"
# Hybrid kems need a backend with ML-KEM; everything else runs everywhere.
ALL_KEMS = [
    pytest.param(
        kem,
        marks=pytest.mark.skipif(
            not post_quantum_available(), reason="backend has no ML-KEM"
        ),
    )
    if kem.value.startswith("mlkem")
    else kem
    for kem in HpkeKem
]


def _wrap(provider: HpkeRecipientProvider, key: KeyRef) -> WrappedKey:
    with SecretBytes(bytes(range(32))) as dek:
        return provider.wrap_data_key(dek, key=key, binding=BINDING, request=REQUEST)


def _unwrap(
    provider: HpkeRecipientProvider, wrapped: WrappedKey, binding: bytes = BINDING
) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=binding, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


@pytest.mark.parametrize("kem", ALL_KEMS)
def test_public_key_sealers_cannot_open(kem: HpkeKem) -> None:
    identity = generate_private_key(kem)
    sealer = HpkeRecipientProvider()
    key = sealer.add_recipient("vault", identity.public_key())
    seal_only = Protector(provider=sealer, policy=Policy(), primary_key=key)
    envelope = seal_only.seal(SECRET, context=CONTEXT)

    with pytest.raises(ProviderError) as captured:
        seal_only.open(envelope, context=CONTEXT)
    assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED

    opener = HpkeRecipientProvider()
    opener.add_identity("vault", identity)
    reader = Protector(provider=opener, policy=Policy(), primary_key=key)
    assert reader.open(envelope, context=CONTEXT) == SECRET
    assert seal_only.inspect(envelope).recipients == (key,)


def test_hpke_escrow_next_to_a_kms_primary() -> None:
    kms = FakeKeyProvider("test.kms")
    primary = kms.add_key("payroll")
    recovery = generate_private_key()
    escrow = HpkeRecipientProvider()
    escrow_key = escrow.add_recipient("break-glass", recovery.public_key())
    online = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=primary,
        additional_keys=[KeyRef(escrow.provider_id, "break-glass")],
    )
    envelope = online.seal(SECRET, context=CONTEXT)

    offline = HpkeRecipientProvider()
    offline.add_identity("break-glass", recovery)
    reader = Protector(provider=offline, policy=Policy(), primary_key=escrow_key)
    assert reader.open(envelope, context=CONTEXT) == SECRET


def test_rotation_adds_a_version_and_rewrap_moves_to_it() -> None:
    provider = HpkeRecipientProvider()
    first = provider.add_identity("archive", generate_private_key())
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(provider.provider_id, "archive"),
    )
    envelope = protector.seal(SECRET, context=CONTEXT)
    second = provider.add_identity("archive", generate_private_key())
    assert protector.seal(SECRET, context=CONTEXT) != envelope
    assert protector.inspect(protector.seal(b"", context=CONTEXT)).recipients == (
        second,
    )

    rotated = protector.rewrap(envelope, destination_key=second)
    assert protector.inspect(rotated).recipients == (second,)
    assert protector.open(rotated, context=CONTEXT) == SECRET
    assert first != second


def test_wraps_are_bound_to_header_key_and_version() -> None:
    identity = generate_private_key()
    provider = HpkeRecipientProvider()
    key = provider.add_identity("a", identity)
    provider.add_identity("b", identity)
    wrapped = _wrap(provider, key)
    assert wrapped.wrapping_algorithm == "cs4-hpke-x25519-hkdf-sha256-aes-256-gcm"
    assert _unwrap(provider, wrapped) == bytes(range(32))

    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, key_id="b"))
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, opaque_bytes=wrapped.opaque_bytes[:-1]))


def test_unwrap_refusals() -> None:
    provider = HpkeRecipientProvider()
    identity_key = provider.add_identity("id", generate_private_key())
    recipient_key = provider.add_recipient("pub", generate_private_key().public_key())
    wrapped = _wrap(provider, identity_key)

    for candidate, code in (
        (replace(wrapped, provider_id="test.other"), ErrorCode.KEY_NOT_FOUND),
        (replace(wrapped, version="x25519-unknown"), ErrorCode.KEY_NOT_FOUND),
        (
            replace(
                wrapped, wrapping_algorithm="cs4-hpke-p384-hkdf-sha384-aes-256-gcm"
            ),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
        (_wrap(provider, recipient_key), ErrorCode.CAPABILITY_UNSUPPORTED),
    ):
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, candidate)
        assert captured.value.code is code


def test_wrap_and_describe_refusals() -> None:
    provider = HpkeRecipientProvider()
    key = provider.add_recipient("pub", generate_private_key().public_key())
    assert key.version is not None
    for candidate in (
        KeyRef("test.other", "pub", key.version),
        KeyRef(provider.provider_id, "pub"),
        KeyRef(provider.provider_id, "missing", key.version),
    ):
        with pytest.raises(ProviderError) as captured:
            _wrap(provider, candidate)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    for candidate in (
        KeyRef("test.other", "pub"),
        KeyRef(provider.provider_id, "missing"),
        KeyRef(provider.provider_id, "pub", "x25519-unknown"),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(candidate, request=REQUEST)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND


def test_registration_upgrades_but_never_downgrades_or_reorders() -> None:
    first = generate_private_key()
    second = generate_private_key()
    provider = HpkeRecipientProvider(provider_id="example.escrow")
    v1 = provider.add_recipient("k", first.public_key())
    assert provider.describe_key(v1, request=REQUEST).capabilities == frozenset(
        {KeyCapability.WRAP}
    )
    assert provider.add_identity("k", first) == v1
    v2 = provider.add_recipient("k", second.public_key())
    provider.add_recipient("k", first.public_key())
    described = provider.describe_key(KeyRef("example.escrow", "k"), request=REQUEST)
    assert described.key == v2
    assert provider.describe_key(v1, request=REQUEST).capabilities == frozenset(
        {KeyCapability.WRAP, KeyCapability.UNWRAP}
    )
    assert repr(provider) == (
        "HpkeRecipientProvider(provider_id='example.escrow', keys=2)"
    )
    health = provider.health_check(request=REQUEST)
    assert health.status is ProviderHealthStatus.HEALTHY
    assert health.observed_at <= datetime.now(UTC)
    assert HpkeRecipientProvider().provider_id == DEFAULT_PROVIDER_ID


@pytest.mark.parametrize("kem", ALL_KEMS)
def test_public_key_text_round_trips(kem: HpkeKem) -> None:
    public = generate_private_key(kem).public_key()
    text = public_key_text(public)
    assert text.startswith(f"cs4hpke1-{kem.value}:")
    loaded = load_public_key_text(text)
    assert key_version(loaded) == key_version(public)
    assert key_version(public).startswith(f"{kem.value}-")


def test_public_key_text_rejections() -> None:
    valid = public_key_text(generate_private_key().public_key())
    payload = valid.split(":", 1)[1]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    # The last character of a 32-byte key carries two unused bits; flipping
    # one decodes to the same key under a second spelling.
    respelled = payload[:-1] + alphabet[alphabet.index(payload[-1]) ^ 1]
    with pytest.raises(TypeError):
        load_public_key_text(b"cs4hpke1-x25519:AA")  # type: ignore[arg-type]
    for text in (
        "x" * 600,
        "age1qqqq",
        "cs4hpke1-rsa:AAAA",
        "cs4hpke1-x25519",
        "cs4hpke1-x25519:é" + payload,
        "cs4hpke1-x25519:A",
        "cs4hpke1-x25519:" + payload + "!",
        "cs4hpke1-x25519:" + respelled,
        "cs4hpke1-x25519:" + payload[:-4],
        "cs4hpke1-p384:" + payload,
    ):
        with pytest.raises(ValueError):
            load_public_key_text(text)


def test_unsupported_key_types_are_refused() -> None:
    p256 = ec.generate_private_key(ec.SECP256R1())
    provider = HpkeRecipientProvider()
    with pytest.raises(TypeError):
        provider.add_recipient("k", p256.public_key())
    with pytest.raises(TypeError):
        provider.add_identity("k", p256)
    with pytest.raises(TypeError):
        key_version(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        generate_private_key("x25519")  # type: ignore[arg-type]


def _pem(key: object, password: bytes | None = None) -> bytes:
    encryption: serialization.KeySerializationEncryption = (
        serialization.NoEncryption()
        if password is None
        else serialization.BestAvailableEncryption(password)
    )
    return key.private_bytes(  # type: ignore[attr-defined, no-any-return]
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    )


def test_private_keys_load_from_standard_pem() -> None:
    x_key = x25519.X25519PrivateKey.generate()
    loaded = load_private_key_pem(_pem(x_key))
    assert key_version(loaded.public_key()) == key_version(x_key.public_key())
    p384 = ec.generate_private_key(ec.SECP384R1())
    loaded_p384 = load_private_key_pem(
        _pem(p384, b"correct horse"), password=b"correct horse"
    )
    assert key_version(loaded_p384.public_key()) == key_version(p384.public_key())

    with pytest.raises(TypeError):
        load_private_key_pem("-----BEGIN PRIVATE KEY-----")  # type: ignore[arg-type]
    for data, password in (
        (b"x" * (17 * 1024), None),
        (b"not a pem", None),
        (_pem(p384, b"correct horse"), b"wrong"),
        (_pem(p384, b"correct horse"), None),
        (_pem(ec.generate_private_key(ec.SECP256R1())), None),
        (_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048)), None),
    ):
        with pytest.raises(ValueError):
            load_private_key_pem(data, password=password)


@pytest.mark.parametrize("size", [0, 31, 33])
def test_a_raw_private_key_of_the_wrong_length_is_a_value_error(size: int) -> None:
    """Found by the coverage-guided fuzzer (fuzz/fuzz_keys.py, #210).

    OpenSSL reports an X25519 key of the wrong length as an internal error,
    which escaped as ``cryptography.exceptions.InternalError``.
    """
    import base64

    inner = bytes([0x04, size]) + bytes(size)
    body = bytes.fromhex("020100300506032b656e") + bytes([0x04, len(inner)]) + inner
    der = bytes([0x30, len(body)]) + body
    pem = (
        b"-----BEGIN PRIVATE KEY-----\n"
        + base64.encodebytes(der)
        + b"-----END PRIVATE KEY-----\n"
    )
    with pytest.raises(ValueError, match="not a usable private key"):
        load_private_key_pem(pem)


def test_public_key_text_has_one_spelling_and_no_low_order_keys() -> None:
    """RFC-0035 PROV-6."""
    import base64

    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.asymmetric import x25519 as _x25519

    from cryptography_suite.providers import hpke as hpke_module

    def text(kem: str, raw: bytes) -> str:
        encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return f"cs4hpke1-{kem}:{encoded}"

    p384 = _ec.generate_private_key(_ec.SECP384R1()).public_key()
    compressed = p384.public_bytes(
        _serialization.Encoding.X962, _serialization.PublicFormat.CompressedPoint
    )
    uncompressed = p384.public_bytes(
        _serialization.Encoding.X962, _serialization.PublicFormat.UncompressedPoint
    )
    assert hpke_module.load_public_key_text(text("p384", uncompressed)) == p384
    with pytest.raises(ValueError):
        hpke_module.load_public_key_text(text("p384", compressed))
    low_order = [
        bytes(32),
        b"\x01" + bytes(31),
        bytes.fromhex(
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
        ),
    ]
    provider = hpke_module.HpkeRecipientProvider()
    for raw in low_order:
        with pytest.raises(ValueError):
            hpke_module.load_public_key_text(text("x25519", raw))
        with pytest.raises(ValueError):
            provider.add_recipient("k", _x25519.X25519PublicKey.from_public_bytes(raw))
    assert "keys=0" in repr(provider)
