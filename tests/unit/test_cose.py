"""COSE-HPKE (draft-ietf-cose-hpke-27): the draft's examples, every suite, and
every rule the reader enforces."""

from __future__ import annotations

import os
import struct
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x448, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography_suite import cose
from cryptography_suite.cose import _cbor, _hpke
from cryptography_suite.errors import AuthenticationError, EnvelopeError, ErrorCode
from cryptography_suite.providers import hpke as sdk_hpke

H = cose.HpkeAlgorithm
CONTENT = b"This is the content.\n"
Fields = dict[_cbor.Key, object]


def _map(data: bytes) -> Fields:
    item = _cbor.decode(data)
    assert isinstance(item, dict)
    return item


def _body(data: bytes) -> list[Any]:
    item = _cbor.decode(data)
    assert isinstance(item, _cbor.Tag) and isinstance(item.value, list)
    return item.value


# Section 5.1: Integrated Encryption with HPKE-0 (figures 2 and 4).
DRAFT_ENCRYPT0 = bytes.fromhex(
    "d08344a1011823a20443626f622358410457229bdd99407b384a9e59fa15"
    "53224d58b106e9ebebdaa06d2126bd96757674847669966ecb0dcdf21af5"
    "623f19f0b799b0cddf3ee930b739dd474f6282de0158253f3c1595e9d252"
    "e816215a9ce73f47ba4b57acb06ecc39ca5a03a14108bbe7807af5688d61"
)
FIGURE_4: Fields = {
    1: 2,
    2: b"bob",
    3: 35,
    -1: 1,
    -2: bytes.fromhex(
        "02a8e3315f96bc7355dbf85740c6d8e53fb070cd8ba5c419be49a91d789ef55c"
    ),
    -3: bytes.fromhex(
        "96b6621abf5ca532e042dc5c346c1ef0c9186b83cb122e50a46f1458de023d35"
    ),
    -4: bytes.fromhex(
        "eca39300147c91a2a65d17e00ea278b57a14178245bf5686d9a404cca1816b8e"
    ),
}
# Section 5.2: Key Encryption with HPKE-0-KE and A128GCM.
DRAFT_KEY_5_2 = bytes.fromhex(
    "a701020243626f6203182e2001215820d832916778598ea6203af974c97b"
    "45970ac0266fc6a3b7f213ba9f8b591b92972258208d9410599a8e83d00e"
    "b46d67b34d4dac8fbd4b8b1f08864599659cee9ef09184235820b1162c56"
    "8efcba91c8e4e82f66e36b45aa10bc55228cf65ecd3bb29cfb09f989"
)
DRAFT_ENCRYPT = bytes.fromhex(
    "d8608443a10101a1055089115f10ecc1c7fd834442cb87929bc15825534d"
    "b92f5366e3cadd096774a9576bb8d8867e75ea38c329ecfc7b8793c5a4ae"
    "9603e5b0b6818349a201182e0443626f62a12358410417cd85837981ddb1"
    "4963061ab5fb7308988eb922f87cf6cf6ef83556f7657922c9815947e41b"
    "9bc932e48c6f1c4677d9a5506a30d694587628b5193a4cde2f3f58204b50"
    "8a340e463c317f4e62fb8d08c887cac4788087ad022562d05855a50ca4a0"
)
# Section 5.3: figures 5 (public, HPKE-0), 6 (private, HPKE-0), 7 (HPKE-4).
FIGURE_5: Fields = {
    1: 2,
    2: b"01",
    3: 35,
    -1: 1,
    -2: bytes.fromhex(
        "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"
    ),
    -3: bytes.fromhex(
        "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"
    ),
}
FIGURE_6: Fields = {
    1: 2,
    2: b"01",
    3: 35,
    4: [8],
    -1: 1,
    -2: bytes.fromhex(
        "bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"
    ),
    -3: bytes.fromhex(
        "20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"
    ),
    -4: bytes.fromhex(
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3"
    ),
}
FIGURE_7: Fields = {
    1: 1,
    2: b"11",
    3: 42,
    -1: 4,
    -2: bytes.fromhex(
        "cb7c09ab7b973c77a808ee05b9bbd373b55c06eaa9bd4ad2bd4e9931b1c34c22"
    ),
}

INTEGRATED = [a for a in H if not a.key_encryption]
KEY_ENCRYPTION = [a for a in H if a.key_encryption]
PSK = bytes(range(32))
PUBLIC_TYPES = (ec.EllipticCurvePublicKey, x25519.X25519PublicKey, x448.X448PublicKey)


def _key_for(algorithm: cose.HpkeAlgorithm) -> cose.PrivateKey:
    return _hpke.generate_private_key(cose._SUITES[algorithm].kem)


def _private(fields: Fields) -> cose.PrivateKey:
    key = cose.decode_key(_cbor.encode(fields)).key
    assert not isinstance(key, PUBLIC_TYPES)
    return key


def _public_bytes(key: object) -> bytes:
    if not isinstance(key, PUBLIC_TYPES):
        assert isinstance(
            key,
            ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey | x448.X448PrivateKey,
        )
        key = key.public_key()
    assert isinstance(key, PUBLIC_TYPES)
    return _hpke.serialize_public_key(key)


def _same(first: object, second: object) -> bool:
    return type(first) is type(second) and _public_bytes(first) == _public_bytes(second)


def _code(error: pytest.ExceptionInfo[EnvelopeError]) -> ErrorCode:
    return error.value.code


# ----------------------------------------------------------------------
# The draft's examples


def test_the_draft_integrated_encryption_example_decrypts() -> None:
    key = cose.decode_key(_cbor.encode(FIGURE_4))
    assert (key.algorithm, key.kid) == (H.HPKE_0, b"bob")
    private = _private(FIGURE_4)
    assert cose.decrypt0(DRAFT_ENCRYPT0, private) == CONTENT
    untagged = _cbor.encode(_body(DRAFT_ENCRYPT0))
    assert cose.decrypt0(untagged, private) == CONTENT
    with pytest.raises(AuthenticationError):
        cose.decrypt0(DRAFT_ENCRYPT0, private, external_aad=b"x")
    with pytest.raises(AuthenticationError):
        cose.decrypt0(DRAFT_ENCRYPT0, private, info=b"x")


def test_the_draft_key_encryption_example_recipient_is_exact() -> None:
    """Section 5.2's HPKE layer is reproduced exactly; its content IV is not.

    The example's layer 0 carries a 128-bit AES-GCM IV, but RFC 9053
    section 4.1 fixes the AES-GCM nonce at 96 bits, so the reader rejects
    the message as published. The recipient is independent of layer 0's IV:
    the content key it yields opens the published content, and a copy whose
    content is re-encrypted under a 96-bit IV, with the recipient byte for
    byte unchanged, decrypts through the public API.
    """
    private = _private(_map(DRAFT_KEY_5_2))
    with pytest.raises(EnvelopeError) as raised:
        cose.decrypt(DRAFT_ENCRYPT, private)
    assert _code(raised) is ErrorCode.FORMAT_INVALID

    protected, unprotected, ciphertext, (recipient,) = _body(DRAFT_ENCRYPT)
    assert _cbor.decode(protected) == {1: 1} and len(unprotected[5]) == 16
    assert _cbor.decode(recipient[0]) == {1: 46, 4: b"bob"}
    suite = _hpke.Suite(_hpke.P256, _hpke.HKDF_SHA256, _hpke.AES_128_GCM)
    content_key = suite.open(
        private,
        recipient[1][-4],
        recipient[2],
        info=_cbor.encode(["HPKE Recipient", 1, recipient[0], b""]),
        aad=b"",
    )
    content_aad = _cbor.encode(["Encrypt", protected, b""])
    gcm = AESGCM(content_key)
    assert gcm.decrypt(unprotected[5], ciphertext, content_aad) == CONTENT

    iv = bytes(range(12))
    corrected = _cbor.encode(
        _cbor.Tag(
            96,
            [
                protected,
                {5: iv},
                gcm.encrypt(iv, CONTENT, content_aad),
                [recipient],
            ],
        )
    )
    assert cose.decrypt(corrected, private) == CONTENT
    assert cose.decrypt(corrected, private, kid=b"bob") == CONTENT
    with pytest.raises(AuthenticationError):
        cose.decrypt(corrected, private, kid=b"alice")
    with pytest.raises(AuthenticationError):
        cose.decrypt(corrected, private, extra_info=b"x")
    with pytest.raises(AuthenticationError):
        cose.decrypt(corrected, private, external_aad=b"x")


def test_the_draft_keys_decode() -> None:
    public = cose.decode_key(_cbor.encode(FIGURE_5))
    assert isinstance(public.key, ec.EllipticCurvePublicKey)
    assert (public.algorithm, public.kid) == (H.HPKE_0, b"01")
    figure_6 = cose.decode_key(_cbor.encode(FIGURE_6))
    assert isinstance(figure_6.key, ec.EllipticCurvePrivateKey)
    okp = cose.decode_key(_cbor.encode(FIGURE_7))
    assert isinstance(okp.key, x25519.X25519PublicKey)
    assert okp.algorithm is H.HPKE_4
    # Re-encoding the section 5.2 key gives the same fields, plus the
    # section 3.4 key_ops of a private key.
    decoded = cose.decode_key(DRAFT_KEY_5_2)
    assert (decoded.algorithm, decoded.kid) == (H.HPKE_0_KE, b"bob")
    encoded = cose.encode_key(decoded.key, algorithm=H.HPKE_0_KE, kid=b"bob")
    assert _map(encoded) == {**_map(DRAFT_KEY_5_2), 4: [8]}


# ----------------------------------------------------------------------
# Every suite, both modes


def test_identifiers_follow_the_draft() -> None:
    assert [int(a) for a in INTEGRATED] == [35, 37, 39, 41, 42, 43, 44, 45]
    assert [int(a) for a in KEY_ENCRYPTION] == list(range(46, 54))
    assert [a.key_encryption for a in H] == [False] * 8 + [True] * 8
    assert [int(a) for a in cose.ContentAlgorithm] == [1, 2, 3, 24]
    expected = [
        (0x10, 1, 1),
        (0x11, 2, 2),
        (0x12, 3, 2),
        (0x20, 1, 1),
        (0x20, 1, 3),
        (0x21, 3, 2),
        (0x21, 3, 3),
        (0x10, 1, 2),
    ]
    for algorithms in (INTEGRATED, KEY_ENCRYPTION):
        suites = [cose._SUITES[a] for a in algorithms]
        triples = [(s.kem.kem_id, s.kdf.kdf_id, s.aead.aead_id) for s in suites]
        assert triples == expected


@pytest.mark.parametrize("use_psk", [False, True], ids=["base", "psk"])
@pytest.mark.parametrize("algorithm", INTEGRATED, ids=lambda a: a.name)
def test_integrated_encryption_round_trips(
    algorithm: cose.HpkeAlgorithm, use_psk: bool
) -> None:
    private = _key_for(algorithm)
    psk = PSK if use_psk else None
    psk_id = b"psk-1" if use_psk else None
    message = cose.encrypt0(
        b"payload",
        private.public_key(),
        algorithm=algorithm,
        kid=b"k1",
        external_aad=b"ext",
        info=b"inf",
        psk=psk,
        psk_id=psk_id,
    )
    opened = cose.decrypt0(message, private, external_aad=b"ext", info=b"inf", psk=psk)
    assert opened == b"payload"
    protected, unprotected, _ = _body(message)
    expected: Fields = {1: int(algorithm), 4: b"k1"}
    if use_psk:
        expected[-5] = b"psk-1"
    assert _cbor.decode(protected) == expected
    assert list(unprotected) == [-4]
    untagged = cose.encrypt0(
        b"",
        private.public_key(),
        algorithm=algorithm,
        tagged=False,
        psk=psk,
        psk_id=psk_id,
    )
    assert isinstance(_cbor.decode(untagged), list)
    assert cose.decrypt0(untagged, private, psk=psk) == b""


@pytest.mark.parametrize("content", list(cose.ContentAlgorithm), ids=lambda a: a.name)
@pytest.mark.parametrize("algorithm", KEY_ENCRYPTION, ids=lambda a: a.name)
def test_key_encryption_round_trips(
    algorithm: cose.HpkeAlgorithm, content: cose.ContentAlgorithm
) -> None:
    private = _key_for(algorithm)
    recipient = cose.Recipient(private.public_key(), algorithm)
    message = cose.encrypt(
        b"payload", [recipient], content_algorithm=content, external_aad=b"ext"
    )
    assert cose.decrypt(message, private, external_aad=b"ext") == b"payload"
    protected, unprotected, _, recipients = _body(message)
    assert _cbor.decode(protected) == {1: int(content)}
    assert len(unprotected[5]) == 12 and len(recipients) == 1
    untagged = cose.encrypt(b"", [recipient], content_algorithm=content, tagged=False)
    assert isinstance(_cbor.decode(untagged), list)
    assert cose.decrypt(untagged, private) == b""


def test_one_message_serves_every_suite_at_once() -> None:
    keys = {algorithm: _key_for(algorithm) for algorithm in KEY_ENCRYPTION}
    recipients = [
        cose.Recipient(
            key.public_key(),
            algorithm,
            kid=algorithm.name.encode(),
            extra_info=b"tenant-7" if algorithm is H.HPKE_2_KE else b"",
            psk=PSK if algorithm is H.HPKE_5_KE else None,
            psk_id=b"psk-1" if algorithm is H.HPKE_5_KE else None,
        )
        for algorithm, key in keys.items()
    ]
    message = cose.encrypt(CONTENT, recipients)
    for algorithm, key in keys.items():
        extra_info = b"tenant-7" if algorithm is H.HPKE_2_KE else b""
        psk = PSK if algorithm is H.HPKE_5_KE else None
        opened = cose.decrypt(message, key, extra_info=extra_info, psk=psk)
        assert opened == CONTENT
        kid = algorithm.name.encode()
        opened = cose.decrypt(message, key, kid=kid, extra_info=extra_info, psk=psk)
        assert opened == CONTENT
    with pytest.raises(AuthenticationError):
        cose.decrypt(message, keys[H.HPKE_2_KE])  # the extra info is missing
    with pytest.raises(AuthenticationError):
        cose.decrypt(message, keys[H.HPKE_5_KE])  # the PSK is missing
    with pytest.raises(AuthenticationError):
        cose.decrypt(message, keys[H.HPKE_0_KE], kid=H.HPKE_7_KE.name.encode())


def test_the_sdks_hpke_keys_work_unchanged() -> None:
    """Keys made for v4 HPKE recipients serve the matching COSE-HPKE suites."""
    p384 = sdk_hpke.generate_private_key(sdk_hpke.HpkeKem.P384)
    x25519_key = sdk_hpke.generate_private_key(sdk_hpke.HpkeKem.X25519)
    for private, algorithm, wrap in (
        (p384, H.HPKE_1, H.HPKE_1_KE),
        (x25519_key, H.HPKE_3, H.HPKE_3_KE),
        (x25519_key, H.HPKE_4, H.HPKE_4_KE),
    ):
        assert not isinstance(private, sdk_hpke.HybridPrivateKey)
        loaded = sdk_hpke.load_private_key_pem(sdk_hpke.private_key_pem(private))
        assert not isinstance(loaded, sdk_hpke.HybridPrivateKey)
        message = cose.encrypt0(CONTENT, private.public_key(), algorithm=algorithm)
        assert cose.decrypt0(message, loaded) == CONTENT
        message = cose.encrypt(CONTENT, [cose.Recipient(private.public_key(), wrap)])
        assert cose.decrypt(message, loaded) == CONTENT


def _seal0(key: x25519.X25519PrivateKey) -> bytes:
    return cose.encrypt0(b"secret", key.public_key(), algorithm=H.HPKE_3, kid=b"k")


def _seal(key: x25519.X25519PrivateKey) -> bytes:
    recipient = cose.Recipient(key.public_key(), H.HPKE_3_KE, kid=b"k")
    return cose.encrypt(b"secret", [recipient])


@pytest.mark.parametrize(
    ("build", "opener"),
    [(_seal0, cose.decrypt0), (_seal, cose.decrypt)],
    ids=["encrypt0", "encrypt"],
)
def test_no_single_bit_flip_opens(
    build: Callable[[x25519.X25519PrivateKey], bytes],
    opener: Callable[[bytes, x25519.X25519PrivateKey], bytes],
) -> None:
    key = x25519.X25519PrivateKey.generate()
    message = build(key)
    assert opener(message, key) == b"secret"
    for index in range(len(message)):
        for bit in (0x01, 0x80):
            altered = bytearray(message)
            altered[index] ^= bit
            with pytest.raises((EnvelopeError, AuthenticationError)):
                opener(bytes(altered), key)


# ----------------------------------------------------------------------
# COSE_Encrypt0 rules

P256_KEY = ec.generate_private_key(ec.SECP256R1())
# The codec never writes null (detached content is not supported), so a
# placeholder is swapped for it after encoding.
NULL = b"\x00cose-null-placeholder\x00"
EK = _hpke.serialize_public_key(ec.generate_private_key(ec.SECP256R1()).public_key())


def _encrypt0(
    protected: object = None,
    unprotected: object = None,
    ciphertext: object = bytes(17),
    *,
    tag: int | None = 16,
) -> bytes:
    header = {1: 35} if protected is None else protected
    raw = _cbor.encode(header) if isinstance(header, dict) else header
    body = [raw, {-4: EK} if unprotected is None else unprotected, ciphertext]
    encoded = _cbor.encode(body if tag is None else _cbor.Tag(tag, body))
    return encoded.replace(_cbor.encode(NULL), b"\xf6")


# {1: 35, 2: [true]}: the codec does not encode booleans, so by hand.
CRIT_TRUE = bytes.fromhex("a20118230281f5")

ENCRYPT0_FORMAT_ERRORS: list[tuple[str, bytes, ErrorCode]] = [
    ("wrong tag", _encrypt0(tag=96), ErrorCode.FORMAT_INVALID),
    ("not an array", _cbor.encode(_cbor.Tag(16, {})), ErrorCode.FORMAT_INVALID),
    ("four items", _cbor.encode([b"", {}, b"", []]), ErrorCode.FORMAT_INVALID),
    ("protected not bytes", _encrypt0(protected=5), ErrorCode.FORMAT_INVALID),
    ("unprotected not a map", _encrypt0(unprotected=[]), ErrorCode.FORMAT_INVALID),
    ("protected not a map", _encrypt0(_cbor.encode([1])), ErrorCode.FORMAT_INVALID),
    ("protected truncated", _encrypt0(b"\xa1\x01"), ErrorCode.FORMAT_INVALID),
    ("byte-string label", _encrypt0(None, {-4: EK, b"x": 1}), ErrorCode.FORMAT_INVALID),
    (
        "label in both buckets",
        _encrypt0({1: 35, 4: b"a"}, {-4: EK, 4: b"a"}),
        ErrorCode.FORMAT_INVALID,
    ),
    ("crit unprotected", _encrypt0(None, {-4: EK, 2: [4]}), ErrorCode.FORMAT_INVALID),
    (
        "psk_id unprotected",
        _encrypt0(None, {-4: EK, -5: b"p"}),
        ErrorCode.FORMAT_INVALID,
    ),
    ("ek protected", _encrypt0({1: 35, -4: EK}, {}), ErrorCode.FORMAT_INVALID),
    ("kid not bytes", _encrypt0({1: 35, 4: "bob"}), ErrorCode.FORMAT_INVALID),
    ("IV not bytes", _encrypt0(None, {-4: EK, 5: 1}), ErrorCode.FORMAT_INVALID),
    ("partial IV not bytes", _encrypt0(None, {-4: EK, 6: 1}), ErrorCode.FORMAT_INVALID),
    ("ek not bytes", _encrypt0(None, {-4: "ek"}), ErrorCode.FORMAT_INVALID),
    ("empty psk_id", _encrypt0({1: 35, -5: b""}), ErrorCode.FORMAT_INVALID),
    ("negative content type", _encrypt0({1: 35, 3: -1}), ErrorCode.FORMAT_INVALID),
    ("array content type", _encrypt0({1: 35, 3: []}), ErrorCode.FORMAT_INVALID),
    ("crit not an array", _encrypt0({1: 35, 2: 4}), ErrorCode.FORMAT_INVALID),
    ("crit empty", _encrypt0({1: 35, 2: []}), ErrorCode.FORMAT_INVALID),
    ("crit boolean label", _encrypt0(CRIT_TRUE), ErrorCode.FORMAT_INVALID),
    (
        "crit unknown label",
        _encrypt0({1: 35, 2: [99]}),
        ErrorCode.CRITICAL_FIELD_UNSUPPORTED,
    ),
    (
        "crit unknown text label",
        _encrypt0({1: 35, 2: ["x"]}),
        ErrorCode.CRITICAL_FIELD_UNSUPPORTED,
    ),
    ("alg unprotected", _encrypt0({}, {1: 35, -4: EK}), ErrorCode.FORMAT_INVALID),
    ("alg missing", _encrypt0(b""), ErrorCode.FORMAT_UNSUPPORTED),
    ("alg as text", _encrypt0({1: "HPKE-0"}), ErrorCode.FORMAT_UNSUPPORTED),
    ("alg not HPKE", _encrypt0({1: 1}), ErrorCode.FORMAT_UNSUPPORTED),
    ("Key Encryption alg", _encrypt0({1: 46}), ErrorCode.FORMAT_INVALID),
    ("ek missing", _encrypt0(None, {}), ErrorCode.FORMAT_INVALID),
    ("detached", _encrypt0(ciphertext=NULL), ErrorCode.FORMAT_UNSUPPORTED),
    ("ciphertext not bytes", _encrypt0(ciphertext=5), ErrorCode.FORMAT_INVALID),
    ("trailing data", _encrypt0() + b"\x00", ErrorCode.TRAILING_DATA),
]


@pytest.mark.parametrize(
    ("message", "code"),
    [(m, c) for _, m, c in ENCRYPT0_FORMAT_ERRORS],
    ids=[name for name, _, _ in ENCRYPT0_FORMAT_ERRORS],
)
def test_encrypt0_format_rules(message: bytes, code: ErrorCode) -> None:
    with pytest.raises(EnvelopeError) as raised:
        cose.decrypt0(message, P256_KEY)
    assert _code(raised) is code


@pytest.mark.parametrize(
    "message",
    [
        _encrypt0({1: 35, 3: "text/plain"}),
        _encrypt0({1: 35, 3: 0}),
        _encrypt0({1: 35, 2: [4], 4: b"bob"}),
        _encrypt0(None, {-4: EK, 5: b"iv", 6: b"p"}),
        _encrypt0(tag=None),
    ],
    ids=[
        "text content type",
        "uint content type",
        "understood crit",
        "ignored IVs",
        "untagged",
    ],
)
def test_encrypt0_accepted_headers_reach_decryption(message: bytes) -> None:
    with pytest.raises(AuthenticationError):
        cose.decrypt0(message, P256_KEY)


def test_encrypt0_pre_shared_key_modes_must_agree() -> None:
    public = P256_KEY.public_key()
    base = cose.encrypt0(b"m", public, algorithm=H.HPKE_0)
    psk = cose.encrypt0(b"m", public, algorithm=H.HPKE_0, psk=PSK, psk_id=b"id")
    assert cose.decrypt0(psk, P256_KEY, psk=PSK) == b"m"
    for message, given in ((base, PSK), (psk, None), (psk, b""), (psk, bytes(32))):
        with pytest.raises(AuthenticationError):
            cose.decrypt0(message, P256_KEY, psk=given)


def test_encrypt0_needs_a_key_of_the_suite() -> None:
    message = cose.encrypt0(b"m", P256_KEY.public_key(), algorithm=H.HPKE_0)
    others: list[cose.PrivateKey] = [
        x25519.X25519PrivateKey.generate(),
        ec.generate_private_key(ec.SECP384R1()),
    ]
    for key in others:
        with pytest.raises(AuthenticationError):
            cose.decrypt0(message, key)


# ----------------------------------------------------------------------
# COSE_Encrypt rules


def _recipient(
    protected: object = None, unprotected: object = None, wrapped: object = bytes(48)
) -> list[object]:
    header = {1: 46} if protected is None else protected
    raw = _cbor.encode(header) if isinstance(header, dict) else header
    return [raw, {-4: EK} if unprotected is None else unprotected, wrapped]


def _encrypt(
    protected: object = None,
    unprotected: object = None,
    ciphertext: object = bytes(17),
    recipients: object = None,
) -> bytes:
    header = {1: 3} if protected is None else protected
    raw = _cbor.encode(header) if isinstance(header, dict) else header
    body = [
        raw,
        {5: bytes(12)} if unprotected is None else unprotected,
        ciphertext,
        [_recipient()] if recipients is None else recipients,
    ]
    return _cbor.encode(_cbor.Tag(96, body)).replace(_cbor.encode(NULL), b"\xf6")


ENCRYPT_FORMAT_ERRORS: list[tuple[str, bytes, ErrorCode]] = [
    (
        "wrong tag",
        _cbor.encode(_cbor.Tag(16, [b"", {}, b"", []])),
        ErrorCode.FORMAT_INVALID,
    ),
    ("content alg missing", _encrypt(b""), ErrorCode.FORMAT_UNSUPPORTED),
    ("content alg as text", _encrypt({1: "A256GCM"}), ErrorCode.FORMAT_UNSUPPORTED),
    ("content alg unknown", _encrypt({1: 99}), ErrorCode.FORMAT_UNSUPPORTED),
    (
        "partial IV",
        _encrypt(None, {5: bytes(12), 6: b"\x01"}),
        ErrorCode.FORMAT_UNSUPPORTED,
    ),
    (
        "content crit unknown",
        _encrypt({1: 3, 2: [99]}),
        ErrorCode.CRITICAL_FIELD_UNSUPPORTED,
    ),
    ("IV missing", _encrypt(None, {}), ErrorCode.FORMAT_INVALID),
    ("128-bit IV", _encrypt(None, {5: bytes(16)}), ErrorCode.FORMAT_INVALID),
    ("detached content", _encrypt(ciphertext=NULL), ErrorCode.FORMAT_UNSUPPORTED),
    ("recipients not an array", _encrypt(recipients={}), ErrorCode.FORMAT_INVALID),
    ("no recipients", _encrypt(recipients=[]), ErrorCode.FORMAT_INVALID),
    (
        "33 recipients",
        _encrypt(recipients=[_recipient()] * 33),
        ErrorCode.LIMIT_EXCEEDED,
    ),
    ("recipient not an array", _encrypt(recipients=[b""]), ErrorCode.FORMAT_INVALID),
    ("recipient of two", _encrypt(recipients=[[b"", {}]]), ErrorCode.FORMAT_INVALID),
    (
        "recipient of five",
        _encrypt(recipients=[[b"", {}, b"", [], 0]]),
        ErrorCode.FORMAT_INVALID,
    ),
    (
        "recipient headers malformed",
        _encrypt(recipients=[[5, {}, b""]]),
        ErrorCode.FORMAT_INVALID,
    ),
    (
        "HPKE alg unprotected",
        _encrypt(recipients=[_recipient({}, {1: 46, -4: EK})]),
        ErrorCode.FORMAT_INVALID,
    ),
    (
        "Integrated alg in a recipient",
        _encrypt(recipients=[_recipient({1: 35})]),
        ErrorCode.FORMAT_INVALID,
    ),
    (
        "nested recipients",
        _encrypt(recipients=[[*_recipient(), []]]),
        ErrorCode.FORMAT_INVALID,
    ),
    (
        "recipient ek missing",
        _encrypt(recipients=[_recipient(None, {})]),
        ErrorCode.FORMAT_INVALID,
    ),
    (
        "recipient crit unknown",
        _encrypt(recipients=[_recipient({1: 46, 2: [99]})]),
        ErrorCode.CRITICAL_FIELD_UNSUPPORTED,
    ),
    (
        "recipient detached",
        _encrypt(recipients=[_recipient(wrapped=NULL)]),
        ErrorCode.FORMAT_UNSUPPORTED,
    ),
]


@pytest.mark.parametrize(
    ("message", "code"),
    [(m, c) for _, m, c in ENCRYPT_FORMAT_ERRORS],
    ids=[name for name, _, _ in ENCRYPT_FORMAT_ERRORS],
)
def test_encrypt_format_rules(message: bytes, code: ErrorCode) -> None:
    with pytest.raises(EnvelopeError) as raised:
        cose.decrypt(message, P256_KEY)
    assert _code(raised) is code


def test_other_recipients_are_skipped_without_judging_them() -> None:
    """Recipients of other methods are not processed, so their crit does not apply."""
    others = [
        [_cbor.encode({2: [99]}), {1: -6, 4: b"direct"}, b""],
        [b"", {1: "private-use"}, b""],
        [b"", {}, b"", []],
    ]
    with pytest.raises(AuthenticationError):
        cose.decrypt(_encrypt(recipients=[*others, _recipient()]), P256_KEY)
    with pytest.raises(AuthenticationError):
        cose.decrypt(_encrypt(recipients=others), P256_KEY)


def _layered(
    key: cose.PublicKey,
    *,
    content_protected: bytes,
    content_unprotected: Fields,
    content_key: bytes,
    wrapped_key: bytes | None = None,
) -> bytes:
    """A COSE_Encrypt assembled by hand, independently of :func:`cose.encrypt`."""
    iv = os.urandom(12)
    aad = _cbor.encode(["Encrypt", content_protected, b""])
    ciphertext = AESGCM(content_key).encrypt(iv, CONTENT, aad)
    recipient_protected = _cbor.encode({1: 46})
    suite = _hpke.Suite(_hpke.P256, _hpke.HKDF_SHA256, _hpke.AES_128_GCM)
    enc, wrapped = suite.seal(
        key,
        content_key if wrapped_key is None else wrapped_key,
        info=_cbor.encode(["HPKE Recipient", 1, recipient_protected, b""]),
        aad=b"",
    )
    body = [
        content_protected,
        {**content_unprotected, 5: iv},
        ciphertext,
        [[recipient_protected, {-4: enc}, wrapped]],
    ]
    return _cbor.encode(_cbor.Tag(96, body))


def test_the_content_algorithm_may_be_unprotected() -> None:
    message = _layered(
        P256_KEY.public_key(),
        content_protected=b"",
        content_unprotected={1: 1},
        content_key=os.urandom(16),
    )
    assert cose.decrypt(message, P256_KEY) == CONTENT


def test_a_content_key_of_the_wrong_length_is_not_used() -> None:
    message = _layered(
        P256_KEY.public_key(),
        content_protected=_cbor.encode({1: 1}),
        content_unprotected={},
        content_key=os.urandom(16),
        wrapped_key=os.urandom(32),
    )
    with pytest.raises(AuthenticationError):
        cose.decrypt(message, P256_KEY)


def test_a_recipient_lifted_from_another_message_is_passed_over() -> None:
    recipient = cose.Recipient(P256_KEY.public_key(), H.HPKE_0_KE)
    first = _body(cose.encrypt(b"first", [recipient]))
    second = _body(cose.encrypt(b"second", [recipient]))
    spliced = [*first[:3], [second[3][0], first[3][0]]]
    assert cose.decrypt(_cbor.encode(_cbor.Tag(96, spliced)), P256_KEY) == b"first"
    only_lifted = [*first[:3], [second[3][0]]]
    with pytest.raises(AuthenticationError):
        cose.decrypt(_cbor.encode(_cbor.Tag(96, only_lifted)), P256_KEY)


def test_encrypt_pre_shared_key_modes_must_agree() -> None:
    public = P256_KEY.public_key()
    base = cose.encrypt(b"m", [cose.Recipient(public, H.HPKE_0_KE)])
    psk = cose.encrypt(
        b"m", [cose.Recipient(public, H.HPKE_0_KE, psk=PSK, psk_id=b"id")]
    )
    assert cose.decrypt(psk, P256_KEY, psk=PSK) == b"m"
    for message, given in ((base, PSK), (psk, None), (psk, b""), (psk, bytes(32))):
        with pytest.raises(AuthenticationError):
            cose.decrypt(message, P256_KEY, psk=given)


# ----------------------------------------------------------------------
# Arguments

SECP256K1 = ec.generate_private_key(ec.SECP256K1())
ED25519 = ed25519.Ed25519PrivateKey.generate()


def test_encrypt0_arguments() -> None:
    public = P256_KEY.public_key()
    for algorithm in (H.HPKE_0_KE, 99):
        with pytest.raises(ValueError):
            cose.encrypt0(b"", public, algorithm=algorithm)  # type: ignore[arg-type]
    wrong_keys: list[object] = [
        ec.generate_private_key(ec.SECP384R1()).public_key(),
        SECP256K1.public_key(),
        ED25519.public_key(),
        "key",
        P256_KEY,
    ]
    for key in wrong_keys:
        with pytest.raises(TypeError):
            cose.encrypt0(b"", key, algorithm=H.HPKE_0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cose.encrypt0("text", public, algorithm=H.HPKE_0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cose.encrypt0(b"", public, algorithm=H.HPKE_0, kid="bob")  # type: ignore[arg-type]
    for psk, psk_id in ((PSK, None), (None, b"id"), (bytes(31), b"id")):
        with pytest.raises(ValueError):
            cose.encrypt0(b"", public, algorithm=H.HPKE_0, psk=psk, psk_id=psk_id)
    too_long = bytes(cose.MAX_INPUT_BYTES + 1)
    with pytest.raises(EnvelopeError) as raised:
        cose.encrypt0(b"", public, algorithm=H.HPKE_0, info=too_long)
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    message = cose.encrypt0(
        bytearray(b"m"),  # type: ignore[arg-type]
        public,
        algorithm=H.HPKE_0,
        kid=memoryview(b"k"),  # type: ignore[arg-type]
    )
    assert cose.decrypt0(message, P256_KEY) == b"m"


def test_encrypt_arguments() -> None:
    public = P256_KEY.public_key()
    good = cose.Recipient(public, H.HPKE_0_KE)
    for recipients in ([], [good] * 33):
        with pytest.raises(ValueError):
            cose.encrypt(b"", recipients)
    with pytest.raises(TypeError):
        cose.encrypt(b"", [good, "recipient"])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        cose.encrypt(b"", [cose.Recipient(public, H.HPKE_0)])
    wrong_keys: list[object] = [
        ED25519.public_key(),
        x25519.X25519PrivateKey.generate().public_key(),
    ]
    for key in wrong_keys:
        with pytest.raises(TypeError):
            cose.encrypt(b"", [cose.Recipient(key, H.HPKE_0_KE)])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cose.encrypt(b"", [good], content_algorithm=99)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cose.encrypt("text", [good])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cose.encrypt(b"", [cose.Recipient(public, H.HPKE_0_KE, psk=PSK)])
    with pytest.raises(TypeError):
        cose.encrypt(b"", [cose.Recipient(public, H.HPKE_0_KE, kid="bob")])  # type: ignore[arg-type]
    too_long = bytes(cose.MAX_INPUT_BYTES + 1)
    with pytest.raises(EnvelopeError) as raised:
        cose.encrypt(b"", [cose.Recipient(public, H.HPKE_0_KE, extra_info=too_long)])
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    assert cose.decrypt(cose.encrypt(b"m", iter([good])), P256_KEY) == b"m"


def test_size_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    public = P256_KEY.public_key()
    message = cose.encrypt0(b"0123456789", public, algorithm=H.HPKE_0)
    monkeypatch.setattr(cose, "MAX_ONE_SHOT_PLAINTEXT", 9)
    with pytest.raises(EnvelopeError) as raised:
        cose.encrypt0(b"0123456789", public, algorithm=H.HPKE_0)
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    with pytest.raises(EnvelopeError) as raised:
        cose.encrypt(b"0123456789", [cose.Recipient(public, H.HPKE_0_KE)])
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    monkeypatch.setattr(cose, "MAX_MESSAGE_BYTES", len(message) - 1)
    for opener in (cose.decrypt0, cose.decrypt):
        with pytest.raises(EnvelopeError) as raised:
            opener(message, P256_KEY)
        assert _code(raised) is ErrorCode.LIMIT_EXCEEDED


def test_decrypt_arguments() -> None:
    message = cose.encrypt0(b"m", P256_KEY.public_key(), algorithm=H.HPKE_0)
    for opener in (cose.decrypt0, cose.decrypt):
        with pytest.raises(TypeError):
            opener(message, P256_KEY.public_key())  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            opener(message, SECP256K1)
        with pytest.raises(TypeError):
            opener("message", P256_KEY)  # type: ignore[arg-type]
    assert cose.decrypt0(memoryview(message), P256_KEY) == b"m"  # type: ignore[arg-type]
    with pytest.raises(EnvelopeError) as raised:
        cose.decrypt(message, P256_KEY, kid=bytes(cose.MAX_INPUT_BYTES + 1))
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED


# ----------------------------------------------------------------------
# COSE_Key

KEY_CASES: list[tuple[cose.PrivateKey, tuple[cose.HpkeAlgorithm, ...]]] = [
    (
        ec.generate_private_key(ec.SECP256R1()),
        (H.HPKE_0, H.HPKE_7, H.HPKE_0_KE, H.HPKE_7_KE),
    ),
    (ec.generate_private_key(ec.SECP384R1()), (H.HPKE_1, H.HPKE_1_KE)),
    (ec.generate_private_key(ec.SECP521R1()), (H.HPKE_2, H.HPKE_2_KE)),
    (
        x25519.X25519PrivateKey.generate(),
        (H.HPKE_3, H.HPKE_4, H.HPKE_3_KE, H.HPKE_4_KE),
    ),
    (
        x448.X448PrivateKey.generate(),
        (H.HPKE_5, H.HPKE_6, H.HPKE_5_KE, H.HPKE_6_KE),
    ),
]


@pytest.mark.parametrize(
    ("private", "algorithms"),
    KEY_CASES,
    ids=["p256", "p384", "p521", "x25519", "x448"],
)
def test_keys_round_trip(
    private: cose.PrivateKey, algorithms: tuple[cose.HpkeAlgorithm, ...]
) -> None:
    keys: list[cose.PublicKey | cose.PrivateKey] = [private, private.public_key()]
    for key in keys:
        bare = cose.decode_key(cose.encode_key(key))
        assert _same(bare.key, key) and (bare.algorithm, bare.kid) == (None, None)
        for algorithm in algorithms:
            encoded = cose.encode_key(key, algorithm=algorithm, kid=b"k")
            decoded = cose.decode_key(encoded)
            assert _same(decoded.key, key)
            assert (decoded.algorithm, decoded.kid) == (algorithm, b"k")
    fields = _map(cose.encode_key(private))
    assert fields[4] == [8]
    assert 4 not in _map(cose.encode_key(private.public_key()))
    # The private scalar survives, so the decoded key decrypts.
    algorithm = next(a for a in algorithms if not a.key_encryption)
    message = cose.encrypt0(b"m", private.public_key(), algorithm=algorithm)
    assert cose.decrypt0(message, _private(fields)) == b"m"


def test_encoding_a_key_checks_it() -> None:
    with pytest.raises(TypeError):
        cose.encode_key(P256_KEY, algorithm=H.HPKE_1)
    for key in (SECP256K1, ED25519, "key"):
        with pytest.raises(TypeError):
            cose.encode_key(key)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cose.encode_key(P256_KEY, kid="k")  # type: ignore[arg-type]


P256_FIELDS = _map(cose.encode_key(P256_KEY))
X25519_KEY = x25519.X25519PrivateKey.generate()
OKP_FIELDS = _map(cose.encode_key(X25519_KEY))
LABELS = {"kty": 1, "kid": 2, "alg": 3, "ops": 4, "crv": -1, "x": -2, "y": -3, "d": -4}


def _without(fields: Fields, *removed: int) -> Fields:
    return {label: value for label, value in fields.items() if label not in removed}


def _edit(fields: Fields, *removed: int, **changes: object) -> bytes:
    edited = _without(fields, *removed)
    edited.update({LABELS[name]: value for name, value in changes.items()})
    return _cbor.encode(edited)


def _raw_map(fields: Fields, **raw: bytes) -> bytes:
    """Encode ``fields`` with some values given as raw CBOR.

    The codec never writes booleans, which these cases need.
    """
    items = {label: _cbor.encode(value) for label, value in fields.items()}
    items.update({LABELS[name]: value for name, value in raw.items()})
    ordered = sorted((_cbor.encode(label), value) for label, value in items.items())
    return bytes([0xA0 + len(ordered)]) + b"".join(k + v for k, v in ordered)


BAD_KEYS: list[tuple[str, bytes]] = [
    ("invalid CBOR", b"\xff"),
    ("trailing data", b"\xa0\x00"),
    ("not a map", _cbor.encode([1])),
    ("kty missing", _edit(P256_FIELDS, 1)),
    ("kty boolean", _raw_map(P256_FIELDS, kty=b"\xf5")),
    ("kty RSA", _edit(P256_FIELDS, kty=3)),
    ("kty AKP", _edit(P256_FIELDS, kty=7)),
    ("crv missing", _edit(P256_FIELDS, -1)),
    ("crv Ed25519", _edit(OKP_FIELDS, crv=6)),
    ("OKP curve on EC2", _edit(P256_FIELDS, crv=4)),
    ("EC2 curve on OKP", _edit(OKP_FIELDS, crv=1)),
    ("x without y", _edit(P256_FIELDS, -3, -4)),
    ("y without x", _edit(P256_FIELDS, -2, -4)),
    ("no key material", _edit(P256_FIELDS, -2, -3, -4, 4)),
    ("x of the wrong length", _edit(P256_FIELDS, x=bytes(31))),
    ("x not bytes", _edit(P256_FIELDS, x="x")),
    ("compressed y", _raw_map(_without(P256_FIELDS, -4, 4), y=b"\xf5")),
    ("not on the curve", _edit(P256_FIELDS, -4, 4, x=bytes(32), y=bytes(32))),
    ("another key's public part", _edit(P256_FIELDS, x=FIGURE_5[-2], y=FIGURE_5[-3])),
    ("scalar out of range", _edit(P256_FIELDS, -2, -3, d=b"\xff" * 32)),
    ("OKP without material", _edit(OKP_FIELDS, -2, -4, 4)),
    ("OKP x of the wrong length", _edit(OKP_FIELDS, x=bytes(31))),
    ("OKP another key's public part", _edit(OKP_FIELDS, x=FIGURE_7[-2])),
    ("private key_ops empty", _edit(P256_FIELDS, ops=[])),
    ("private key_ops doubled", _edit(P256_FIELDS, ops=[8, 8])),
    ("private key_ops boolean", _raw_map(P256_FIELDS, ops=b"\x81\xf5")),
    ("key_ops not an array", _edit(P256_FIELDS, ops=8)),
    ("public key_ops", _edit(P256_FIELDS, -4, ops=[8])),
    ("alg as text", _edit(P256_FIELDS, alg="HPKE-0")),
    ("alg not HPKE", _edit(P256_FIELDS, alg=1)),
    ("alg of another curve", _edit(P256_FIELDS, alg=37)),
    ("kid not bytes", _edit(P256_FIELDS, kid="bob")),
]


@pytest.mark.parametrize("data", [d for _, d in BAD_KEYS], ids=[n for n, _ in BAD_KEYS])
def test_unusable_keys_are_refused(data: bytes) -> None:
    with pytest.raises(ValueError):
        cose.decode_key(data)


def test_raw_maps_hold_booleans() -> None:
    assert _cbor.decode(_raw_map({1: 2, 4: [8]}, kty=b"\xf5")) == {1: True, 4: [8]}
    assert _cbor.decode(_raw_map({1: 2}, ops=b"\x81\xf5")) == {1: 2, 4: [True]}


def test_partial_keys_that_suffice_are_accepted() -> None:
    only_scalar = cose.decode_key(_edit(P256_FIELDS, -2, -3))
    assert _same(only_scalar.key, P256_KEY)
    only_private = cose.decode_key(_edit(OKP_FIELDS, -2))
    assert _same(only_private.key, X25519_KEY)
    public = cose.decode_key(_edit(P256_FIELDS, -4, ops=[]))
    assert _same(public.key, P256_KEY.public_key())
    with pytest.raises(TypeError):
        cose.decode_key("key")  # type: ignore[arg-type]
    from_buffer = cose.decode_key(bytearray(cose.encode_key(X25519_KEY)))  # type: ignore[arg-type]
    assert _same(from_buffer.key, X25519_KEY)


# ---------------------------------------------------------------------------
# RFC-0031: guards and bounds that mutation testing showed untested.


def test_numbers_are_not_bytes() -> None:
    """bytes(5) is five zero bytes; an int must never be taken for data."""
    public = P256_KEY.public_key()
    with pytest.raises(TypeError):
        cose.encrypt0(5, public, algorithm=H.HPKE_0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cose.decrypt0(5, P256_KEY)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cose.decode_key(5)  # type: ignore[arg-type]


def test_input_and_message_limits_are_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    public = P256_KEY.public_key()
    info = bytes(cose.MAX_INPUT_BYTES)
    message = cose.encrypt0(b"m", public, algorithm=H.HPKE_0, info=info)
    assert cose.decrypt0(message, P256_KEY, info=info) == b"m"
    monkeypatch.setattr(cose, "MAX_MESSAGE_BYTES", len(message))
    assert cose.decrypt0(message, P256_KEY, info=info) == b"m"


def test_thirty_two_recipients_are_allowed_both_ways() -> None:
    recipient = cose.Recipient(P256_KEY.public_key(), H.HPKE_0_KE)
    message = cose.encrypt(b"m", [recipient] * 32)
    assert len(_body(message)[3]) == 32
    assert cose.decrypt(message, P256_KEY) == b"m"


def test_more_unusable_keys() -> None:
    # x and d without y: an incomplete public part is refused, not ignored.
    with pytest.raises(ValueError):
        cose.decode_key(_edit(P256_FIELDS, -3))
    # kty true is not OKP (1), even with an OKP curve.
    with pytest.raises(ValueError):
        cose.decode_key(_raw_map(OKP_FIELDS, kty=b"\xf5"))
    # alg 35.0 is not the integer 35.
    with pytest.raises(ValueError):
        cose.decode_key(_raw_map(P256_FIELDS, alg=b"\xfb" + struct.pack(">d", 35.0)))


def test_lifted_recipients_cost_at_most_two_content_decryptions() -> None:
    """RFC-0035 COSE-1: one message cannot make the reader decrypt its
    content once per recipient."""
    recipient = cose.Recipient(P256_KEY.public_key(), H.HPKE_0_KE)
    real = _body(cose.encrypt(b"first", [recipient]))
    lifted = [_body(cose.encrypt(b"other", [recipient]))[3][0] for _ in range(3)]
    one_lifted = [*real[:3], [lifted[0], real[3][0]]]
    assert cose.decrypt(_cbor.encode(_cbor.Tag(96, one_lifted)), P256_KEY) == b"first"
    many_lifted = [*real[:3], [*lifted, real[3][0]]]
    with pytest.raises(AuthenticationError):
        cose.decrypt(_cbor.encode(_cbor.Tag(96, many_lifted)), P256_KEY)


def test_protected_headers_have_a_small_item_budget() -> None:
    """RFC-0035 COSE-2: a protected header is decoded within 256 items."""
    recipient = cose.Recipient(P256_KEY.public_key(), H.HPKE_0_KE)
    body = _body(cose.encrypt(b"x", [recipient]))
    header = _cbor.decode(body[0])
    assert isinstance(header, dict)
    bloated = {**header, **{100 + index: 0 for index in range(200)}}
    body[0] = _cbor.encode(bloated)
    with pytest.raises(EnvelopeError) as refused:
        cose.decrypt(_cbor.encode(_cbor.Tag(96, body)), P256_KEY)
    assert _code(refused) in (ErrorCode.FORMAT_INVALID, ErrorCode.LIMIT_EXCEEDED)
