"""HPKE single-shot encryption (RFC 9180) in the base and PSK modes.

pyca/cryptography's HPKE suite has no additional-data input and no PSK
mode, both of which COSE-HPKE uses, so the scheme is assembled here from
pyca/cryptography primitives exactly as RFC 9180 sections 4, 5, and 7
define it. Only the operations COSE-HPKE needs exist: DHKEM over P-256,
P-384, P-521, X25519, and X448; HKDF-SHA256/384/512; AES-128-GCM,
AES-256-GCM, and ChaCha20-Poly1305; and one Seal or Open per key schedule
(sequence number zero, so the nonce is the base nonce).

The implementation is checked against the CFRG test vectors for every
combination COSE-HPKE registers, and against pyca/cryptography's own HPKE
where the two overlap.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, TypeAlias, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from ..errors import AuthenticationError

PublicKey: TypeAlias = (
    ec.EllipticCurvePublicKey | x25519.X25519PublicKey | x448.X448PublicKey
)
PrivateKey: TypeAlias = (
    ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey | x448.X448PrivateKey
)

MODE_BASE: Final = 0x00
MODE_PSK: Final = 0x01
MIN_PSK_LENGTH: Final = 32
MAX_INPUT_LENGTH: Final = 65_536
_VERSION: Final = b"HPKE-v1"


@dataclass(frozen=True, slots=True, eq=False)
class Kem:
    kem_id: int
    curve: ec.EllipticCurve | None
    montgomery: type[x25519.X25519PrivateKey] | type[x448.X448PrivateKey] | None
    hash: hashes.HashAlgorithm
    secret_length: int
    public_length: int

    def owns(self, key: object) -> bool:
        """Whether ``key`` (public or private) belongs to this KEM's group."""
        if self.curve is not None:
            return isinstance(
                key, ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey
            ) and isinstance(key.curve, type(self.curve))
        if self.montgomery is x25519.X25519PrivateKey:
            return isinstance(key, x25519.X25519PublicKey | x25519.X25519PrivateKey)
        return isinstance(key, x448.X448PublicKey | x448.X448PrivateKey)


@dataclass(frozen=True, slots=True, eq=False)
class Kdf:
    kdf_id: int
    hash: hashes.HashAlgorithm


@dataclass(frozen=True, slots=True, eq=False)
class Aead:
    aead_id: int
    cipher: type[AESGCM] | type[ChaCha20Poly1305]
    key_length: int


NONCE_LENGTH: Final = 12

P256: Final = Kem(0x0010, ec.SECP256R1(), None, hashes.SHA256(), 32, 65)
P384: Final = Kem(0x0011, ec.SECP384R1(), None, hashes.SHA384(), 48, 97)
P521: Final = Kem(0x0012, ec.SECP521R1(), None, hashes.SHA512(), 64, 133)
X25519: Final = Kem(0x0020, None, x25519.X25519PrivateKey, hashes.SHA256(), 32, 32)
X448: Final = Kem(0x0021, None, x448.X448PrivateKey, hashes.SHA512(), 64, 56)

HKDF_SHA256: Final = Kdf(0x0001, hashes.SHA256())
HKDF_SHA384: Final = Kdf(0x0002, hashes.SHA384())
HKDF_SHA512: Final = Kdf(0x0003, hashes.SHA512())

AES_128_GCM: Final = Aead(0x0001, AESGCM, 16)
AES_256_GCM: Final = Aead(0x0002, AESGCM, 32)
CHACHA20_POLY1305: Final = Aead(0x0003, ChaCha20Poly1305, 32)


def _extract(algorithm: hashes.HashAlgorithm, salt: bytes, ikm: bytes) -> bytes:
    # HKDF-Extract (RFC 5869): an empty salt is HashLen zero bytes, which
    # HMAC pads to the same key as the empty string.
    mac = hmac.HMAC(salt, algorithm)
    mac.update(ikm)
    return mac.finalize()


def _expand(
    algorithm: hashes.HashAlgorithm, prk: bytes, info: bytes, length: int
) -> bytes:
    return HKDFExpand(algorithm, length, info).derive(prk)


def _labeled_extract(
    algorithm: hashes.HashAlgorithm,
    suite_id: bytes,
    salt: bytes,
    label: bytes,
    ikm: bytes,
) -> bytes:
    return _extract(algorithm, salt, _VERSION + suite_id + label + ikm)


def _labeled_expand(
    algorithm: hashes.HashAlgorithm,
    suite_id: bytes,
    prk: bytes,
    label: bytes,
    info: bytes,
    length: int,
) -> bytes:
    labeled_info = length.to_bytes(2, "big") + _VERSION + suite_id + label + info
    return _expand(algorithm, prk, labeled_info, length)


def serialize_public_key(public_key: PublicKey) -> bytes:
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return public_key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
    return public_key.public_bytes_raw()


def deserialize_public_key(kem: Kem, data: bytes) -> PublicKey:
    """Load ``data`` as a public key of ``kem``, or raise ``ValueError``."""
    if len(data) != kem.public_length:
        raise ValueError("encapsulated key has the wrong length")
    if kem.curve is not None:
        if data[0] != 0x04:
            raise ValueError("encapsulated key is not an uncompressed point")
        return ec.EllipticCurvePublicKey.from_encoded_point(kem.curve, data)
    if kem.montgomery is x25519.X25519PrivateKey:
        return x25519.X25519PublicKey.from_public_bytes(data)
    return x448.X448PublicKey.from_public_bytes(data)


def generate_private_key(kem: Kem) -> PrivateKey:
    if kem.curve is not None:
        return ec.generate_private_key(kem.curve)
    if kem.montgomery is x25519.X25519PrivateKey:
        return x25519.X25519PrivateKey.generate()
    return x448.X448PrivateKey.generate()


def _dh(private_key: PrivateKey, public_key: PublicKey) -> bytes:
    """DH(sk, pk) for two keys of one group; ``ValueError`` on an all-zero result.

    Callers pass keys the KEM owns, so the casts only narrow. pyca/cryptography
    rejects an all-zero X25519 or X448 output and returns the NIST-curve
    x-coordinate at the full field width, as RFC 9180 section 7.1 requires.
    """
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return private_key.exchange(
            ec.ECDH(), cast(ec.EllipticCurvePublicKey, public_key)
        )
    if isinstance(private_key, x25519.X25519PrivateKey):
        return private_key.exchange(cast(x25519.X25519PublicKey, public_key))
    return private_key.exchange(cast(x448.X448PublicKey, public_key))


def _shared_secret(kem: Kem, dh: bytes, kem_context: bytes) -> bytes:
    suite_id = b"KEM" + kem.kem_id.to_bytes(2, "big")
    eae_prk = _labeled_extract(kem.hash, suite_id, b"", b"eae_prk", dh)
    return _labeled_expand(
        kem.hash, suite_id, eae_prk, b"shared_secret", kem_context, kem.secret_length
    )


def _key_schedule(
    kem: Kem,
    kdf: Kdf,
    aead: Aead,
    shared_secret: bytes,
    info: bytes,
    psk: bytes,
    psk_id: bytes,
) -> tuple[bytes, bytes]:
    mode = MODE_PSK if psk else MODE_BASE
    suite_id = (
        b"HPKE"
        + kem.kem_id.to_bytes(2, "big")
        + kdf.kdf_id.to_bytes(2, "big")
        + aead.aead_id.to_bytes(2, "big")
    )
    psk_id_hash = _labeled_extract(kdf.hash, suite_id, b"", b"psk_id_hash", psk_id)
    info_hash = _labeled_extract(kdf.hash, suite_id, b"", b"info_hash", info)
    context = bytes((mode,)) + psk_id_hash + info_hash
    secret = _labeled_extract(kdf.hash, suite_id, shared_secret, b"secret", psk)
    key = _labeled_expand(kdf.hash, suite_id, secret, b"key", context, aead.key_length)
    nonce = _labeled_expand(
        kdf.hash, suite_id, secret, b"base_nonce", context, NONCE_LENGTH
    )
    return key, nonce


def check_psk(psk: bytes | None, psk_id: bytes | None) -> tuple[bytes, bytes]:
    """RFC 9180 VerifyPSKInputs, with the section 9.5 entropy floor."""
    if (psk is None) != (psk_id is None):
        raise ValueError("psk and psk_id must be given together")
    if psk is None or psk_id is None:
        return b"", b""
    if len(psk) < MIN_PSK_LENGTH:
        raise ValueError(f"psk must be at least {MIN_PSK_LENGTH} bytes")
    if not psk_id:
        raise ValueError("psk_id must not be empty")
    return psk, psk_id


@dataclass(frozen=True, slots=True, eq=False)
class Suite:
    kem: Kem
    kdf: Kdf
    aead: Aead

    def seal(
        self,
        public_key: PublicKey,
        plaintext: bytes | memoryview,
        *,
        info: bytes,
        aad: bytes,
        psk: bytes = b"",
        psk_id: bytes = b"",
        ephemeral: PrivateKey | None = None,
    ) -> tuple[bytes, bytes]:
        """SealBase / SealPSK; returns ``(enc, ciphertext)``.

        ``ephemeral`` exists for known-answer tests only.
        """
        if not self.kem.owns(public_key):
            raise TypeError("public key does not belong to the suite's KEM")
        ephemeral_key = (
            generate_private_key(self.kem) if ephemeral is None else ephemeral
        )
        enc = serialize_public_key(ephemeral_key.public_key())
        recipient = serialize_public_key(public_key)
        shared = _shared_secret(
            self.kem, _dh(ephemeral_key, public_key), enc + recipient
        )
        key, nonce = _key_schedule(
            self.kem, self.kdf, self.aead, shared, info, psk, psk_id
        )
        return enc, self.aead.cipher(key).encrypt(nonce, plaintext, aad)

    def open(
        self,
        private_key: PrivateKey,
        enc: bytes,
        ciphertext: bytes,
        *,
        info: bytes,
        aad: bytes,
        psk: bytes = b"",
        psk_id: bytes = b"",
    ) -> bytes:
        """OpenBase / OpenPSK; ``AuthenticationError`` on any failure."""
        if not self.kem.owns(private_key):
            raise TypeError("private key does not belong to the suite's KEM")
        try:
            ephemeral = deserialize_public_key(self.kem, enc)
            dh = _dh(private_key, ephemeral)
        except ValueError:
            raise AuthenticationError() from None
        recipient = serialize_public_key(private_key.public_key())
        shared = _shared_secret(self.kem, dh, enc + recipient)
        key, nonce = _key_schedule(
            self.kem, self.kdf, self.aead, shared, info, psk, psk_id
        )
        try:
            return self.aead.cipher(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise AuthenticationError() from None


__all__: list[str] = []
