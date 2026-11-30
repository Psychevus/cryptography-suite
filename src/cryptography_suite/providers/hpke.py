"""HPKE (RFC 9180) public-key recipients for envelope data keys.

An HPKE recipient wraps the envelope's data key to a public key. Sealing needs
only the public key, so producers (log shippers, edge devices, batch jobs)
hold nothing that can decrypt; only the holder of the private key can open.
Together with a KMS primary key this is the recommended escrow and
break-glass recipient (RFC-0011, RFC-0012), and on its own it protects data
for an offline or air-gapped reader with no key service at all.

Keys are grouped by a caller-chosen logical ``key_id``. Each public key is an
immutable version named by its fingerprint, so rotation means adding a new
key pair under the same ``key_id``; the most recently added version is the
one ``describe_key`` resolves when no version is given.

Each wrap is bound to the recipient's algorithm, key identifier, version, and
the envelope's protected header through the HPKE ``info`` input, so a wrapped
key cannot be moved to another envelope, key, or version.

Post-quantum hybrid recipients (RFC-0017) pair ML-KEM (FIPS 203) with a
classical key in one HPKE KEM, so a wrapped data key stays confidential while
either component holds: data recorded today is protected against a future
quantum computer ("harvest now, decrypt later") without trusting ML-KEM
alone. They need a pyca/cryptography backend that implements ML-KEM; see
:func:`post_quantum_available`.

The provider performs no I/O, reads no environment, and depends only on
pyca/cryptography. Public keys travel as ``cs4hpke1-<kem>:<base64url>`` text;
private keys are standard PKCS #8 (for example from
``openssl genpkey -algorithm X25519``). A hybrid private key is a PEM bundle
of its two PKCS #8 keys, the ML-KEM key and the classical key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final, TypeAlias, cast

from cryptography.exceptions import InternalError, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _backend
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

from .._internal.secrets import SecretBytes
from .._internal.validation import validate_provider_id
from ..errors import AuthenticationError, ErrorCode, ProviderError
from .base import ReadOnlySecret, SecretBuffer
from .models import (
    KeyCapability,
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)

DEFAULT_PROVIDER_ID: Final = "cryptography-suite.hpke"

_TEXT_PREFIX: Final = "cs4hpke1-"
_VERSION_LABEL: Final = b"cryptography-suite/v4 hpke public key\x00"
_INFO_LABEL: Final = b"cryptography-suite/v4 hpke wrap\x00"
_MAX_PEM_BYTES: Final = 16 * 1024
_MAX_TEXT_LENGTH: Final = 4096
_PEM_BEGIN: Final = b"-----BEGIN "


class HpkeKem(StrEnum):
    """Supported key-encapsulation mechanisms."""

    X25519 = "x25519"
    """DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256 and AES-256-GCM."""

    P384 = "p384"
    """DHKEM(P-384, HKDF-SHA384) with HKDF-SHA384 and AES-256-GCM."""

    MLKEM768_X25519 = "mlkem768-x25519"
    """Hybrid ML-KEM-768 + X25519 (X-Wing) with HKDF-SHA256 and AES-256-GCM."""

    MLKEM1024_P384 = "mlkem1024-p384"
    """Hybrid ML-KEM-1024 + P-384 with HKDF-SHA384 and AES-256-GCM."""


MlKemPublicKey: TypeAlias = mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey
MlKemPrivateKey: TypeAlias = mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey
ClassicalPublicKey: TypeAlias = x25519.X25519PublicKey | ec.EllipticCurvePublicKey
ClassicalPrivateKey: TypeAlias = x25519.X25519PrivateKey | ec.EllipticCurvePrivateKey


@dataclass(frozen=True)
class _HybridParts:
    public_type: type[mlkem.MLKEM768PublicKey] | type[mlkem.MLKEM1024PublicKey]
    private_type: type[mlkem.MLKEM768PrivateKey] | type[mlkem.MLKEM1024PrivateKey]
    public_size: int
    classical: HpkeKem


_HYBRID_PARTS: Final = {
    HpkeKem.MLKEM768_X25519: _HybridParts(
        mlkem.MLKEM768PublicKey, mlkem.MLKEM768PrivateKey, 1184, HpkeKem.X25519
    ),
    HpkeKem.MLKEM1024_P384: _HybridParts(
        mlkem.MLKEM1024PublicKey, mlkem.MLKEM1024PrivateKey, 1568, HpkeKem.P384
    ),
}


def post_quantum_available() -> bool:
    """Whether the linked pyca/cryptography backend implements ML-KEM.

    Hybrid keys can be generated, loaded, and used only when this is true.
    """
    return bool(_backend.mlkem_supported())


def _require_post_quantum() -> None:
    if not post_quantum_available():
        raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)


def _classical_public_kem(public_key: object) -> HpkeKem | None:
    if isinstance(public_key, x25519.X25519PublicKey):
        return HpkeKem.X25519
    if isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(
        public_key.curve, ec.SECP384R1
    ):
        return HpkeKem.P384
    return None


def _classical_private_kem(private_key: object) -> HpkeKem | None:
    if isinstance(private_key, x25519.X25519PrivateKey):
        return HpkeKem.X25519
    if isinstance(private_key, ec.EllipticCurvePrivateKey) and isinstance(
        private_key.curve, ec.SECP384R1
    ):
        return HpkeKem.P384
    return None


def _hybrid_kem(
    mlkem_key: object, classical: HpkeKem | None, *, private: bool
) -> HpkeKem:
    for kem, parts in _HYBRID_PARTS.items():
        expected = parts.private_type if private else parts.public_type
        if isinstance(mlkem_key, expected) and classical is parts.classical:
            return kem
    raise TypeError(
        "a hybrid key pairs ML-KEM-768 with X25519 or ML-KEM-1024 with EC P-384"
    )


class HybridPublicKey:
    """A post-quantum hybrid public key: an ML-KEM key and a classical key.

    The pairings are ML-KEM-768 with X25519 and ML-KEM-1024 with EC P-384.
    """

    __slots__ = ("_classical_key", "_kem", "_mlkem_key")

    def __init__(
        self,
        mlkem_key: MlKemPublicKey,
        classical_key: ClassicalPublicKey,
    ) -> None:
        self._kem = _hybrid_kem(
            mlkem_key, _classical_public_kem(classical_key), private=False
        )
        self._mlkem_key = mlkem_key
        self._classical_key = classical_key

    @property
    def kem(self) -> HpkeKem:
        return self._kem

    @property
    def mlkem_key(self) -> MlKemPublicKey:
        return self._mlkem_key

    @property
    def classical_key(self) -> ClassicalPublicKey:
        return self._classical_key

    def __repr__(self) -> str:
        return f"HybridPublicKey(kem={self._kem.value!r})"


class HybridPrivateKey:
    """A post-quantum hybrid private key: an ML-KEM key and a classical key."""

    __slots__ = ("_classical_key", "_kem", "_mlkem_key")

    def __init__(
        self,
        mlkem_key: MlKemPrivateKey,
        classical_key: ClassicalPrivateKey,
    ) -> None:
        self._kem = _hybrid_kem(
            mlkem_key, _classical_private_kem(classical_key), private=True
        )
        self._mlkem_key = mlkem_key
        self._classical_key = classical_key

    @property
    def kem(self) -> HpkeKem:
        return self._kem

    @property
    def mlkem_key(self) -> MlKemPrivateKey:
        return self._mlkem_key

    @property
    def classical_key(self) -> ClassicalPrivateKey:
        return self._classical_key

    def public_key(self) -> HybridPublicKey:
        return HybridPublicKey(
            self._mlkem_key.public_key(), self._classical_key.public_key()
        )

    def __repr__(self) -> str:
        return f"HybridPrivateKey(kem={self._kem.value!r})"


PublicKey: TypeAlias = ClassicalPublicKey | HybridPublicKey
PrivateKey: TypeAlias = ClassicalPrivateKey | HybridPrivateKey
_SuitePublicKey: TypeAlias = (
    ClassicalPublicKey | hpke.MLKEM768X25519PublicKey | hpke.MLKEM1024P384PublicKey
)
_SuitePrivateKey: TypeAlias = (
    ClassicalPrivateKey | hpke.MLKEM768X25519PrivateKey | hpke.MLKEM1024P384PrivateKey
)


@dataclass(frozen=True)
class _Spec:
    kem_id: int
    algorithm: str
    suite: hpke.Suite


_SPECS: Final = {
    HpkeKem.X25519: _Spec(
        kem_id=0x0020,
        algorithm="cs4-hpke-x25519-hkdf-sha256-aes-256-gcm",
        suite=hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM),
    ),
    HpkeKem.P384: _Spec(
        kem_id=0x0011,
        algorithm="cs4-hpke-p384-hkdf-sha384-aes-256-gcm",
        suite=hpke.Suite(hpke.KEM.P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM),
    ),
    # KEM identifiers are the IANA HPKE registry's: 0x647A is X-Wing, the
    # ML-KEM-768 + X25519 combination, and 0x0051 is MLKEM1024-P384.
    HpkeKem.MLKEM768_X25519: _Spec(
        kem_id=0x647A,
        algorithm="cs4-hpke-mlkem768-x25519-hkdf-sha256-aes-256-gcm",
        suite=hpke.Suite(
            hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM
        ),
    ),
    HpkeKem.MLKEM1024_P384: _Spec(
        kem_id=0x0051,
        algorithm="cs4-hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm",
        suite=hpke.Suite(
            hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM
        ),
    ),
}


def _public_kem(public_key: object) -> HpkeKem:
    if isinstance(public_key, HybridPublicKey):
        return public_key.kem
    kem = _classical_public_kem(public_key)
    if kem is None:
        raise TypeError("public key must be X25519, EC P-384, or a HybridPublicKey")
    return kem


def _private_kem(private_key: object) -> HpkeKem:
    if isinstance(private_key, HybridPrivateKey):
        return private_key.kem
    kem = _classical_private_kem(private_key)
    if kem is None:
        raise TypeError("private key must be X25519, EC P-384, or a HybridPrivateKey")
    return kem


def _raw_public(public_key: PublicKey) -> bytes:
    if isinstance(public_key, HybridPublicKey):
        return public_key.mlkem_key.public_bytes_raw() + _raw_public(
            public_key.classical_key
        )
    if isinstance(public_key, x25519.X25519PublicKey):
        return public_key.public_bytes_raw()
    return public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def _check_classical(public_key: ClassicalPublicKey) -> ClassicalPublicKey:
    """Refuse an X25519 key of low order: every sender would share one secret."""
    if isinstance(public_key, x25519.X25519PublicKey):
        try:
            x25519.X25519PrivateKey.generate().exchange(public_key)
        except ValueError:
            raise ValueError(
                "an X25519 public key of low order is not usable"
            ) from None
    return public_key


def _classical_from_raw(kem: HpkeKem, raw: bytes) -> ClassicalPublicKey:
    if kem is HpkeKem.X25519:
        return _check_classical(x25519.X25519PublicKey.from_public_bytes(raw))
    # Only the uncompressed point: one spelling per key (RFC-0035 PROV-6).
    if len(raw) != 97 or raw[0] != 4:
        raise ValueError("an EC P-384 public key must be an uncompressed point")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw)


def _hpke_public(public_key: PublicKey) -> _SuitePublicKey:
    """The key object pyca/cryptography's HPKE suite expects."""
    if not isinstance(public_key, HybridPublicKey):
        return public_key
    # The constructor validated the pairing, so the casts only narrow.
    if public_key.kem is HpkeKem.MLKEM768_X25519:
        return hpke.MLKEM768X25519PublicKey(
            cast(mlkem.MLKEM768PublicKey, public_key.mlkem_key),
            cast(x25519.X25519PublicKey, public_key.classical_key),
        )
    return hpke.MLKEM1024P384PublicKey(
        cast(mlkem.MLKEM1024PublicKey, public_key.mlkem_key),
        cast(ec.EllipticCurvePublicKey, public_key.classical_key),
    )


def _hpke_private(private_key: PrivateKey) -> _SuitePrivateKey:
    if not isinstance(private_key, HybridPrivateKey):
        return private_key
    if private_key.kem is HpkeKem.MLKEM768_X25519:
        return hpke.MLKEM768X25519PrivateKey(
            cast(mlkem.MLKEM768PrivateKey, private_key.mlkem_key),
            cast(x25519.X25519PrivateKey, private_key.classical_key),
        )
    return hpke.MLKEM1024P384PrivateKey(
        cast(mlkem.MLKEM1024PrivateKey, private_key.mlkem_key),
        cast(ec.EllipticCurvePrivateKey, private_key.classical_key),
    )


def generate_private_key(kem: HpkeKem = HpkeKem.X25519) -> PrivateKey:
    """Return a new private key for ``kem`` from the operating system CSPRNG.

    Hybrid kems raise ``ProviderError(CAPABILITY_UNSUPPORTED)`` when the
    backend has no ML-KEM.
    """
    if kem is HpkeKem.X25519:
        return x25519.X25519PrivateKey.generate()
    if kem is HpkeKem.P384:
        return ec.generate_private_key(ec.SECP384R1())
    if kem not in _HYBRID_PARTS:
        raise TypeError("kem must be an HpkeKem")
    _require_post_quantum()
    parts = _HYBRID_PARTS[kem]
    classical = cast(ClassicalPrivateKey, generate_private_key(parts.classical))
    return HybridPrivateKey(parts.private_type.generate(), classical)


def key_version(public_key: PublicKey) -> str:
    """Return the immutable version identifier (fingerprint) of a public key."""
    kem = _public_kem(public_key)
    digest = hashlib.sha256(
        _VERSION_LABEL + struct.pack(">H", _SPECS[kem].kem_id) + _raw_public(public_key)
    ).hexdigest()
    return f"{kem.value}-{digest}"


def public_key_text(public_key: PublicKey) -> str:
    """Encode a public key as shareable ``cs4hpke1-<kem>:<base64url>`` text."""
    kem = _public_kem(public_key)
    encoded = base64.urlsafe_b64encode(_raw_public(public_key)).rstrip(b"=")
    return f"{_TEXT_PREFIX}{kem.value}:{encoded.decode('ascii')}"


def load_public_key_text(text: str) -> PublicKey:
    """Decode the text produced by :func:`public_key_text`."""
    if type(text) is not str:
        raise TypeError("public key text must be a string")
    if len(text) > _MAX_TEXT_LENGTH or not text.startswith(_TEXT_PREFIX):
        raise ValueError("not an HPKE public key")
    kem_name, separator, payload = text[len(_TEXT_PREFIX) :].partition(":")
    try:
        kem = HpkeKem(kem_name)
    except ValueError:
        raise ValueError("unsupported HPKE key type") from None
    if not separator or not payload.isascii():
        raise ValueError("not an HPKE public key")
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    except binascii.Error:
        raise ValueError("not an HPKE public key") from None
    # Canonical text only: a second spelling of the same key is rejected.
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != payload:
        raise ValueError("not an HPKE public key")
    if kem not in _HYBRID_PARTS:
        try:
            return _classical_from_raw(kem, raw)
        except ValueError:
            raise ValueError("not an HPKE public key") from None
    _require_post_quantum()
    parts = _HYBRID_PARTS[kem]
    try:
        return HybridPublicKey(
            parts.public_type.from_public_bytes(raw[: parts.public_size]),
            _classical_from_raw(parts.classical, raw[parts.public_size :]),
        )
    except ValueError:
        raise ValueError("not an HPKE public key") from None


def _load_pem_part(data: bytes, password: bytes | None) -> object:
    try:
        return serialization.load_pem_private_key(data, password=password)
    except (TypeError, ValueError, UnsupportedAlgorithm, InternalError):
        # The library's message can describe the password or the key; it is
        # replaced rather than chained. OpenSSL reports a raw key of the wrong
        # length (X25519, Ed25519) as an internal error, found by fuzzing.
        raise ValueError("not a usable private key") from None


def load_private_key_pem(data: bytes, *, password: bytes | None = None) -> PrivateKey:
    """Load a PKCS #8 PEM private key.

    One X25519 or EC P-384 key is a classical identity. A bundle of exactly
    two keys, an ML-KEM key and its classical partner in either order, is a
    hybrid identity; an encrypted bundle uses one password for both keys.
    """
    if not isinstance(data, bytes):
        raise TypeError("private key PEM must be bytes")
    if len(data) > _MAX_PEM_BYTES:
        raise ValueError("private key PEM is too large")
    second = data.find(_PEM_BEGIN, data.find(_PEM_BEGIN) + 1)
    if second < 0:
        key = _load_pem_part(data, password)
        if _classical_private_kem(key) is None:
            raise ValueError("private key must be X25519, EC P-384, or a hybrid pair")
        return cast(ClassicalPrivateKey, key)
    if data.find(_PEM_BEGIN, second + 1) >= 0:
        raise ValueError("a private key bundle holds at most two keys")
    first_key = _load_pem_part(data[:second], password)
    second_key = _load_pem_part(data[second:], password)
    if isinstance(second_key, mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey):
        first_key, second_key = second_key, first_key
    try:
        # The constructor checks both types and their pairing.
        return HybridPrivateKey(
            cast(MlKemPrivateKey, first_key), cast(ClassicalPrivateKey, second_key)
        )
    except TypeError:
        raise ValueError(
            "private key must be X25519, EC P-384, or a hybrid pair"
        ) from None


def private_key_pem(private_key: PrivateKey, *, password: bytes | None = None) -> bytes:
    """Encode ``private_key`` as PKCS #8 PEM, encrypted when ``password`` is set.

    A hybrid key becomes the two-key bundle :func:`load_private_key_pem`
    reads. Keep the result secret: it is the decryption capability.
    """
    _private_kem(private_key)
    encryption: serialization.KeySerializationEncryption = (
        serialization.NoEncryption()
        if password is None
        else serialization.BestAvailableEncryption(password)
    )
    parts = (
        (private_key.mlkem_key, private_key.classical_key)
        if isinstance(private_key, HybridPrivateKey)
        else (private_key,)
    )
    return b"".join(
        part.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
        )
        for part in parts
    )


def _binding_info(
    spec: _Spec,
    key_id: str,
    version: str,
    binding: bytes,
) -> bytes:
    digest = hashlib.sha256(_INFO_LABEL)
    for part in (
        spec.algorithm.encode("ascii"),
        key_id.encode("utf-8"),
        version.encode("ascii"),
        hashlib.sha256(binding).digest(),
    ):
        digest.update(struct.pack(">I", len(part)))
        digest.update(part)
    return _INFO_LABEL + digest.digest()


@dataclass(frozen=True)
class _Entry:
    kem: HpkeKem
    public_key: _SuitePublicKey
    private_key: _SuitePrivateKey | None


class HpkeRecipientProvider:
    """A thread-safe ``KeyProvider`` that wraps data keys with HPKE."""

    def __init__(self, *, provider_id: str = DEFAULT_PROVIDER_ID) -> None:
        self._provider_id = validate_provider_id(provider_id)
        self._lock = threading.Lock()
        self._keys: dict[str, dict[str, _Entry]] = {}

    def __repr__(self) -> str:
        with self._lock:
            count = sum(len(versions) for versions in self._keys.values())
        return f"HpkeRecipientProvider(provider_id={self._provider_id!r}, keys={count})"

    @property
    def provider_id(self) -> str:
        return self._provider_id

    # ------------------------------------------------------------------
    # Key registration

    def add_recipient(self, key_id: str, public_key: PublicKey) -> KeyRef:
        """Register a public key: this provider can wrap to it, not unwrap."""
        kem = _public_kem(public_key)
        _check_classical(
            public_key.classical_key
            if isinstance(public_key, HybridPublicKey)
            else public_key
        )
        return self._add(
            key_id, key_version(public_key), _Entry(kem, _hpke_public(public_key), None)
        )

    def add_identity(self, key_id: str, private_key: PrivateKey) -> KeyRef:
        """Register a private key: this provider can wrap to it and unwrap."""
        kem = _private_kem(private_key)
        public_key = private_key.public_key()
        return self._add(
            key_id,
            key_version(public_key),
            _Entry(kem, _hpke_public(public_key), _hpke_private(private_key)),
        )

    def _add(self, key_id: str, version: str, entry: _Entry) -> KeyRef:
        reference = KeyRef(self._provider_id, key_id, version)
        with self._lock:
            versions = self._keys.setdefault(key_id, {})
            existing = versions.get(version)
            # Re-adding a version keeps its place; it may only gain the
            # private key, never lose it.
            if existing is None or entry.private_key is not None:
                versions[version] = entry
        return reference

    def _entry(self, key_id: str, version: str) -> _Entry:
        with self._lock:
            entry = self._keys.get(key_id, {}).get(version)
        if entry is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        return entry

    # ------------------------------------------------------------------
    # KeyProvider protocol

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        with self._lock:
            versions = self._keys.get(key.key_id, {})
            version = key.version
            if version is None and versions:
                version = next(reversed(versions))
        if version is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        entry = self._entry(key.key_id, version)
        capabilities = {KeyCapability.WRAP}
        if entry.private_key is not None:
            capabilities.add(KeyCapability.UNWRAP)
        return KeyDescription(
            key=KeyRef(self._provider_id, key.key_id, version),
            capabilities=frozenset(capabilities),
            state=ProviderKeyState.ENABLED,
            observed_at=datetime.now(UTC),
        )

    def wrap_data_key(
        self,
        data_key: ReadOnlySecret,
        *,
        key: KeyRef,
        binding: bytes,
        request: ProviderRequest,
    ) -> WrappedKey:
        del request
        if key.provider_id != self._provider_id or key.version is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        entry = self._entry(key.key_id, key.version)
        spec = _SPECS[entry.kem]
        view = data_key.readonly_view()
        try:
            opaque = spec.suite.encrypt(
                view,
                entry.public_key,
                info=_binding_info(spec, key.key_id, key.version, binding),
            )
        finally:
            view.release()
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=key.version,
            wrapping_algorithm=spec.algorithm,
            opaque_bytes=opaque,
            metadata={},
        )

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        del request
        if wrapped_key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        entry = self._entry(wrapped_key.key_id, wrapped_key.version)
        spec = _SPECS[entry.kem]
        if (
            entry.private_key is None
            or wrapped_key.wrapping_algorithm != spec.algorithm
        ):
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        try:
            data_key = spec.suite.decrypt(
                wrapped_key.opaque_bytes,
                entry.private_key,
                info=_binding_info(
                    spec, wrapped_key.key_id, wrapped_key.version, binding
                ),
            )
        except InvalidTag:
            raise AuthenticationError() from None
        return SecretBytes(data_key)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        return ProviderHealth(
            provider_id=self._provider_id,
            status=ProviderHealthStatus.HEALTHY,
            observed_at=datetime.now(UTC),
        )


__all__ = [
    "DEFAULT_PROVIDER_ID",
    "HpkeKem",
    "HpkeRecipientProvider",
    "HybridPrivateKey",
    "HybridPublicKey",
    "PrivateKey",
    "PublicKey",
    "generate_private_key",
    "key_version",
    "load_private_key_pem",
    "load_public_key_text",
    "post_quantum_available",
    "private_key_pem",
    "public_key_text",
]
