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

The provider performs no I/O, reads no environment, and depends only on
pyca/cryptography. Public keys travel as ``cs4hpke1-<kem>:<base64url>`` text;
private keys are standard PKCS #8 (for example from
``openssl genpkey -algorithm X25519``).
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
from typing import Final, TypeAlias

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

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

PublicKey: TypeAlias = x25519.X25519PublicKey | ec.EllipticCurvePublicKey
PrivateKey: TypeAlias = x25519.X25519PrivateKey | ec.EllipticCurvePrivateKey

DEFAULT_PROVIDER_ID: Final = "cryptography-suite.hpke"

_TEXT_PREFIX: Final = "cs4hpke1-"
_VERSION_LABEL: Final = b"cryptography-suite/v4 hpke public key\x00"
_INFO_LABEL: Final = b"cryptography-suite/v4 hpke wrap\x00"
_MAX_PEM_BYTES: Final = 16 * 1024
_MAX_TEXT_LENGTH: Final = 512


class HpkeKem(StrEnum):
    """Supported key-encapsulation mechanisms."""

    X25519 = "x25519"
    """DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256 and AES-256-GCM."""

    P384 = "p384"
    """DHKEM(P-384, HKDF-SHA384) with HKDF-SHA384 and AES-256-GCM."""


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
}


def _public_kem(public_key: object) -> HpkeKem:
    if isinstance(public_key, x25519.X25519PublicKey):
        return HpkeKem.X25519
    if isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(
        public_key.curve, ec.SECP384R1
    ):
        return HpkeKem.P384
    raise TypeError("public key must be X25519 or EC P-384")


def _private_kem(private_key: object) -> HpkeKem:
    if isinstance(private_key, x25519.X25519PrivateKey):
        return HpkeKem.X25519
    if isinstance(private_key, ec.EllipticCurvePrivateKey) and isinstance(
        private_key.curve, ec.SECP384R1
    ):
        return HpkeKem.P384
    raise TypeError("private key must be X25519 or EC P-384")


def _raw_public(public_key: PublicKey) -> bytes:
    if isinstance(public_key, x25519.X25519PublicKey):
        return public_key.public_bytes_raw()
    return public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def generate_private_key(kem: HpkeKem = HpkeKem.X25519) -> PrivateKey:
    """Return a new private key for ``kem`` from the operating system CSPRNG."""
    if kem is HpkeKem.X25519:
        return x25519.X25519PrivateKey.generate()
    if kem is HpkeKem.P384:
        return ec.generate_private_key(ec.SECP384R1())
    raise TypeError("kem must be an HpkeKem")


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
    try:
        if kem is HpkeKem.X25519:
            return x25519.X25519PublicKey.from_public_bytes(raw)
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw)
    except ValueError:
        raise ValueError("not an HPKE public key") from None


def load_private_key_pem(data: bytes, *, password: bytes | None = None) -> PrivateKey:
    """Load an X25519 or P-384 PKCS #8 PEM private key."""
    if not isinstance(data, bytes):
        raise TypeError("private key PEM must be bytes")
    if len(data) > _MAX_PEM_BYTES:
        raise ValueError("private key PEM is too large")
    try:
        key = serialization.load_pem_private_key(data, password=password)
    except (TypeError, ValueError, UnsupportedAlgorithm):
        # The library's message can describe the password or the key; it is
        # replaced rather than chained.
        raise ValueError("not a usable private key") from None
    if isinstance(key, x25519.X25519PrivateKey) or (
        isinstance(key, ec.EllipticCurvePrivateKey)
        and isinstance(key.curve, ec.SECP384R1)
    ):
        return key
    raise ValueError("private key must be X25519 or EC P-384")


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
    public_key: PublicKey
    private_key: PrivateKey | None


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
        return self._add(key_id, _Entry(kem, public_key, None))

    def add_identity(self, key_id: str, private_key: PrivateKey) -> KeyRef:
        """Register a private key: this provider can wrap to it and unwrap."""
        kem = _private_kem(private_key)
        return self._add(key_id, _Entry(kem, private_key.public_key(), private_key))

    def _add(self, key_id: str, entry: _Entry) -> KeyRef:
        version = key_version(entry.public_key)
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
    "PrivateKey",
    "PublicKey",
    "generate_private_key",
    "key_version",
    "load_private_key_pem",
    "load_public_key_text",
    "public_key_text",
]
