"""Quorum recipients: k-of-n split knowledge and dual control (RFC-0021).

A quorum recipient protects the data key so that no single custodian can
recover it, the "split knowledge and dual control" that key-management
standards such as PCI DSS require for recovery keys. The data key is split
with Shamir secret sharing over GF(2^8) into ``n`` shares; any ``threshold``
of them reconstruct it, and fewer reveal nothing about it. Each share is
wrapped with HPKE (RFC-0012) to one custodian's public key, classical or
post-quantum hybrid (RFC-0017), and bound to the envelope header, the quorum
version, and its own share index, so shares cannot be moved between
envelopes, quorums, or positions. A tag keyed from the data key covers the
whole wrapped structure, so after recovery every share, including the ones
recovery did not need, is authenticated, and a wrong reconstruction is
detected.

Sealing needs only the custodians' public keys. Recovery registers at least
``threshold`` custodian private keys (for example in a recovery ceremony
where each custodian unlocks their own key) with :meth:`add_custodian_identity`.
A quorum version names its threshold and custodian set; changing either is a
new version under the same ``key_id``, and ``rewrap`` moves envelopes to it.

The GF(2^8) arithmetic uses table lookups; it runs only when sealing and in
recovery, on secret-independent share coordinates, and is not intended for
use where an attacker can time those operations at fine grain.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from .._internal.secrets import SecretBytes
from .._internal.validation import validate_provider_id
from ..errors import AuthenticationError, ErrorCode, ProviderError
from .base import ReadOnlySecret, SecretBuffer
from .hpke import (
    _SPECS,
    HpkeRecipientProvider,
    PrivateKey,
    PublicKey,
    _private_kem,
    _public_kem,
    key_version,
)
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

DEFAULT_PROVIDER_ID: Final = "cryptography-suite.quorum"
WRAPPING_ALGORITHM: Final = "cs4-quorum-shamir-gf256-hpke"
MAX_CUSTODIANS: Final = 16

_FORMAT_VERSION: Final = 1
_SHARE_PROVIDER_ID: Final = "cryptography-suite.quorum-share"
_VERSION_LABEL: Final = b"cryptography-suite/v4 quorum key\x00"
_SHARE_LABEL: Final = b"cryptography-suite/v4 quorum share\x00"
_INTEGRITY_LABEL: Final = b"cryptography-suite/v4 quorum integrity\x00"
_TAG_LENGTH: Final = 32
_MAX_SHARE_BYTES: Final = 8 * 1024


# ---------------------------------------------------------------------------
# GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 and generator 3.


def _tables() -> tuple[tuple[int, ...], tuple[int, ...]]:
    exp = [0] * 510
    log = [0] * 256
    value = 1
    for power in range(255):
        exp[power] = exp[power + 255] = value
        log[value] = power
        doubled = value << 1
        if doubled & 0x100:
            doubled ^= 0x11B
        value ^= doubled  # multiply by the generator 3 = x + 1
    return tuple(exp), tuple(log)


_EXP, _LOG = _tables()


def _mul(left: int, right: int) -> int:
    if left == 0 or right == 0:
        return 0
    return _EXP[_LOG[left] + _LOG[right]]


def _div(left: int, right: int) -> int:
    """``left / right`` for nonzero operands (all callers guarantee it)."""
    return _EXP[(_LOG[left] - _LOG[right]) % 255]


def split_secret(secret: bytes, *, threshold: int, count: int) -> list[bytearray]:
    """Shamir-split ``secret``; share ``i`` (0-based) is the polynomial at ``i+1``.

    Callers own the returned buffers and should wipe them after use.
    """
    if not 2 <= threshold <= count <= MAX_CUSTODIANS:
        raise ValueError("need 2 <= threshold <= count <= 16")
    shares = [bytearray(len(secret)) for _ in range(count)]
    for position, value in enumerate(secret):
        coefficients = bytearray(secrets.token_bytes(threshold - 1))
        try:
            for index, share in enumerate(shares):
                x = index + 1
                y = 0
                for coefficient in reversed(coefficients):
                    y = _mul(y, x) ^ coefficient
                share[position] = _mul(y, x) ^ value
        finally:
            coefficients[:] = bytes(len(coefficients))
    return shares


def combine_shares(points: Sequence[tuple[int, bytes | bytearray]]) -> bytearray:
    """Interpolate at zero from ``(x, share)`` points with distinct nonzero ``x``."""
    xs = [x for x, _ in points]
    if (
        len(points) < 2
        or len(set(xs)) != len(xs)
        or not all(type(x) is int and 1 <= x <= 255 for x in xs)
        or len({len(share) for _, share in points}) != 1
    ):
        raise ValueError("need two or more equal-length shares at distinct points")
    secret = bytearray(len(points[0][1]))
    for x_i, share in points:
        basis = 1
        for x_j in xs:
            if x_j != x_i:
                basis = _mul(basis, _div(x_j, x_j ^ x_i))
        for position, value in enumerate(share):
            secret[position] ^= _mul(basis, value)
    return secret


# ---------------------------------------------------------------------------
# Provider


@dataclass(frozen=True)
class _Quorum:
    threshold: int
    custodians: tuple[str, ...]  # HPKE key fingerprints, in share order
    algorithms: tuple[str, ...]


def _quorum_version(threshold: int, custodians: Sequence[str]) -> str:
    digest = hashlib.sha256(_VERSION_LABEL)
    digest.update(struct.pack(">BB", threshold, len(custodians)))
    for fingerprint in custodians:
        encoded = fingerprint.encode("ascii")
        digest.update(struct.pack(">H", len(encoded)) + encoded)
    return f"q{threshold}of{len(custodians)}-{digest.hexdigest()}"


def _share_binding(
    provider_id: str, key: KeyRef, version: str, index: int, binding: bytes
) -> bytes:
    parts = (
        provider_id.encode("ascii"),
        key.key_id.encode("utf-8"),
        version.encode("ascii"),
        struct.pack(">B", index + 1),
        hashlib.sha256(binding).digest(),
    )
    return _SHARE_LABEL + b"".join(
        struct.pack(">I", len(part)) + part for part in parts
    )


def _integrity_tag(data_key: bytes | bytearray, body: bytes, binding: bytes) -> bytes:
    """HMAC-SHA-256 over the wrapped structure under a key derived from the DEK."""
    key = hmac.new(bytes(data_key), _INTEGRITY_LABEL, hashlib.sha256).digest()
    return hmac.new(
        key, hashlib.sha256(binding).digest() + body, hashlib.sha256
    ).digest()


class QuorumRecipientProvider:
    """A thread-safe ``KeyProvider`` that needs ``threshold`` of ``n`` custodians."""

    def __init__(self, *, provider_id: str = DEFAULT_PROVIDER_ID) -> None:
        self._provider_id = validate_provider_id(provider_id)
        self._shares = HpkeRecipientProvider(provider_id=_SHARE_PROVIDER_ID)
        self._lock = threading.Lock()
        self._quorums: dict[str, dict[str, _Quorum]] = {}
        self._identities: set[str] = set()

    def __repr__(self) -> str:
        with self._lock:
            count = sum(len(versions) for versions in self._quorums.values())
            identities = len(self._identities)
        return (
            f"QuorumRecipientProvider(provider_id={self._provider_id!r}, "
            f"quorums={count}, custodian_identities={identities})"
        )

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def add_quorum(
        self, key_id: str, custodians: Sequence[PublicKey], *, threshold: int
    ) -> KeyRef:
        """Register a quorum version; the newest one is what ``key_id`` names."""
        if isinstance(custodians, str | bytes) or not isinstance(custodians, Sequence):
            raise TypeError("custodians must be a sequence of public keys")
        if type(threshold) is not int:
            raise TypeError("threshold must be an integer")
        if not 2 <= threshold <= len(custodians) <= MAX_CUSTODIANS:
            raise ValueError("need 2 <= threshold <= custodians <= 16")
        fingerprints = tuple(key_version(public_key) for public_key in custodians)
        if len(set(fingerprints)) != len(fingerprints):
            raise ValueError("custodians must be distinct keys")
        algorithms = tuple(
            _SPECS[_public_kem(public_key)].algorithm for public_key in custodians
        )
        version = _quorum_version(threshold, fingerprints)
        reference = KeyRef(self._provider_id, key_id, version)
        for fingerprint, public_key in zip(fingerprints, custodians, strict=True):
            self._shares.add_recipient(fingerprint, public_key)
        with self._lock:
            versions = self._quorums.setdefault(key_id, {})
            versions.pop(version, None)
            versions[version] = _Quorum(threshold, fingerprints, algorithms)
        return reference

    def add_custodian_identity(self, private_key: PrivateKey) -> str:
        """Make one custodian's private key available for recovery.

        Returns the custodian's fingerprint. Any quorum that includes the
        custodian can use it.
        """
        _private_kem(private_key)
        fingerprint = key_version(private_key.public_key())
        self._shares.add_identity(fingerprint, private_key)
        with self._lock:
            self._identities.add(fingerprint)
        return fingerprint

    def _quorum(self, key_id: str, version: str | None) -> tuple[str, _Quorum]:
        with self._lock:
            versions = self._quorums.get(key_id, {})
            if version is None and versions:
                version = next(reversed(versions))
            quorum = versions.get(version) if version is not None else None
        if version is None or quorum is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        return version, quorum

    def _available(self, quorum: _Quorum) -> list[int]:
        with self._lock:
            return [
                index
                for index, fingerprint in enumerate(quorum.custodians)
                if fingerprint in self._identities
            ]

    # ------------------------------------------------------------------
    # KeyProvider protocol

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        version, quorum = self._quorum(key.key_id, key.version)
        capabilities = {KeyCapability.WRAP}
        if len(self._available(quorum)) >= quorum.threshold:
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
        if key.provider_id != self._provider_id or key.version is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        version, quorum = self._quorum(key.key_id, key.version)
        view = data_key.readonly_view()
        try:
            shares = split_secret(
                bytes(view),
                threshold=quorum.threshold,
                count=len(quorum.custodians),
            )
            secret_copy = bytearray(view)
        finally:
            view.release()
        parts = [struct.pack(">BBB", _FORMAT_VERSION, quorum.threshold, len(shares))]
        try:
            for index, (fingerprint, share) in enumerate(
                zip(quorum.custodians, shares, strict=True)
            ):
                with SecretBytes(bytes(share)) as secret:
                    wrapped = self._shares.wrap_data_key(
                        secret,
                        key=KeyRef(_SHARE_PROVIDER_ID, fingerprint, fingerprint),
                        binding=_share_binding(
                            self._provider_id, key, version, index, binding
                        ),
                        request=request,
                    )
                parts.append(struct.pack(">H", len(wrapped.opaque_bytes)))
                parts.append(wrapped.opaque_bytes)
            body = b"".join(parts)
            tag = _integrity_tag(secret_copy, body, binding)
        finally:
            for share in shares:
                share[:] = bytes(len(share))
            secret_copy[:] = bytes(len(secret_copy))
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=body + tag,
            metadata={},
        )

    @staticmethod
    def _parse(body: bytes, quorum: _Quorum) -> list[bytes]:
        opaque = body
        if len(opaque) < 3:
            raise AuthenticationError()
        format_version, threshold, count = struct.unpack(">BBB", opaque[:3])
        if (format_version, threshold, count) != (
            _FORMAT_VERSION,
            quorum.threshold,
            len(quorum.custodians),
        ):
            raise AuthenticationError()
        entries: list[bytes] = []
        offset = 3
        for _ in range(count):
            if offset + 2 > len(opaque):
                raise AuthenticationError()
            (length,) = struct.unpack(">H", opaque[offset : offset + 2])
            offset += 2
            if not 1 <= length <= _MAX_SHARE_BYTES or offset + length > len(opaque):
                raise AuthenticationError()
            entries.append(opaque[offset : offset + length])
            offset += length
        if offset != len(opaque):
            raise AuthenticationError()
        return entries

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        if wrapped_key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        if wrapped_key.wrapping_algorithm != WRAPPING_ALGORITHM:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        version, quorum = self._quorum(wrapped_key.key_id, wrapped_key.version)
        body = wrapped_key.opaque_bytes[:-_TAG_LENGTH]
        tag = wrapped_key.opaque_bytes[-_TAG_LENGTH:]
        entries = self._parse(body, quorum)
        available = self._available(quorum)[: quorum.threshold]
        if len(available) < quorum.threshold:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        key = KeyRef(self._provider_id, wrapped_key.key_id, version)
        points: list[tuple[int, bytearray]] = []
        try:
            for index in available:
                fingerprint = quorum.custodians[index]
                share = self._shares.unwrap_data_key(
                    WrappedKey(
                        provider_id=_SHARE_PROVIDER_ID,
                        key_id=fingerprint,
                        version=fingerprint,
                        wrapping_algorithm=quorum.algorithms[index],
                        opaque_bytes=entries[index],
                        metadata={},
                    ),
                    binding=_share_binding(
                        self._provider_id, key, version, index, binding
                    ),
                    request=request,
                )
                view = share.readonly_view()
                try:
                    points.append((index + 1, bytearray(view)))
                finally:
                    view.release()
                    share.close()
            secret = combine_shares(points)
            try:
                if not hmac.compare_digest(tag, _integrity_tag(secret, body, binding)):
                    raise AuthenticationError()
                return SecretBytes(bytes(secret))
            finally:
                secret[:] = bytes(len(secret))
        finally:
            for _, value in points:
                value[:] = bytes(len(value))

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        return ProviderHealth(
            provider_id=self._provider_id,
            status=ProviderHealthStatus.HEALTHY,
            observed_at=datetime.now(UTC),
        )


__all__ = [
    "DEFAULT_PROVIDER_ID",
    "MAX_CUSTODIANS",
    "WRAPPING_ALGORITHM",
    "QuorumRecipientProvider",
    "combine_shares",
    "split_secret",
]
