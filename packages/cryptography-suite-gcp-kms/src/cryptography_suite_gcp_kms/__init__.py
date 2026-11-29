"""Google Cloud KMS key provider for cryptography-suite v4 (RFC-0006, RFC-0016).

The application builds the ``google.cloud.kms.KeyManagementServiceClient``
(project, credentials, transport, retry settings) and passes it in; this
package never reads credentials or the environment and does not import the
Google libraries itself.

* A ``KeyRef``'s ``key_id`` is the CryptoKey resource name
  (``projects/.../locations/.../keyRings/.../cryptoKeys/...``) and its
  ``version`` is a CryptoKeyVersion resource name. ``describe_key`` without a
  version resolves the key's primary version, so envelopes record the exact
  immutable version, and rotating the CryptoKey is a rewrap to the new
  primary version of the same key.
* Wraps call ``Encrypt`` on that exact version with the additional
  authenticated data ``"cryptography-suite/v4 binding" || 0x00 ||
  SHA-256(binding)``, where ``binding`` is the envelope's protected header.
* Every request and response is protected end to end with CRC32C checksums,
  as Google recommends; a mismatch is reported as a retryable failure.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Final

from cryptography_suite.errors import (
    AuthenticationError,
    CryptographySuiteError,
    ErrorCode,
    PolicyError,
    ProviderError,
)
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    ReadOnlySecret,
    SecretBuffer,
    SecretBytes,
    WrappedKey,
)

__version__ = "4.0.0.dev0"

PROVIDER_ID: Final = "com.google.cloud.kms"
WRAPPING_ALGORITHM: Final = "gcp-kms-google-symmetric-encryption"
_AAD_LABEL: Final = b"cryptography-suite/v4 binding\x00"
_VERSION_SEPARATOR: Final = "/cryptoKeyVersions/"

_STATES: Final = {
    "ENABLED": ProviderKeyState.ENABLED,
    "DISABLED": ProviderKeyState.DISABLED,
    "DESTROYED": ProviderKeyState.DESTROYED,
    "DESTROY_SCHEDULED": ProviderKeyState.DESTROYED,
}

#: google.api_core exception class name -> (family, code, retryable).
_ERRORS: Final[dict[str, tuple[type[CryptographySuiteError], ErrorCode, bool]]] = {
    "NotFound": (ProviderError, ErrorCode.KEY_NOT_FOUND, False),
    "PermissionDenied": (ProviderError, ErrorCode.PROVIDER_AUTH_FAILED, False),
    "Unauthenticated": (ProviderError, ErrorCode.PROVIDER_AUTH_FAILED, False),
    "Unauthorized": (ProviderError, ErrorCode.PROVIDER_AUTH_FAILED, False),
    "Forbidden": (ProviderError, ErrorCode.PROVIDER_AUTH_FAILED, False),
    "FailedPrecondition": (PolicyError, ErrorCode.KEY_STATE_DENIED, False),
    "ResourceExhausted": (ProviderError, ErrorCode.PROVIDER_RATE_LIMITED, True),
    "TooManyRequests": (ProviderError, ErrorCode.PROVIDER_RATE_LIMITED, True),
    "DeadlineExceeded": (ProviderError, ErrorCode.PROVIDER_TIMEOUT, True),
    "GatewayTimeout": (ProviderError, ErrorCode.PROVIDER_TIMEOUT, True),
    "ServiceUnavailable": (ProviderError, ErrorCode.PROVIDER_UNAVAILABLE, True),
    "InternalServerError": (ProviderError, ErrorCode.PROVIDER_UNAVAILABLE, True),
    "Aborted": (ProviderError, ErrorCode.PROVIDER_UNAVAILABLE, True),
    "RetryError": (ProviderError, ErrorCode.PROVIDER_UNAVAILABLE, True),
}


def _crc32c_table() -> tuple[int, ...]:
    table = []
    for index in range(256):
        crc = index
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE: Final = _crc32c_table()


def crc32c(data: bytes) -> int:
    """CRC-32C (Castagnoli), the checksum Cloud KMS uses for integrity."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def binding_aad(binding: bytes) -> bytes:
    """The additional authenticated data that binds a wrap to one header."""
    return _AAD_LABEL + hashlib.sha256(binding).digest()


def _name(value: object) -> str:
    """The name of a proto-plus enum value (or the value as text)."""
    return str(getattr(value, "name", value))


def _translate(error: Exception, *, decrypting: bool) -> CryptographySuiteError:
    name = type(error).__name__
    if name in _ERRORS:
        family, code, retryable = _ERRORS[name]
        return family(code, retryable=retryable)
    if name in {"InvalidArgument", "BadRequest"}:
        # Wrong ciphertext or additional data is the only invalid argument a
        # well-formed decrypt can produce.
        if decrypting:
            return AuthenticationError()
        return ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)


def _corrupted() -> ProviderError:
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, retryable=True)


class GcpKmsProvider:
    """A ``KeyProvider`` backed by Cloud KMS symmetric CryptoKeys."""

    def __init__(
        self,
        client: Any,
        *,
        provider_id: str = PROVIDER_ID,
        health_key: str | None = None,
    ) -> None:
        for operation in (
            "encrypt",
            "decrypt",
            "get_crypto_key",
            "get_crypto_key_version",
        ):
            if not callable(getattr(client, operation, None)):
                raise TypeError("client must be a Cloud KMS client")
        # Validated by KeyRef's provider-id and identifier grammars.
        KeyRef(provider_id, "validation")
        if health_key is not None:
            KeyRef(provider_id, health_key)
        self._client = client
        self._provider_id = provider_id
        self._health_key = health_key

    def __repr__(self) -> str:
        return f"GcpKmsProvider(provider_id={self._provider_id!r})"

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def _call(
        self, operation: str, request: Mapping[str, Any], *, decrypting: bool = False
    ) -> Any:
        method: Callable[..., Any] = getattr(self._client, operation)
        try:
            return method(request=dict(request))
        except Exception as error:
            raise _translate(error, decrypting=decrypting) from None

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        crypto_key = self._call("get_crypto_key", {"name": key.key_id})
        if key.version is None:
            version = getattr(crypto_key, "primary", None)
        else:
            if not key.version.startswith(key.key_id + _VERSION_SEPARATOR):
                raise ProviderError(ErrorCode.KEY_NOT_FOUND)
            version = self._call("get_crypto_key_version", {"name": key.version})
        version_name = getattr(version, "name", None)
        if type(version_name) is not str or not version_name:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        capabilities: frozenset[KeyCapability] = frozenset()
        if (
            _name(getattr(crypto_key, "purpose", None)) == "ENCRYPT_DECRYPT"
            and _name(getattr(version, "algorithm", None))
            == "GOOGLE_SYMMETRIC_ENCRYPTION"
        ):
            capabilities = frozenset({KeyCapability.WRAP, KeyCapability.UNWRAP})
        return KeyDescription(
            key=KeyRef(self._provider_id, key.key_id, version_name),
            capabilities=capabilities,
            state=_STATES.get(
                _name(getattr(version, "state", None)), ProviderKeyState.UNKNOWN
            ),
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
        aad = binding_aad(binding)
        view = data_key.readonly_view()
        try:
            plaintext = bytes(view)
            response = self._call(
                "encrypt",
                {
                    "name": key.version,
                    "plaintext": plaintext,
                    "additional_authenticated_data": aad,
                    "plaintext_crc32c": crc32c(plaintext),
                    "additional_authenticated_data_crc32c": crc32c(aad),
                },
            )
        finally:
            view.release()
        ciphertext = getattr(response, "ciphertext", None)
        if (
            not isinstance(ciphertext, bytes)
            or not ciphertext
            or getattr(response, "verified_plaintext_crc32c", False) is not True
            or getattr(response, "verified_additional_authenticated_data_crc32c", False)
            is not True
            or getattr(response, "ciphertext_crc32c", None) != crc32c(ciphertext)
        ):
            raise _corrupted()
        if getattr(response, "name", None) != key.version:
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=key.version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=ciphertext,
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
        if wrapped_key.wrapping_algorithm != WRAPPING_ALGORITHM:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        aad = binding_aad(binding)
        response = self._call(
            "decrypt",
            {
                "name": wrapped_key.key_id,
                "ciphertext": wrapped_key.opaque_bytes,
                "additional_authenticated_data": aad,
                "ciphertext_crc32c": crc32c(wrapped_key.opaque_bytes),
                "additional_authenticated_data_crc32c": crc32c(aad),
            },
            decrypting=True,
        )
        plaintext = getattr(response, "plaintext", None)
        if not isinstance(plaintext, bytes) or getattr(
            response, "plaintext_crc32c", None
        ) != crc32c(plaintext):
            raise _corrupted()
        return SecretBytes(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        status = ProviderHealthStatus.UNKNOWN
        if self._health_key is not None:
            try:
                self._call("get_crypto_key", {"name": self._health_key})
                status = ProviderHealthStatus.HEALTHY
            except CryptographySuiteError as error:
                status = (
                    ProviderHealthStatus.UNAVAILABLE
                    if error.retryable
                    else ProviderHealthStatus.MISCONFIGURED
                )
        return ProviderHealth(
            provider_id=self._provider_id,
            status=status,
            observed_at=datetime.now(UTC),
        )


__all__ = [
    "PROVIDER_ID",
    "WRAPPING_ALGORITHM",
    "GcpKmsProvider",
    "binding_aad",
    "crc32c",
]
