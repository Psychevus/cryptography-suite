"""HashiCorp Vault Transit key provider for cryptography-suite v4 (RFC-0024).

The application builds the ``hvac.Client`` (address, authentication, TLS,
namespace, retries) and passes it in; this package never reads credentials,
tokens, or the environment and does not import hvac itself.

* A ``KeyRef``'s ``key_id`` is the Transit key name and its ``version`` the
  key version as decimal text. ``describe_key`` without a version resolves
  the latest version, so envelopes record the exact version, and rotating
  the Transit key is a rewrap to the new latest version.
* Keys of the AEAD types ``aes128-gcm96``, ``aes256-gcm96``, and
  ``chacha20-poly1305`` (not derived, not convergent) can wrap and unwrap.
  Each wrap calls ``encrypt`` on that exact version with
  ``associated_data = base64("cryptography-suite/v4 binding" || 0x00 ||
  SHA-256(binding))``, where ``binding`` is the envelope's protected header,
  so Vault itself authenticates the binding.
* Versions below the key's ``min_decryption_version`` are reported as
  disabled, so the protector falls back to another recipient.
* A key name must match Vault's own grammar for Transit names before it is
  used: hvac puts names into request paths without escaping ``/`` or ``..``,
  so a name from an envelope could otherwise reach another mount or API
  with the reader's token (RFC-0031).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Final

from cryptography_suite.errors import (
    AuthenticationError,
    CryptographySuiteError,
    ErrorCode,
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

PROVIDER_ID: Final = "com.hashicorp.vault.transit"
WRAPPING_ALGORITHM: Final = "vault-transit-aead-bound"
AEAD_KEY_TYPES: Final = frozenset({"aes128-gcm96", "aes256-gcm96", "chacha20-poly1305"})
_AAD_LABEL: Final = b"cryptography-suite/v4 binding\x00"
# Vault's GenericNameRegex for Transit key names (with "@", which newer
# releases accept): no "/", so a valid name never leaves the mount.
_KEY_NAME: Final = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.@-]*[A-Za-z0-9_])?")

#: hvac exception class name -> (code, retryable).
_ERRORS: Final[dict[str, tuple[ErrorCode, bool]]] = {
    "InvalidPath": (ErrorCode.KEY_NOT_FOUND, False),
    "Forbidden": (ErrorCode.PROVIDER_AUTH_FAILED, False),
    "Unauthorized": (ErrorCode.PROVIDER_AUTH_FAILED, False),
    "UnsupportedOperation": (ErrorCode.CAPABILITY_UNSUPPORTED, False),
    "RateLimitExceeded": (ErrorCode.PROVIDER_RATE_LIMITED, True),
    "InternalServerError": (ErrorCode.PROVIDER_UNAVAILABLE, True),
    "BadGateway": (ErrorCode.PROVIDER_UNAVAILABLE, True),
    # A sealed or standby node, and eventual-consistency precondition
    # failures on performance standbys, recover without intervention.
    "VaultDown": (ErrorCode.PROVIDER_UNAVAILABLE, True),
    "PreconditionFailed": (ErrorCode.PROVIDER_UNAVAILABLE, True),
    "VaultNotInitialized": (ErrorCode.PROVIDER_UNAVAILABLE, False),
    # requests transport failures.
    "ConnectTimeout": (ErrorCode.PROVIDER_TIMEOUT, True),
    "ReadTimeout": (ErrorCode.PROVIDER_TIMEOUT, True),
    "Timeout": (ErrorCode.PROVIDER_TIMEOUT, True),
    "ConnectionError": (ErrorCode.PROVIDER_UNAVAILABLE, True),
}


def _translate(error: Exception, *, decrypting: bool) -> CryptographySuiteError:
    """Map an hvac or transport failure to a typed error; text is never kept."""
    for base in type(error).__mro__:
        if base.__name__ in _ERRORS:
            code, retryable = _ERRORS[base.__name__]
            return ProviderError(code, retryable=retryable)
        if base.__name__ == "InvalidRequest":
            # Vault answers 400 to ciphertext or associated data that does
            # not authenticate.
            if decrypting:
                return AuthenticationError()
            return ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)


def binding_associated_data(binding: bytes) -> str:
    """The base64 associated data that binds a wrap to one envelope header."""
    return base64.b64encode(_AAD_LABEL + hashlib.sha256(binding).digest()).decode()


def _corrupted() -> ProviderError:
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, retryable=True)


def _data(response: object) -> Mapping[str, Any]:
    data = response.get("data") if isinstance(response, Mapping) else None
    if not isinstance(data, Mapping):
        raise _corrupted()
    return data


def _key_name(name: str) -> str:
    if _KEY_NAME.fullmatch(name) is None:
        raise ProviderError(ErrorCode.KEY_NOT_FOUND)
    return name


def _version_number(version: str) -> int:
    if not version.isascii() or not version.isdigit() or version.startswith("0"):
        raise ProviderError(ErrorCode.KEY_NOT_FOUND)
    return int(version)


class VaultTransitProvider:
    """A ``KeyProvider`` backed by HashiCorp Vault Transit AEAD keys."""

    def __init__(
        self,
        client: Any,
        *,
        mount_point: str = "transit",
        provider_id: str = PROVIDER_ID,
        health_key: str | None = None,
    ) -> None:
        transit = getattr(getattr(client, "secrets", None), "transit", None)
        for operation in ("encrypt_data", "decrypt_data", "read_key"):
            if not callable(getattr(transit, operation, None)):
                raise TypeError("client must be an hvac.Client")
        if type(mount_point) is not str or not mount_point or "\x00" in mount_point:
            raise ValueError("mount_point must be a non-empty path")
        # Validated by KeyRef's provider-id and identifier grammars.
        KeyRef(provider_id, "validation")
        if health_key is not None and (
            type(health_key) is not str or _KEY_NAME.fullmatch(health_key) is None
        ):
            raise ValueError("health_key must be a Vault Transit key name")
        self._transit = transit
        self._mount_point = mount_point
        self._provider_id = provider_id
        self._health_key = health_key

    def __repr__(self) -> str:
        return f"VaultTransitProvider(provider_id={self._provider_id!r})"

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def _call(
        self, operation: str, *, decrypting: bool = False, **arguments: Any
    ) -> Mapping[str, Any]:
        method: Callable[..., Any] = getattr(self._transit, operation)
        try:
            response = method(mount_point=self._mount_point, **arguments)
        except Exception as error:
            raise _translate(error, decrypting=decrypting) from None
        return _data(response)

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        data = self._call("read_key", name=_key_name(key.key_id))
        latest = data.get("latest_version")
        versions = data.get("keys")
        if type(latest) is not int or latest < 1 or not isinstance(versions, Mapping):
            raise _corrupted()
        version = str(latest) if key.version is None else key.version
        number = _version_number(version)
        if str(number) not in versions:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        capabilities: set[KeyCapability] = set()
        if (
            data.get("type") in AEAD_KEY_TYPES
            and data.get("derived") is not True
            and data.get("convergent_encryption") is not True
        ):
            if data.get("supports_encryption") is True:
                capabilities.add(KeyCapability.WRAP)
            if data.get("supports_decryption") is True:
                capabilities.add(KeyCapability.UNWRAP)
        minimum = data.get("min_decryption_version")
        state = ProviderKeyState.ENABLED
        if type(minimum) is not int:
            state = ProviderKeyState.UNKNOWN
        elif number < minimum:
            state = ProviderKeyState.DISABLED
        return KeyDescription(
            key=KeyRef(self._provider_id, key.key_id, version),
            capabilities=frozenset(capabilities),
            state=state,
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
        number = _version_number(key.version)
        view = data_key.readonly_view()
        try:
            plaintext = base64.b64encode(view).decode("ascii")
        finally:
            view.release()
        data = self._call(
            "encrypt_data",
            name=_key_name(key.key_id),
            plaintext=plaintext,
            key_version=number,
            associated_data=binding_associated_data(binding),
        )
        ciphertext = data.get("ciphertext")
        if type(ciphertext) is not str or not ciphertext.isascii():
            raise _corrupted()
        if not ciphertext.startswith(f"vault:v{number}:"):
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=key.version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=ciphertext.encode("ascii"),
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
        number = _version_number(wrapped_key.version)
        opaque = wrapped_key.opaque_bytes
        # The ciphertext names its own version; it must be the recorded one.
        # (WrappedKey already bounds its size.)
        if not opaque.isascii() or not opaque.startswith(f"vault:v{number}:".encode()):
            raise AuthenticationError()
        data = self._call(
            "decrypt_data",
            decrypting=True,
            name=_key_name(wrapped_key.key_id),
            ciphertext=opaque.decode("ascii"),
            associated_data=binding_associated_data(binding),
        )
        encoded = data.get("plaintext")
        if type(encoded) is not str:
            raise _corrupted()
        try:
            plaintext = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise _corrupted() from None
        return SecretBytes(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        status = ProviderHealthStatus.UNKNOWN
        if self._health_key is not None:
            try:
                self._call("read_key", name=self._health_key)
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
    "AEAD_KEY_TYPES",
    "PROVIDER_ID",
    "WRAPPING_ALGORITHM",
    "VaultTransitProvider",
    "binding_associated_data",
]
