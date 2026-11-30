"""Azure Key Vault key provider for cryptography-suite v4 (RFC-0019).

The application builds the ``azure.keyvault.keys.KeyClient`` (vault URL,
credential, transport) and passes it in; this package never reads credentials
or the environment and does not import the Azure SDK itself. Every call turns
the SDK's own retry off (by default ten retries with backoff of up to two
minutes each) and carries connection and read timeouts of the time left
before the operation's deadline, so the policy's bounded retries and
``provider_timeout_ms`` are the only ones that apply (RFC-0031).

* Keys are named by their Key Vault key name. ``describe_key`` resolves a
  name to its current version; the version is immutable and is what the
  envelope records, so a wrapped key always unwraps under the exact key
  version that wrapped it, including after the key rotates.
* RSA keys (``RSA`` and ``RSA-HSM``, in Key Vault or Managed HSM) wrap with
  ``RSA-OAEP-256``. RSA-OAEP has no associated data, so the wrapped payload
  is ``data_key || SHA-256(label || binding)``, where ``binding`` is the
  envelope's protected header; unwrap checks that digest in constant time,
  so a wrapped key cannot be moved to another envelope.
* Key Vault reports the key identifier that performed each operation; it is
  checked against the recorded name and version.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final, TypeVar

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

PROVIDER_ID: Final = "com.azure.keyvault"
WRAPPING_ALGORITHM: Final = "azure-keyvault-rsa-oaep-256-bound"
KEY_WRAP_ALGORITHM: Final = "RSA-OAEP-256"
_BINDING_LABEL: Final = b"cryptography-suite/v4 azure key vault binding\x00"
_DIGEST_LENGTH: Final = 32
_RSA_KEY_TYPES: Final = frozenset({"RSA", "RSA-HSM"})
_DEFAULT_TIMEOUT_SECONDS: Final = 60.0

T = TypeVar("T")


class _KeyWrapAlgorithm(str):
    """``RSA-OAEP-256`` in the form the Azure SDK expects.

    The SDK's local cryptography reads ``algorithm.value``, so a plain string
    fails; this stands in for ``azure.keyvault.keys.crypto.KeyWrapAlgorithm``
    without importing the SDK, and compares and hashes as the string.
    """

    __slots__ = ()

    @property
    def value(self) -> str:
        return str(self)


_RSA_OAEP_256: Final = _KeyWrapAlgorithm(KEY_WRAP_ALGORITHM)

#: Azure SDK exception class name -> (code, retryable). Matched along the
#: exception's MRO, so subclasses resolve to their most specific entry.
_ERRORS: Final[dict[str, tuple[ErrorCode, bool]]] = {
    "ResourceNotFoundError": (ErrorCode.KEY_NOT_FOUND, False),
    "ClientAuthenticationError": (ErrorCode.PROVIDER_AUTH_FAILED, False),
    "ServiceRequestTimeoutError": (ErrorCode.PROVIDER_TIMEOUT, True),
    "ServiceResponseTimeoutError": (ErrorCode.PROVIDER_TIMEOUT, True),
    "ServiceRequestError": (ErrorCode.PROVIDER_UNAVAILABLE, True),
    "ServiceResponseError": (ErrorCode.PROVIDER_UNAVAILABLE, True),
}
#: HTTP status of an ``HttpResponseError`` -> (code, retryable).
_STATUSES: Final[dict[int, tuple[ErrorCode, bool]]] = {
    400: (ErrorCode.CAPABILITY_UNSUPPORTED, False),
    401: (ErrorCode.PROVIDER_AUTH_FAILED, False),
    403: (ErrorCode.PROVIDER_AUTH_FAILED, False),
    404: (ErrorCode.KEY_NOT_FOUND, False),
    408: (ErrorCode.PROVIDER_TIMEOUT, True),
    429: (ErrorCode.PROVIDER_RATE_LIMITED, True),
    500: (ErrorCode.PROVIDER_UNAVAILABLE, True),
    502: (ErrorCode.PROVIDER_UNAVAILABLE, True),
    503: (ErrorCode.PROVIDER_UNAVAILABLE, True),
    504: (ErrorCode.PROVIDER_TIMEOUT, True),
}


def _translate(error: Exception, *, unwrapping: bool) -> CryptographySuiteError:
    """Map an Azure SDK failure to a typed error; SDK text is never kept."""
    # The SDK unwraps locally when it holds the private key, and then
    # reports undecryptable ciphertext as ValueError and a missing private
    # key as NotImplementedError.
    if isinstance(error, NotImplementedError):
        return ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
    if unwrapping and isinstance(error, ValueError):
        return AuthenticationError()
    for base in type(error).__mro__:
        if base.__name__ in _ERRORS:
            code, retryable = _ERRORS[base.__name__]
            return ProviderError(code, retryable=retryable)
        if base.__name__ == "HttpResponseError":
            status = getattr(error, "status_code", None)
            # Key Vault answers 400 to ciphertext it cannot unwrap.
            if status == 400 and unwrapping:
                return AuthenticationError()
            if type(status) is int and status in _STATUSES:
                code, retryable = _STATUSES[status]
                return ProviderError(code, retryable=retryable)
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)


def _options(request: ProviderRequest, *, requests: int = 1) -> dict[str, Any]:
    """Per-call SDK options: no SDK retry, and only the time that is left.

    ``requests`` is how many HTTP requests one SDK call may make with these
    options; each gets an equal share of the time left, so together they end
    by the deadline (RFC-0035 PROV-4).
    """
    timeout = _DEFAULT_TIMEOUT_SECONDS
    if request.deadline is not None:
        timeout = (request.deadline - datetime.now(UTC)).total_seconds()
        if timeout <= 0:
            raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)
    timeout /= requests
    return {
        "retry_total": 0,
        "connection_timeout": timeout,
        "read_timeout": timeout,
    }


def binding_digest(binding: bytes) -> bytes:
    """The digest appended to a data key to bind it to one envelope header."""
    return hashlib.sha256(_BINDING_LABEL + binding).digest()


def _value(item: object) -> str:
    """The text of an SDK enum member or of a plain string.

    The SDK's ``KeyType`` and ``KeyOperation`` are ``str`` enums; on Python
    3.11 and later ``str()`` of one is ``"KeyOperation.wrap_key"``, not
    ``"wrapKey"``, so the member's ``value`` is read instead (RFC-0031 F-11).
    """
    return str(getattr(item, "value", item))


def _state(properties: Any) -> ProviderKeyState:
    enabled = getattr(properties, "enabled", None)
    if enabled is False:
        return ProviderKeyState.DISABLED
    now = datetime.now(UTC)
    expires_on = getattr(properties, "expires_on", None)
    not_before = getattr(properties, "not_before", None)
    if (isinstance(expires_on, datetime) and expires_on <= now) or (
        isinstance(not_before, datetime) and not_before > now
    ):
        return ProviderKeyState.DISABLED
    if enabled is True:
        return ProviderKeyState.ENABLED
    return ProviderKeyState.UNKNOWN


def _identifier_matches(key_id: object, name: str, version: str) -> bool:
    """Whether Key Vault's reported key identifier names ``name``/``version``."""
    return type(key_id) is str and key_id.rstrip("/").endswith(
        f"/keys/{name}/{version}"
    )


class AzureKeyVaultProvider:
    """A ``KeyProvider`` backed by Azure Key Vault or Managed HSM RSA keys."""

    def __init__(self, key_client: Any, *, provider_id: str = PROVIDER_ID) -> None:
        for operation in (
            "get_key",
            "get_cryptography_client",
            "list_properties_of_keys",
        ):
            if not callable(getattr(key_client, operation, None)):
                raise TypeError("key_client must be an azure.keyvault.keys.KeyClient")
        # Validated by KeyRef's provider-id grammar.
        KeyRef(provider_id, "validation")
        self._client = key_client
        self._provider_id = provider_id

    def __repr__(self) -> str:
        return f"AzureKeyVaultProvider(provider_id={self._provider_id!r})"

    @property
    def provider_id(self) -> str:
        return self._provider_id

    @staticmethod
    def _call(operation: Callable[[], T], *, unwrapping: bool = False) -> T:
        try:
            return operation()
        except Exception as error:
            raise _translate(error, unwrapping=unwrapping) from None

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        options = _options(request)
        vault_key = self._call(
            lambda: self._client.get_key(key.key_id, version=key.version, **options)
        )
        properties = getattr(vault_key, "properties", None)
        name = getattr(vault_key, "name", None)
        version = getattr(properties, "version", None)
        if type(name) is not str or type(version) is not str or not version:
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        if name != key.key_id or (key.version is not None and version != key.version):
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        operations = {
            _value(item) for item in getattr(vault_key, "key_operations", None) or ()
        }
        capabilities: set[KeyCapability] = set()
        if _value(getattr(vault_key, "key_type", "")) in _RSA_KEY_TYPES:
            if "wrapKey" in operations:
                capabilities.add(KeyCapability.WRAP)
            if "unwrapKey" in operations:
                capabilities.add(KeyCapability.UNWRAP)
        return KeyDescription(
            key=KeyRef(self._provider_id, name, version),
            capabilities=frozenset(capabilities),
            state=_state(properties),
            observed_at=datetime.now(UTC),
        )

    def _cryptography_client(self, name: str, version: str) -> Any:
        return self._call(
            lambda: self._client.get_cryptography_client(name, key_version=version)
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
        # A CryptographyClient may fetch the key before it wraps.
        options = _options(request, requests=2)
        version = key.version
        client = self._cryptography_client(key.key_id, version)
        view = data_key.readonly_view()
        try:
            payload = bytes(view) + binding_digest(binding)
        finally:
            view.release()
        result = self._call(lambda: client.wrap_key(_RSA_OAEP_256, payload, **options))
        encrypted = getattr(result, "encrypted_key", None)
        if not isinstance(encrypted, bytes) or not encrypted:
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        if not _identifier_matches(
            getattr(result, "key_id", None), key.key_id, version
        ):
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=encrypted,
            metadata={},
        )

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
        # A CryptographyClient may fetch the key before it unwraps.
        options = _options(request, requests=2)
        client = self._cryptography_client(wrapped_key.key_id, wrapped_key.version)
        result = self._call(
            lambda: client.unwrap_key(
                _RSA_OAEP_256, wrapped_key.opaque_bytes, **options
            ),
            unwrapping=True,
        )
        payload = getattr(result, "key", None)
        if not isinstance(payload, bytes):
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        data_key, digest = payload[:-_DIGEST_LENGTH], payload[-_DIGEST_LENGTH:]
        if (
            not data_key
            or not hmac.compare_digest(digest, binding_digest(binding))
            or not _identifier_matches(
                getattr(result, "key_id", None),
                wrapped_key.key_id,
                wrapped_key.version,
            )
        ):
            raise AuthenticationError()
        return SecretBytes(data_key)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        try:
            options = _options(request)
            self._call(
                lambda: next(
                    iter(self._client.list_properties_of_keys(**options)), None
                )
            )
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
    "KEY_WRAP_ALGORITHM",
    "PROVIDER_ID",
    "WRAPPING_ALGORITHM",
    "AzureKeyVaultProvider",
    "binding_digest",
]
