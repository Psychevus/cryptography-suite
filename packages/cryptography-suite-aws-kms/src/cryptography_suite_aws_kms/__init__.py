"""AWS KMS key provider for cryptography-suite v4 (RFC-0006, RFC-0016).

The application builds the boto3 KMS client (region, credentials,
endpoints) and passes it in; this package never reads credentials or the
environment and does not import boto3 itself.

boto3 takes retries and timeouts only when a client is built, never per
call, so the client must make exactly one attempt per call:
``botocore.config.Config(retries={"total_max_attempts": 1})``. A client
that would retry is refused, because its retries would multiply the
policy's bounded attempts (``max_attempts`` counts retries, not attempts:
``{"max_attempts": 1}`` means two attempts). Its ``connect_timeout`` plus
``read_timeout`` should fit within the policy's ``provider_timeout_ms``,
which is checked between attempts but cannot interrupt a call (RFC-0031).

* Keys are named by key ID, ARN, or alias. ``describe_key`` resolves them to
  the key ARN, which is both the key identifier and the immutable version
  recorded in envelopes (KMS rotates backing material transparently and
  decrypts old ciphertext under the same ARN).
* Each wrap calls ``Encrypt`` with ``SYMMETRIC_DEFAULT`` and the encryption
  context ``{"cryptography-suite:binding": base64url(SHA-256(binding))}``,
  where ``binding`` is the envelope's protected header. KMS authenticates
  that context, and it appears in CloudTrail, which links every key use to
  an envelope without revealing it: ``envelope_binding_context`` computes
  it from a stored envelope.
* ``Decrypt`` is pinned to the recorded key ARN. The key identifier and the
  version of a wrap are both that ARN; a recipient whose two fields differ
  is refused before KMS is called, so the key used is always the one the
  ``key_id`` names, which the ``Protector`` checks against its trusted keys
  (RFC-0031).
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final, SupportsBytes

from cryptography_suite.errors import (
    AuthenticationError,
    CryptographySuiteError,
    EnvelopeError,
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

__version__ = "4.0.0rc1"

PROVIDER_ID: Final = "com.amazonaws.kms"
WRAPPING_ALGORITHM: Final = "aws-kms-symmetric-default"
BINDING_CONTEXT_KEY: Final = "cryptography-suite:binding"
_ALGORITHM: Final = "SYMMETRIC_DEFAULT"
# The envelope preamble (specification section 2).
_MAGIC: Final = b"\x89CSE"
_MAJOR_VERSION: Final = 4
_PREAMBLE_LENGTH: Final = 16

_STATES: Final = {
    "Enabled": ProviderKeyState.ENABLED,
    "Disabled": ProviderKeyState.DISABLED,
    "PendingDeletion": ProviderKeyState.DISABLED,
    "PendingReplicaDeletion": ProviderKeyState.DISABLED,
}

#: KMS error code -> (error family, code, retryable).
_ERRORS: Final[dict[str, tuple[type[CryptographySuiteError], ErrorCode, bool]]] = {
    "NotFoundException": (ProviderError, ErrorCode.KEY_NOT_FOUND, False),
    "DisabledException": (PolicyError, ErrorCode.KEY_STATE_DENIED, False),
    "KMSInvalidStateException": (PolicyError, ErrorCode.KEY_STATE_DENIED, False),
    "AccessDeniedException": (ProviderError, ErrorCode.PROVIDER_AUTH_FAILED, False),
    "UnrecognizedClientException": (
        ProviderError,
        ErrorCode.PROVIDER_AUTH_FAILED,
        False,
    ),
    "ExpiredTokenException": (ProviderError, ErrorCode.PROVIDER_AUTH_FAILED, False),
    "InvalidCiphertextException": (
        AuthenticationError,
        ErrorCode.AUTHENTICATION_FAILED,
        False,
    ),
    "IncorrectKeyException": (
        AuthenticationError,
        ErrorCode.AUTHENTICATION_FAILED,
        False,
    ),
    "InvalidKeyUsageException": (
        ProviderError,
        ErrorCode.CAPABILITY_UNSUPPORTED,
        False,
    ),
    "UnsupportedOperationException": (
        ProviderError,
        ErrorCode.CAPABILITY_UNSUPPORTED,
        False,
    ),
    "ThrottlingException": (ProviderError, ErrorCode.PROVIDER_RATE_LIMITED, True),
    "LimitExceededException": (ProviderError, ErrorCode.PROVIDER_RATE_LIMITED, True),
    "DependencyTimeoutException": (ProviderError, ErrorCode.PROVIDER_TIMEOUT, True),
    "KMSInternalException": (ProviderError, ErrorCode.PROVIDER_UNAVAILABLE, True),
    "KeyUnavailableException": (ProviderError, ErrorCode.PROVIDER_UNAVAILABLE, True),
    "ServiceUnavailableException": (
        ProviderError,
        ErrorCode.PROVIDER_UNAVAILABLE,
        True,
    ),
}
#: botocore transport exceptions, matched by class name.
_TRANSPORT: Final = {
    "ConnectTimeoutError": ErrorCode.PROVIDER_TIMEOUT,
    "ReadTimeoutError": ErrorCode.PROVIDER_TIMEOUT,
    "EndpointConnectionError": ErrorCode.PROVIDER_UNAVAILABLE,
    "ConnectionClosedError": ErrorCode.PROVIDER_UNAVAILABLE,
}
#: botocore credential failures, matched by class name: the client has no
#: usable credentials, which an operator must fix, not a retry.
_CREDENTIALS: Final = frozenset(
    {
        "NoCredentialsError",
        "PartialCredentialsError",
        "CredentialRetrievalError",
        "NoAuthTokenError",
        "TokenRetrievalError",
        "SSOTokenLoadError",
        "UnauthorizedSSOTokenError",
    }
)


def _translate(error: Exception) -> CryptographySuiteError:
    """Map an SDK failure to a typed error; SDK text is never kept."""
    response = getattr(error, "response", None)
    details = response.get("Error") if isinstance(response, Mapping) else None
    code = details.get("Code") if isinstance(details, Mapping) else None
    if isinstance(code, str) and code in _ERRORS:
        family, error_code, retryable = _ERRORS[code]
        return family(error_code, retryable=retryable)
    name = type(error).__name__
    transport = _TRANSPORT.get(name)
    if transport is not None:
        return ProviderError(transport, retryable=True)
    if name in _CREDENTIALS:
        return ProviderError(ErrorCode.PROVIDER_AUTH_FAILED)
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)


def _check_single_attempt(client: Any) -> None:
    """Refuse a botocore client whose own retries would stack on the policy's.

    botocore records the effective retry configuration, after its defaults,
    environment, and config file, on ``client.meta.config.retries``; a client
    without that structure (such as a test double) is not checked.
    """
    retries = getattr(
        getattr(getattr(client, "meta", None), "config", None), "retries", None
    )
    if not isinstance(retries, Mapping):
        return
    if retries.get("total_max_attempts") != 1:
        raise ValueError(
            "the boto3 KMS client must make one attempt per call: build it with "
            'botocore.config.Config(retries={"total_max_attempts": 1})'
        )


def binding_context(binding: bytes) -> dict[str, str]:
    """The KMS encryption context that binds a wrap to one envelope header."""
    digest = hashlib.sha256(binding).digest()
    return {BINDING_CONTEXT_KEY: base64.urlsafe_b64encode(digest).rstrip(b"=").decode()}


def envelope_binding_context(
    envelope: SupportsBytes | bytes | bytearray | memoryview,
) -> dict[str, str]:
    """The encryption context of every KMS call made for ``envelope``.

    ``envelope`` is an ``Envelope`` or its bytes.

    CloudTrail records it with each ``Encrypt`` and ``Decrypt`` call. During
    an incident, compute it over stored envelopes and compare it with the
    calls in question to find the envelopes each call opened. It is the same
    for every recipient and survives rewrap. Only the bytes up to the end of
    the protected header are read, so the head of a large streamed envelope
    is enough. Nothing is authenticated.

    Raises:
        EnvelopeError: ``FORMAT_INVALID`` when the bytes do not start with an
            envelope preamble and its whole protected header, or
            ``FORMAT_UNSUPPORTED`` for another major version.
    """
    data = bytes(envelope)
    if len(data) < _PREAMBLE_LENGTH or data[:4] != _MAGIC:
        raise EnvelopeError(ErrorCode.FORMAT_INVALID)
    if data[4] != _MAJOR_VERSION:
        raise EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED)
    header_end = _PREAMBLE_LENGTH + int.from_bytes(data[8:12], "big")
    if header_end == _PREAMBLE_LENGTH or len(data) < header_end:
        raise EnvelopeError(ErrorCode.FORMAT_INVALID)
    # The protected bytes (specification section 1): the first 12 preamble
    # bytes, which never change, then the protected header.
    return binding_context(data[:12] + data[_PREAMBLE_LENGTH:header_end])


class AwsKmsProvider:
    """A ``KeyProvider`` backed by AWS KMS symmetric keys."""

    def __init__(
        self,
        client: Any,
        *,
        provider_id: str = PROVIDER_ID,
        grant_tokens: Sequence[str] = (),
    ) -> None:
        for operation in ("encrypt", "decrypt", "describe_key", "list_keys"):
            if not callable(getattr(client, operation, None)):
                raise TypeError("client must be a boto3 KMS client")
        if isinstance(grant_tokens, str) or not all(
            type(token) is str and token for token in grant_tokens
        ):
            raise TypeError("grant_tokens must be a sequence of strings")
        # Validated by KeyRef's provider-id grammar.
        KeyRef(provider_id, "validation")
        _check_single_attempt(client)
        self._client = client
        self._provider_id = provider_id
        self._grants: dict[str, Any] = (
            {"GrantTokens": list(grant_tokens)} if grant_tokens else {}
        )

    def __repr__(self) -> str:
        return f"AwsKmsProvider(provider_id={self._provider_id!r})"

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def _call(self, operation: str, **arguments: Any) -> Mapping[str, Any]:
        try:
            response = getattr(self._client, operation)(**arguments)
        except Exception as error:
            raise _translate(error) from None
        if not isinstance(response, Mapping):
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        return response

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        metadata = self._call("describe_key", KeyId=key.key_id, **self._grants).get(
            "KeyMetadata"
        )
        if not isinstance(metadata, Mapping) or type(metadata.get("Arn")) is not str:
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        arn: str = metadata["Arn"]
        capabilities: frozenset[KeyCapability] = frozenset()
        if (
            metadata.get("KeyUsage") == "ENCRYPT_DECRYPT"
            and metadata.get("KeySpec", _ALGORITHM) == _ALGORITHM
        ):
            capabilities = frozenset({KeyCapability.WRAP, KeyCapability.UNWRAP})
        return KeyDescription(
            key=KeyRef(self._provider_id, arn, arn),
            capabilities=capabilities,
            state=_STATES.get(str(metadata.get("KeyState")), ProviderKeyState.UNKNOWN),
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
        view = data_key.readonly_view()
        try:
            response = self._call(
                "encrypt",
                KeyId=key.version,
                Plaintext=bytes(view),
                EncryptionContext=binding_context(binding),
                EncryptionAlgorithm=_ALGORITHM,
                **self._grants,
            )
        finally:
            view.release()
        blob = response.get("CiphertextBlob")
        if not isinstance(blob, bytes) or not blob:
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        if response.get("KeyId") != key.version:
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=key.version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=blob,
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
        if wrapped_key.version != wrapped_key.key_id:
            raise AuthenticationError()
        response = self._call(
            "decrypt",
            CiphertextBlob=wrapped_key.opaque_bytes,
            KeyId=wrapped_key.key_id,
            EncryptionContext=binding_context(binding),
            EncryptionAlgorithm=_ALGORITHM,
            **self._grants,
        )
        plaintext = response.get("Plaintext")
        if not isinstance(plaintext, bytes):
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        if response.get("KeyId") != wrapped_key.version:
            raise AuthenticationError()
        return SecretBytes(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        try:
            self._call("list_keys", Limit=1)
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
    "BINDING_CONTEXT_KEY",
    "PROVIDER_ID",
    "WRAPPING_ALGORITHM",
    "AwsKmsProvider",
    "binding_context",
    "envelope_binding_context",
]
