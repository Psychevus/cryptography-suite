"""Google Cloud KMS key provider for cryptography-suite v4 (RFC-0006, RFC-0016).

The application builds the ``google.cloud.kms.KeyManagementServiceClient``
(project, credentials, transport) and passes it in; this package never reads
credentials or the environment and does not import the Google libraries
itself. Every call turns the library's own retry off and carries a timeout of
the time left before the operation's deadline, so the policy's bounded
retries and ``provider_timeout_ms`` are the only ones that apply (RFC-0031).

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

Post-quantum key encapsulation (RFC-0022): CryptoKeys with purpose
``KEY_ENCAPSULATION`` and algorithm ``ML_KEM_768``, ``ML_KEM_1024``, or
``KEM_XWING`` wrap the data key as a standard RFC 9180 HPKE base-mode
ciphertext whose KEM private key never leaves Cloud KMS. Encapsulation runs
locally against the version's public key (fetched once, CRC32C-checked, and
cached, since versions are immutable); unwrap calls ``Decapsulate`` and runs
the HPKE key schedule and AES-256-GCM locally, so recovery does not even need
a client with ML-KEM support.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _backend
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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
_DEFAULT_TIMEOUT_SECONDS: Final = 60.0
_VERSION_SEPARATOR: Final = "/cryptoKeyVersions/"
_SYMMETRIC: Final = "GOOGLE_SYMMETRIC_ENCRYPTION"


@dataclass(frozen=True)
class _KemSuite:
    """An RFC 9180 HPKE suite whose KEM private key lives in Cloud KMS."""

    wrapping_algorithm: str
    public_key_format: str
    kem_id: int
    kdf_id: int
    hash: Callable[..., Any]
    enc_length: int


#: Cloud KMS algorithm -> HPKE suite. KEM identifiers are the IANA HPKE
#: registry's (ML-KEM-768 0x0041, ML-KEM-1024 0x0042, X-Wing 0x647A).
_KEM_SUITES: Final = {
    "ML_KEM_768": _KemSuite(
        "gcp-kms-ml-kem-768-hpke-sha256-aes-256-gcm",
        "NIST_PQC",
        0x0041,
        0x0001,
        hashlib.sha256,
        1088,
    ),
    "ML_KEM_1024": _KemSuite(
        "gcp-kms-ml-kem-1024-hpke-sha384-aes-256-gcm",
        "NIST_PQC",
        0x0042,
        0x0002,
        hashlib.sha384,
        1568,
    ),
    "KEM_XWING": _KemSuite(
        "gcp-kms-xwing-hpke-sha256-aes-256-gcm",
        "XWING_RAW_BYTES",
        0x647A,
        0x0001,
        hashlib.sha256,
        1120,
    ),
}
_KEM_BY_WRAPPING: Final = {
    suite.wrapping_algorithm: name for name, suite in _KEM_SUITES.items()
}
WRAPPING_ALGORITHMS: Final = frozenset({WRAPPING_ALGORITHM, *_KEM_BY_WRAPPING})
_AEAD_ID: Final = 0x0002  # AES-256-GCM
_KEM_INFO_LABEL: Final = b"cryptography-suite/v4 gcp kms kem wrap\x00"
_XWING_LABEL: Final = bytes.fromhex("5c2e2f2f5e5c")  # "\\.//^\\"
_MLKEM768_PUBLIC_LENGTH: Final = 1184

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


def kem_info(algorithm: str, key_id: str, version: str, binding: bytes) -> bytes:
    """The HPKE ``info`` that binds a KEM wrap to one key version and header."""
    digest = hashlib.sha256(_KEM_INFO_LABEL)
    for part in (
        algorithm.encode("ascii"),
        key_id.encode("utf-8"),
        version.encode("utf-8"),
        hashlib.sha256(binding).digest(),
    ):
        digest.update(struct.pack(">I", len(part)) + part)
    return _KEM_INFO_LABEL + digest.digest()


def _labeled_extract(
    suite: _KemSuite, suite_id: bytes, salt: bytes, label: bytes, ikm: bytes
) -> bytes:
    return hmac.new(salt, b"HPKE-v1" + suite_id + label + ikm, suite.hash).digest()


def _labeled_expand(
    suite: _KemSuite,
    suite_id: bytes,
    prk: bytes,
    label: bytes,
    info: bytes,
    length: int,
) -> bytes:
    labeled = struct.pack(">H", length) + b"HPKE-v1" + suite_id + label + info
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + labeled + bytes([counter]), suite.hash).digest()
        output += block
        counter += 1
    return output[:length]


def _key_schedule(
    suite: _KemSuite, shared_secret: bytes, info: bytes
) -> tuple[bytes, bytes]:
    """RFC 9180 base-mode KeySchedule: the AEAD key and base nonce."""
    suite_id = b"HPKE" + struct.pack(">HHH", suite.kem_id, suite.kdf_id, _AEAD_ID)
    psk_id_hash = _labeled_extract(suite, suite_id, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(suite, suite_id, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(suite, suite_id, shared_secret, b"secret", b"")
    return (
        _labeled_expand(suite, suite_id, secret, b"key", context, 32),
        _labeled_expand(suite, suite_id, secret, b"base_nonce", context, 12),
    )


def _encapsulate(algorithm: str, public_key: bytes) -> tuple[bytes, bytes]:
    """``(shared_secret, enc)`` for a Cloud KMS KEM public key."""
    if algorithm == "KEM_XWING":
        mlkem_part = public_key[:_MLKEM768_PUBLIC_LENGTH]
        x25519_part = public_key[_MLKEM768_PUBLIC_LENGTH:]
        shared_m, ciphertext_m = mlkem.MLKEM768PublicKey.from_public_bytes(
            mlkem_part
        ).encapsulate()
        ephemeral = x25519.X25519PrivateKey.generate()
        ciphertext_x = ephemeral.public_key().public_bytes_raw()
        shared_x = ephemeral.exchange(
            x25519.X25519PublicKey.from_public_bytes(x25519_part)
        )
        shared = hashlib.sha3_256(
            shared_m + shared_x + ciphertext_x + x25519_part + _XWING_LABEL
        ).digest()
        return shared, ciphertext_m + ciphertext_x
    public_type: type[mlkem.MLKEM768PublicKey] | type[mlkem.MLKEM1024PublicKey] = (
        mlkem.MLKEM768PublicKey
        if algorithm == "ML_KEM_768"
        else mlkem.MLKEM1024PublicKey
    )
    return public_type.from_public_bytes(public_key).encapsulate()


def post_quantum_available() -> bool:
    """Whether this client can wrap to Cloud KMS KEM keys (local ML-KEM)."""
    return bool(_backend.mlkem_supported())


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


def _is_version_of(version: str, key_id: str) -> bool:
    """Whether `version` names a version of the crypto key `key_id`."""
    number = version.removeprefix(key_id + _VERSION_SEPARATOR)
    return number != version and number.isascii() and number.isdigit()


def _timeout(request: ProviderRequest) -> float:
    """Seconds left before the request's deadline; 60 without a deadline."""
    if request.deadline is None:
        return _DEFAULT_TIMEOUT_SECONDS
    remaining = (request.deadline - datetime.now(UTC)).total_seconds()
    if remaining <= 0:
        raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)
    return remaining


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
        # Versions are immutable, so their algorithm and public key are too.
        self._lock = threading.Lock()
        self._algorithms: dict[str, str] = {}
        self._public_keys: dict[str, bytes] = {}

    def __repr__(self) -> str:
        return f"GcpKmsProvider(provider_id={self._provider_id!r})"

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def _call(
        self,
        operation: str,
        payload: Mapping[str, Any],
        request: ProviderRequest,
        *,
        decrypting: bool = False,
    ) -> Any:
        method: Callable[..., Any] = getattr(self._client, operation)
        timeout = _timeout(request)
        try:
            # The client library's default retry (up to 60 seconds per call,
            # and no timeout at all for decapsulate) would stack on the SDK's
            # bounded retries and outlive the policy deadline (RFC-0006,
            # RFC-0031), so it is turned off and each call gets only the time
            # left.
            return method(request=dict(payload), retry=None, timeout=timeout)
        except Exception as error:
            raise _translate(error, decrypting=decrypting) from None

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        crypto_key = self._call("get_crypto_key", {"name": key.key_id}, request)
        if key.version is None:
            version = getattr(crypto_key, "primary", None)
        else:
            if not _is_version_of(key.version, key.key_id):
                raise ProviderError(ErrorCode.KEY_NOT_FOUND)
            version = self._call(
                "get_crypto_key_version", {"name": key.version}, request
            )
        version_name = getattr(version, "name", None)
        if type(version_name) is not str or not version_name:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        purpose = _name(getattr(crypto_key, "purpose", None))
        algorithm = _name(getattr(version, "algorithm", None))
        with self._lock:
            self._algorithms[version_name] = algorithm
        capabilities: frozenset[KeyCapability] = frozenset()
        if purpose == "ENCRYPT_DECRYPT" and algorithm == _SYMMETRIC:
            capabilities = frozenset({KeyCapability.WRAP, KeyCapability.UNWRAP})
        elif purpose == "KEY_ENCAPSULATION" and algorithm in _KEM_SUITES:
            # Unwrap needs only Decapsulate; wrap needs ML-KEM locally.
            capabilities = frozenset(
                {KeyCapability.WRAP, KeyCapability.UNWRAP}
                if post_quantum_available()
                else {KeyCapability.UNWRAP}
            )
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
        if key.provider_id != self._provider_id or key.version is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        algorithm = self._algorithm(key.version, request)
        if algorithm in _KEM_SUITES:
            return self._wrap_kem(
                data_key, key, key.version, algorithm, binding, request
            )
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
                request,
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

    def _algorithm(self, version: str, request: ProviderRequest) -> str:
        with self._lock:
            known = self._algorithms.get(version)
        if known is not None:
            return known
        described = self._call("get_crypto_key_version", {"name": version}, request)
        algorithm = _name(getattr(described, "algorithm", None))
        with self._lock:
            self._algorithms[version] = algorithm
        return algorithm

    def _public_key(
        self, version: str, algorithm: str, request: ProviderRequest
    ) -> bytes:
        with self._lock:
            cached = self._public_keys.get(version)
        if cached is not None:
            return cached
        response = self._call(
            "get_public_key",
            {
                "name": version,
                "public_key_format": _KEM_SUITES[algorithm].public_key_format,
            },
            request,
        )
        checksummed = getattr(response, "public_key", None)
        data = getattr(checksummed, "data", None)
        if (
            not isinstance(data, bytes)
            or not data
            or getattr(checksummed, "crc32c_checksum", None) != crc32c(data)
        ):
            raise _corrupted()
        if (
            getattr(response, "name", None) != version
            or _name(getattr(response, "algorithm", None)) != algorithm
        ):
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        with self._lock:
            self._public_keys[version] = data
        return data

    def _wrap_kem(
        self,
        data_key: ReadOnlySecret,
        key: KeyRef,
        version: str,
        algorithm: str,
        binding: bytes,
        request: ProviderRequest,
    ) -> WrappedKey:
        suite = _KEM_SUITES[algorithm]
        public_key = self._public_key(version, algorithm, request)
        try:
            shared, enc = _encapsulate(algorithm, public_key)
        except UnsupportedAlgorithm:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED) from None
        except ValueError:
            # The checksummed key is not a valid key of its algorithm.
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE) from None
        aead_key, nonce = _key_schedule(
            suite,
            shared,
            kem_info(suite.wrapping_algorithm, key.key_id, version, binding),
        )
        view = data_key.readonly_view()
        try:
            sealed = AESGCM(aead_key).encrypt(nonce, bytes(view), b"")
        finally:
            view.release()
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=version,
            wrapping_algorithm=suite.wrapping_algorithm,
            opaque_bytes=enc + sealed,
            metadata={},
        )

    def _unwrap_kem(
        self,
        wrapped_key: WrappedKey,
        algorithm: str,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        suite = _KEM_SUITES[algorithm]
        opaque = wrapped_key.opaque_bytes
        # The version names the key that decapsulates; it must be a version of
        # the key the recipient's key_id names, which is what the Protector
        # checks against its trusted keys (RFC-0031).
        if not _is_version_of(wrapped_key.version, wrapped_key.key_id):
            raise AuthenticationError()
        if len(opaque) <= suite.enc_length:
            raise AuthenticationError()
        enc, sealed = opaque[: suite.enc_length], opaque[suite.enc_length :]
        response = self._call(
            "decapsulate",
            {
                "name": wrapped_key.version,
                "ciphertext": enc,
                "ciphertext_crc32c": crc32c(enc),
            },
            request,
            decrypting=True,
        )
        shared = getattr(response, "shared_secret", None)
        if (
            not isinstance(shared, bytes)
            or getattr(response, "verified_ciphertext_crc32c", False) is not True
            or getattr(response, "shared_secret_crc32c", None) != crc32c(shared)
        ):
            raise _corrupted()
        if getattr(response, "name", None) != wrapped_key.version:
            raise AuthenticationError()
        aead_key, nonce = _key_schedule(
            suite,
            shared,
            kem_info(
                suite.wrapping_algorithm,
                wrapped_key.key_id,
                wrapped_key.version,
                binding,
            ),
        )
        try:
            return SecretBytes(AESGCM(aead_key).decrypt(nonce, sealed, b""))
        except InvalidTag:
            raise AuthenticationError() from None

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        if wrapped_key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        kem_algorithm = _KEM_BY_WRAPPING.get(wrapped_key.wrapping_algorithm)
        if kem_algorithm is not None:
            return self._unwrap_kem(wrapped_key, kem_algorithm, binding, request)
        if wrapped_key.wrapping_algorithm != WRAPPING_ALGORITHM:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        # Cloud KMS picks the version of a symmetric key from the ciphertext
        # and does not report it, so the recorded version can only be checked
        # to be a version of this key; a version pin is not enforced for
        # symmetric keys (RFC-0035 PROV-7).
        if not _is_version_of(wrapped_key.version, wrapped_key.key_id):
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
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
            request,
            decrypting=True,
        )
        plaintext = getattr(response, "plaintext", None)
        if not isinstance(plaintext, bytes) or getattr(
            response, "plaintext_crc32c", None
        ) != crc32c(plaintext):
            raise _corrupted()
        return SecretBytes(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        status = ProviderHealthStatus.UNKNOWN
        if self._health_key is not None:
            try:
                self._call("get_crypto_key", {"name": self._health_key}, request)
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
    "WRAPPING_ALGORITHMS",
    "GcpKmsProvider",
    "binding_aad",
    "crc32c",
    "kem_info",
    "post_quantum_available",
]
