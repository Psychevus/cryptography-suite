"""cryptography-suite-gcp-kms through the real google-cloud-kms client.

The other Cloud KMS tests drive the provider against fakes that take plain
dictionaries. Here the provider drives the real ``KeyManagementServiceClient``:
every request dictionary is coerced into the official proto-plus request type
(an unknown field or a wrong type fails), the client's own method wrapping
runs with the retry and timeout the provider passes, and every response is a
real proto message with its real enums and wrapper types. Errors are the real
``google.api_core`` exception classes. Only the network is replaced, by an
in-process transport.

This test found RFC-0031 F-9: the client library's default retry (up to 60
seconds per call, and no timeout at all for ``decapsulate``) used to stack on
the SDK's bounded retries and outlive the policy's deadline.
"""

from __future__ import annotations

import importlib
import secrets
import struct
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

kms_v1 = pytest.importorskip("google.cloud.kms_v1")
# The Google libraries are untyped; they are used here as Any.
api: Any = importlib.import_module("google.api_core.exceptions")
gapic_v1: Any = importlib.import_module("google.api_core.gapic_v1")
AnonymousCredentials: Any = importlib.import_module(
    "google.auth.credentials"
).AnonymousCredentials
KeyManagementServiceTransport: Any = importlib.import_module(
    "google.cloud.kms_v1.services.key_management_service.transports.base"
).KeyManagementServiceTransport

from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography_suite_gcp_kms import (  # noqa: E402
    PROVIDER_ID,
    GcpKmsProvider,
    binding_aad,
    crc32c,
    post_quantum_available,
)
from test_gcp_kms_post_quantum import _decapsulate, _material  # noqa: E402

from cryptography_suite import (  # noqa: E402
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    PolicyError,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import ProviderRequest  # noqa: E402
from cryptography_suite.providers import retry as retry_module  # noqa: E402
from cryptography_suite.providers.conformance import CHECKS, verify_provider  # noqa: E402

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="client")
RING = "projects/acme/locations/europe-west4/keyRings/main"
SYMMETRIC = f"{RING}/cryptoKeys/orders"
Algorithm = kms_v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
State = kms_v1.CryptoKeyVersion.CryptoKeyVersionState
Purpose = kms_v1.CryptoKey.CryptoKeyPurpose
Format = kms_v1.PublicKey.PublicKeyFormat
requires_ml_kem = pytest.mark.skipif(
    not post_quantum_available(), reason="backend has no ML-KEM"
)


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


class Backend:
    """Cloud KMS semantics over real request and response protos."""

    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, Any, Any]] = []
        self.faults: dict[str, list[Exception]] = {}

    # -- key management ------------------------------------------------

    def create(self, name: str, algorithm: str = "GOOGLE_SYMMETRIC_ENCRYPTION") -> str:
        purpose = (
            Purpose.ENCRYPT_DECRYPT
            if algorithm == "GOOGLE_SYMMETRIC_ENCRYPTION"
            else Purpose.KEY_ENCAPSULATION
        )
        self.keys[name] = {"purpose": purpose, "algorithm": algorithm, "versions": {}}
        return self.add_version(name)

    def add_version(self, name: str) -> str:
        key = self.keys[name]
        version = f"{name}/cryptoKeyVersions/{len(key['versions']) + 1}"
        if key["algorithm"] == "GOOGLE_SYMMETRIC_ENCRYPTION":
            private, public = AESGCM.generate_key(bit_length=256), b""
        else:
            private, public = _material(key["algorithm"])
        key["versions"][version] = {
            "state": State.ENABLED,
            "private": private,
            "public": public,
        }
        key["primary"] = version
        return version

    def _version(self, name: str) -> dict[str, Any]:
        key = self.keys.get(name.split("/cryptoKeyVersions/")[0])
        if key is None or name not in key["versions"]:
            raise api.NotFound(f"{name} not found")
        return dict(key["versions"][name], name=name, algorithm=key["algorithm"])

    def _version_proto(self, name: str) -> Any:
        version = self._version(name)
        return kms_v1.CryptoKeyVersion(
            name=name,
            algorithm=Algorithm[version["algorithm"]],
            state=version["state"],
        )

    def _enter(self, operation: str, request: Any, timeout: Any) -> None:
        self.calls.append((operation, request, timeout))
        if self.faults.get(operation):
            raise self.faults[operation].pop(0)

    # -- RPCs ----------------------------------------------------------

    def get_crypto_key(self, request: Any, *, timeout: Any = None, **_: Any) -> Any:
        self._enter("get_crypto_key", request, timeout)
        key = self.keys.get(request.name)
        if key is None:
            raise api.NotFound(f"{request.name} not found")
        return kms_v1.CryptoKey(
            name=request.name,
            purpose=key["purpose"],
            primary=self._version_proto(key["primary"]),
        )

    def get_crypto_key_version(
        self, request: Any, *, timeout: Any = None, **_: Any
    ) -> Any:
        self._enter("get_crypto_key_version", request, timeout)
        return self._version_proto(request.name)

    def encrypt(self, request: Any, *, timeout: Any = None, **_: Any) -> Any:
        self._enter("encrypt", request, timeout)
        version = self._version(request.name)
        if request.plaintext_crc32c != crc32c(
            request.plaintext
        ) or request.additional_authenticated_data_crc32c != crc32c(
            request.additional_authenticated_data
        ):
            raise api.InvalidArgument("checksum mismatch")
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(version["private"]).encrypt(
            nonce, request.plaintext, request.additional_authenticated_data
        )
        name = request.name.encode()
        ciphertext = struct.pack(">H", len(name)) + name + nonce + sealed
        return kms_v1.EncryptResponse(
            name=request.name,
            ciphertext=ciphertext,
            ciphertext_crc32c=crc32c(ciphertext),
            verified_plaintext_crc32c=True,
            verified_additional_authenticated_data_crc32c=True,
            protection_level=kms_v1.ProtectionLevel.HSM,
        )

    def decrypt(self, request: Any, *, timeout: Any = None, **_: Any) -> Any:
        self._enter("decrypt", request, timeout)
        blob = request.ciphertext
        if request.ciphertext_crc32c != crc32c(blob):
            raise api.InvalidArgument("checksum mismatch")
        (length,) = struct.unpack(">H", blob[:2])
        name = blob[2 : 2 + length].decode(errors="replace")
        if not name.startswith(request.name + "/cryptoKeyVersions/"):
            raise api.InvalidArgument("ciphertext is not for this key")
        version = self._version(name)
        if version["state"] != State.ENABLED:
            raise api.FailedPrecondition(f"{name} is not enabled")
        body = blob[2 + length :]
        try:
            plaintext = AESGCM(version["private"]).decrypt(
                body[:12], body[12:], request.additional_authenticated_data
            )
        except InvalidTag:
            raise api.InvalidArgument("decryption failed") from None
        return kms_v1.DecryptResponse(
            plaintext=plaintext, plaintext_crc32c=crc32c(plaintext), used_primary=True
        )

    def get_public_key(self, request: Any, *, timeout: Any = None, **_: Any) -> Any:
        self._enter("get_public_key", request, timeout)
        version = self._version(request.name)
        expected = (
            Format.XWING_RAW_BYTES
            if version["algorithm"] == "KEM_XWING"
            else Format.NIST_PQC
        )
        if request.public_key_format != expected:
            raise api.InvalidArgument("unsupported public key format")
        public = version["public"]
        return kms_v1.PublicKey(
            name=request.name,
            algorithm=Algorithm[version["algorithm"]],
            public_key=kms_v1.ChecksummedData(
                data=public, crc32c_checksum=crc32c(public)
            ),
            public_key_format=expected,
        )

    def decapsulate(self, request: Any, *, timeout: Any = None, **_: Any) -> Any:
        self._enter("decapsulate", request, timeout)
        version = self._version(request.name)
        if request.ciphertext_crc32c != crc32c(request.ciphertext):
            raise api.InvalidArgument("checksum mismatch")
        try:
            shared = _decapsulate(
                version["algorithm"], version["private"], request.ciphertext
            )
        except ValueError:
            raise api.InvalidArgument("malformed ciphertext") from None
        return kms_v1.DecapsulateResponse(
            name=request.name,
            shared_secret=shared,
            shared_secret_crc32c=crc32c(shared),
            verified_ciphertext_crc32c=True,
        )


_IMPLEMENTED = (
    "encrypt",
    "decrypt",
    "get_crypto_key",
    "get_crypto_key_version",
    "get_public_key",
    "decapsulate",
)


class _Rpcs:
    """Every RPC name: the backend's for those it implements, a stub otherwise."""

    def __init__(self, backend: Backend) -> None:
        self._backend = backend
        self._stubs: dict[str, Any] = {}

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        if name in _IMPLEMENTED:
            return getattr(self._backend, name)

        def unimplemented(*arguments: Any, **keywords: Any) -> Any:
            raise NotImplementedError(name)

        return self._stubs.setdefault(name, unimplemented)


class InProcessTransport(KeyManagementServiceTransport):  # type: ignore[misc]
    """The real client stack over ``Backend`` instead of gRPC."""

    def __init__(self, backend: Backend) -> None:
        self._backend = backend
        super().__init__(credentials=AnonymousCredentials())
        # The gRPC transport does this once its stubs exist; so does this one.
        self._prep_wrapped_messages(gapic_v1.client_info.DEFAULT_CLIENT_INFO)

    def _prep_wrapped_messages(self, client_info: Any) -> None:
        # The library's own table, with its real default retry and timeout
        # per method, built over a stand-in that answers every RPC name.
        stand_in = _Rpcs(self._backend)
        KeyManagementServiceTransport._prep_wrapped_messages(stand_in, client_info)
        self._wrapped_methods = {
            getattr(self, name): stand_in._wrapped_methods[getattr(stand_in, name)]
            for name in _IMPLEMENTED
        }

    @property
    def encrypt(self) -> Any:
        return self._backend.encrypt

    @property
    def decrypt(self) -> Any:
        return self._backend.decrypt

    @property
    def get_crypto_key(self) -> Any:
        return self._backend.get_crypto_key

    @property
    def get_crypto_key_version(self) -> Any:
        return self._backend.get_crypto_key_version

    @property
    def get_public_key(self) -> Any:
        return self._backend.get_public_key

    @property
    def decapsulate(self) -> Any:
        return self._backend.decapsulate

    @property
    def kind(self) -> str:
        return "in-process"

    def close(self) -> None:
        return None


def _client(backend: Backend) -> Any:
    return kms_v1.KeyManagementServiceClient(transport=InProcessTransport(backend))


def _protector(backend: Backend, key: str, **policy: Any) -> Protector:
    return Protector(
        provider=GcpKmsProvider(_client(backend)),
        policy=Policy(**policy),
        primary_key=KeyRef(PROVIDER_ID, key),
    )


def test_synthetic_trial_report() -> None:
    from tools.service_trial import exercise

    backend = Backend()
    backend.create(SYMMETRIC)
    protector = _protector(backend, SYMMETRIC)
    result = exercise(protector)
    assert result["round_trip"] == "passed"
    assert result["other_tenant"] == result["modified_data"] == "rejected"
    assert result["service_evidence"] == "operator-required"


def test_end_to_end_through_the_real_client() -> None:
    backend = Backend()
    backend.create(SYMMETRIC)
    protector = _protector(backend, SYMMETRIC)
    envelope = protector.seal(b"invoice 7", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"invoice 7"
    second = backend.add_version(SYMMETRIC)
    rewrapped = protector.rewrap(
        envelope, destination_key=KeyRef(PROVIDER_ID, SYMMETRIC, second)
    )
    assert protector.open(rewrapped, context=CONTEXT) == b"invoice 7"
    provider = GcpKmsProvider(_client(backend))
    assert verify_provider(provider, KeyRef(PROVIDER_ID, SYMMETRIC)) == CHECKS

    # What went over the (replaced) wire is the official message types.
    sent = {operation for operation, _, _ in backend.calls}
    assert sent == {"get_crypto_key", "get_crypto_key_version", "encrypt", "decrypt"}
    for operation, request, _ in backend.calls:
        assert (
            type(request).__name__
            == "".join(part.title() for part in operation.split("_")) + "Request"
        )
        if operation == "encrypt":
            assert request.plaintext_crc32c == crc32c(request.plaintext)
            assert len(request.additional_authenticated_data) == len(binding_aad(b""))


def test_the_client_never_retries_and_every_call_is_bounded() -> None:
    backend = Backend()
    backend.create(SYMMETRIC)
    protector = _protector(
        backend, SYMMETRIC, provider_max_attempts=2, provider_timeout_ms=5000
    )
    envelope = protector.seal(b"x", context=CONTEXT)
    # One transient failure: the SDK retries once; the library does not.
    backend.faults["decrypt"] = [api.ServiceUnavailable("try later")]
    backend.calls.clear()
    assert protector.open(envelope, context=CONTEXT) == b"x"
    assert [operation for operation, _, _ in backend.calls] == ["decrypt", "decrypt"]
    for _, _, timeout in backend.calls:
        assert type(timeout) is float and 0 < timeout <= 5.0
    # Three failures: the policy's two attempts are all there is. (With the
    # library's default retry, a third, hidden call would have succeeded.)
    backend.faults["decrypt"] = [api.ServiceUnavailable(str(n)) for n in range(3)]
    backend.calls.clear()
    with pytest.raises(ProviderError) as unavailable:
        protector.open(envelope, context=CONTEXT)
    assert unavailable.value.code is ErrorCode.PROVIDER_UNAVAILABLE
    assert [operation for operation, _, _ in backend.calls] == ["decrypt", "decrypt"]


def test_a_passed_deadline_is_not_sent() -> None:
    backend = Backend()
    backend.create(SYMMETRIC)
    provider = GcpKmsProvider(_client(backend))
    expired = ProviderRequest(
        deadline=datetime.now(UTC) - timedelta(seconds=1),
        cancel=None,
        operation_id="op_late",
    )
    with pytest.raises(ProviderError) as late:
        provider.describe_key(KeyRef(PROVIDER_ID, SYMMETRIC), request=expired)
    assert (late.value.code, late.value.retryable) == (ErrorCode.PROVIDER_TIMEOUT, True)
    assert backend.calls == []
    undated = ProviderRequest(deadline=None, cancel=None, operation_id="op_free")
    provider.describe_key(KeyRef(PROVIDER_ID, SYMMETRIC), request=undated)
    # The provider passes 60 seconds. google-api-core's deadline wrapper then
    # subtracts the time since it wrapped the call, once that exceeds 1 ms
    # (it did on a busy Windows runner: 59.9989), so allow under a second.
    assert 59.0 < backend.calls[-1][2] <= 60.0


@pytest.mark.parametrize(
    ("error", "family", "code"),
    [
        (api.NotFound("x"), ProviderError, ErrorCode.KEY_NOT_FOUND),
        (api.PermissionDenied("x"), ProviderError, ErrorCode.PROVIDER_AUTH_FAILED),
        (api.Unauthenticated("x"), ProviderError, ErrorCode.PROVIDER_AUTH_FAILED),
        (api.FailedPrecondition("x"), PolicyError, ErrorCode.KEY_STATE_DENIED),
        (api.ResourceExhausted("x"), ProviderError, ErrorCode.PROVIDER_RATE_LIMITED),
        (api.DeadlineExceeded("x"), ProviderError, ErrorCode.PROVIDER_TIMEOUT),
        (api.ServiceUnavailable("x"), ProviderError, ErrorCode.PROVIDER_UNAVAILABLE),
        (api.InternalServerError("x"), ProviderError, ErrorCode.PROVIDER_UNAVAILABLE),
        (api.Aborted("x"), ProviderError, ErrorCode.PROVIDER_UNAVAILABLE),
        (
            api.InvalidArgument("x"),
            AuthenticationError,
            ErrorCode.AUTHENTICATION_FAILED,
        ),
    ],
    ids=lambda value: type(value).__name__ if isinstance(value, Exception) else "",
)
def test_real_exceptions_map_to_stable_errors(
    error: Exception, family: type[Exception], code: ErrorCode
) -> None:
    backend = Backend()
    backend.create(SYMMETRIC)
    protector = _protector(backend, SYMMETRIC, provider_max_attempts=1)
    envelope = protector.seal(b"x", context=CONTEXT)
    backend.faults["decrypt"] = [error]
    with pytest.raises(family) as raised:
        protector.open(envelope, context=CONTEXT)
    assert raised.value.code is code  # type: ignore[attr-defined]
    assert "projects/" not in str(raised.value)


def test_a_disabled_version_is_reported_and_refused() -> None:
    backend = Backend()
    first = backend.create(SYMMETRIC)
    protector = _protector(backend, SYMMETRIC)
    envelope = protector.seal(b"x", context=CONTEXT)
    backend.keys[SYMMETRIC]["versions"][first]["state"] = State.DISABLED
    provider = GcpKmsProvider(_client(backend))
    request = ProviderRequest(deadline=None, cancel=None, operation_id="op_state")
    described = provider.describe_key(
        KeyRef(PROVIDER_ID, SYMMETRIC, first), request=request
    )
    assert described.state.value == "disabled"
    with pytest.raises(PolicyError) as refused:
        protector.open(envelope, context=CONTEXT)
    assert refused.value.code is ErrorCode.KEY_STATE_DENIED


def test_an_untrusted_key_in_the_same_project_is_never_asked() -> None:
    """RFC-0031 F-1 through the real client."""
    backend = Backend()
    backend.create(SYMMETRIC)
    attacker = f"{RING}/cryptoKeys/attacker"
    backend.create(attacker)
    forged = _protector(backend, attacker).seal(b"pay mallory", context=CONTEXT)
    reader = _protector(backend, SYMMETRIC)
    backend.calls.clear()
    with pytest.raises(ProviderError) as refused:
        reader.open(forged, context=CONTEXT)
    assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    assert all(operation != "decrypt" for operation, _, _ in backend.calls)


@requires_ml_kem
@pytest.mark.parametrize("algorithm", ["ML_KEM_768", "ML_KEM_1024", "KEM_XWING"])
def test_post_quantum_keys_through_the_real_client(algorithm: str) -> None:
    backend = Backend()
    name = f"{RING}/cryptoKeys/{algorithm.lower()}"
    backend.create(name, algorithm)
    protector = _protector(backend, name)
    envelope = protector.seal(b"for the next fifty years", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"for the next fifty years"
    operations = [operation for operation, _, _ in backend.calls]
    assert "get_public_key" in operations and "decapsulate" in operations
    assert "encrypt" not in operations and "decrypt" not in operations
    for operation, _, timeout in backend.calls:
        # decapsulate has no library default timeout; the provider sets one.
        assert type(timeout) is float and timeout > 0, operation
