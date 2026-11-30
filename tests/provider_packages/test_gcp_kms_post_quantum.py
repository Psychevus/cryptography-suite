"""Cloud KMS post-quantum key encapsulation (RFC-0022).

The in-memory Cloud KMS below holds real ML-KEM-768, ML-KEM-1024, and X-Wing
private keys, answers ``GetPublicKey`` in the formats Cloud KMS uses
(``NIST_PQC`` and ``XWING_RAW_BYTES``) and ``Decapsulate`` with CRC32C
checks, and never reveals a private key to the provider. Every wrapped key
is also decrypted with pyca/cryptography's own HPKE implementation, which
proves the provider emits standard RFC 9180 ciphertexts.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import cryptography_suite_gcp_kms as gcp_module
import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography_suite_gcp_kms import (
    PROVIDER_ID,
    WRAPPING_ALGORITHMS,
    GcpKmsProvider,
    crc32c,
    kem_info,
    post_quantum_available,
)
from fake_provider import BorrowedSecret

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import KeyCapability, ProviderRequest, WrappedKey
from cryptography_suite.providers.conformance import CHECKS, verify_provider

REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_pq")
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="pq-archive")
KEY = "projects/acme/locations/europe-west4/keyRings/pq/cryptoKeys/archive"
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
ALGORITHMS = ["ML_KEM_768", "ML_KEM_1024", "KEM_XWING"]
#: algorithm -> (pyca HPKE KEM, KDF, encapsulation length)
HPKE_SUITES = {
    "ML_KEM_768": (hpke.KEM.MLKEM768, hpke.KDF.HKDF_SHA256, 1088),
    "ML_KEM_1024": (hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA384, 1568),
    "KEM_XWING": (hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, 1120),
}

requires_ml_kem = pytest.mark.skipif(
    not post_quantum_available(), reason="backend has no ML-KEM"
)


def _error(name: str) -> Exception:
    error_type: type[Exception] = type(name, (Exception,), {})
    return error_type("projects/acme/... sensitive detail")


def _material(algorithm: str) -> tuple[Any, bytes]:
    """A private key held by the fake KMS and its public key bytes."""
    if algorithm == "KEM_XWING":
        m = mlkem.MLKEM768PrivateKey.generate()
        x = x25519.X25519PrivateKey.generate()
        public = m.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()
        return (m, x), public
    key_type = (
        mlkem.MLKEM768PrivateKey
        if algorithm == "ML_KEM_768"
        else mlkem.MLKEM1024PrivateKey
    )
    private = key_type.generate()
    return private, private.public_key().public_bytes_raw()


def _decapsulate(algorithm: str, private: Any, ciphertext: bytes) -> bytes:
    if algorithm == "KEM_XWING":
        m, x = private
        ct_m, ct_x = ciphertext[:1088], ciphertext[1088:]
        shared_m = m.decapsulate(ct_m)
        shared_x = x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        pk_x = x.public_key().public_bytes_raw()
        return hashlib.sha3_256(
            shared_m + shared_x + ct_x + pk_x + XWING_LABEL
        ).digest()
    return bytes(private.decapsulate(ciphertext))


def _check_call_options(retry: object, timeout: object) -> None:
    """The provider turns the client's own retry off and bounds each call."""
    assert retry is None
    assert type(timeout) is float and 0 < timeout <= 600


class FakeKemKms:
    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.calls: list[str] = []
        self.faults: dict[str, list[Exception]] = {}

    def create(self, algorithm: str, name: str = KEY) -> str:
        self.keys[name] = {"versions": {}, "algorithm": algorithm}
        return self.add_version(name)

    def add_version(self, name: str = KEY) -> str:
        key = self.keys[name]
        version = f"{name}/cryptoKeyVersions/{len(key['versions']) + 1}"
        private, public = _material(key["algorithm"])
        key["versions"][version] = SimpleNamespace(
            name=version,
            algorithm=key["algorithm"],
            state="ENABLED",
            private=private,
            public=public,
        )
        key["primary"] = version
        return version

    def _enter(self, operation: str) -> None:
        self.calls.append(operation)
        if self.faults.get(operation):
            raise self.faults[operation].pop(0)

    def _version(self, name: str) -> Any:
        key = self.keys.get(name.split("/cryptoKeyVersions/")[0])
        if key is None or name not in key["versions"]:
            raise _error("NotFound")
        return key["versions"][name]

    def get_crypto_key(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("get_crypto_key")
        if request["name"] not in self.keys:
            raise _error("NotFound")
        key = self.keys[request["name"]]
        return SimpleNamespace(
            name=request["name"],
            purpose="KEY_ENCAPSULATION",
            primary=key["versions"][key["primary"]],
        )

    def get_crypto_key_version(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("get_crypto_key_version")
        return self._version(request["name"])

    def get_public_key(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("get_public_key")
        version = self._version(request["name"])
        expected = "XWING_RAW_BYTES" if version.algorithm == "KEM_XWING" else "NIST_PQC"
        assert request["public_key_format"] == expected
        return SimpleNamespace(
            name=version.name,
            algorithm=version.algorithm,
            public_key=SimpleNamespace(
                data=version.public, crc32c_checksum=crc32c(version.public)
            ),
            public_key_format=expected,
        )

    def decapsulate(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("decapsulate")
        version = self._version(request["name"])
        if version.state != "ENABLED":
            raise _error("FailedPrecondition")
        ciphertext = request["ciphertext"]
        assert request["ciphertext_crc32c"] == crc32c(ciphertext)
        try:
            shared = _decapsulate(version.algorithm, version.private, ciphertext)
        except ValueError:
            raise _error("InvalidArgument") from None
        return SimpleNamespace(
            name=version.name,
            shared_secret=shared,
            shared_secret_crc32c=crc32c(shared),
            verified_ciphertext_crc32c=True,
        )

    def encrypt(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        raise _error("InvalidArgument")

    def decrypt(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        raise _error("InvalidArgument")


def _wrap(provider: GcpKmsProvider, version: str, binding: bytes = b"h") -> WrappedKey:
    return provider.wrap_data_key(
        BorrowedSecret(bytes(range(32))),
        key=KeyRef(PROVIDER_ID, KEY, version),
        binding=binding,
        request=REQUEST,
    )


def _unwrap(
    provider: GcpKmsProvider, wrapped: WrappedKey, binding: bytes = b"h"
) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=binding, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


def _pyca_private(private: Any) -> Any:
    if isinstance(private, tuple):
        return hpke.MLKEM768X25519PrivateKey(*private)
    return private


@requires_ml_kem
@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_round_trip_and_standard_hpke_interoperability(algorithm: str) -> None:
    kms = FakeKemKms()
    version = kms.create(algorithm)
    provider = GcpKmsProvider(kms)
    protector = Protector(
        provider=provider, policy=Policy(), primary_key=KeyRef(PROVIDER_ID, KEY)
    )
    envelope = protector.seal(b"quantum-safe archive", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"quantum-safe archive"
    assert protector.inspect(envelope).recipients == (
        KeyRef(PROVIDER_ID, KEY, version),
    )

    wrapped = _wrap(provider, version)
    kem, kdf, enc_length = HPKE_SUITES[algorithm]
    assert wrapped.wrapping_algorithm in WRAPPING_ALGORITHMS
    assert len(wrapped.opaque_bytes) == enc_length + 32 + 16
    # pyca/cryptography's independent HPKE decrypts the provider's output.
    info = kem_info(wrapped.wrapping_algorithm, KEY, version, b"h")
    private = kms.keys[KEY]["versions"][version].private
    assert hpke.Suite(kem, kdf, hpke.AEAD.AES_256_GCM).decrypt(
        wrapped.opaque_bytes, _pyca_private(private), info=info
    ) == bytes(range(32))
    # The public key was fetched once, then cached.
    _wrap(provider, version)
    assert kms.calls.count("get_public_key") == 1


@requires_ml_kem
@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_the_conformance_kit_passes(algorithm: str) -> None:
    kms = FakeKemKms()
    version = kms.create(algorithm)
    assert (
        verify_provider(GcpKmsProvider(kms), KeyRef(PROVIDER_ID, KEY, version))
        == CHECKS
    )


@requires_ml_kem
def test_wraps_are_bound_and_tampering_fails() -> None:
    kms = FakeKemKms()
    version = kms.create("KEM_XWING")
    provider = GcpKmsProvider(kms)
    wrapped = _wrap(provider, version)
    assert _unwrap(provider, wrapped) == bytes(range(32))
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")
    opaque = wrapped.opaque_bytes
    for position in (0, 1087, 1088, 1119, 1120, len(opaque) - 1):
        altered = bytearray(opaque)
        altered[position] ^= 0x01
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=bytes(altered)))
    for short in (opaque[:1120], opaque[:10]):
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=short))
    # Another version of the same key cannot unwrap it.
    other = kms.add_version()
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, version=other))


@requires_ml_kem
def test_rotation_and_rewrap() -> None:
    kms = FakeKemKms()
    first = kms.create("ML_KEM_1024")
    provider = GcpKmsProvider(kms)
    protector = Protector(
        provider=provider, policy=Policy(), primary_key=KeyRef(PROVIDER_ID, KEY)
    )
    envelope = protector.seal(b"ledger", context=CONTEXT)
    second = kms.add_version()
    moved = protector.rewrap(envelope, destination_key=KeyRef(PROVIDER_ID, KEY))
    assert protector.inspect(moved).recipients == (KeyRef(PROVIDER_ID, KEY, second),)
    assert protector.open(moved, context=CONTEXT) == b"ledger"
    kms.keys[KEY]["versions"][first].state = "DISABLED"
    assert protector.open(moved, context=CONTEXT) == b"ledger"


@requires_ml_kem
def test_untrustworthy_responses_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    kms = FakeKemKms()
    version = kms.create("ML_KEM_768")
    real_public = kms.get_public_key

    def public_key_with(**changes: Any) -> Any:
        def answer(*, request: dict[str, Any], **options: Any) -> Any:
            response = real_public(request=request, **options)
            checksummed = response.public_key
            for name, value in changes.items():
                target = (
                    checksummed if name in {"data", "crc32c_checksum"} else response
                )
                setattr(target, name, value)
            return response

        return answer

    for changes, code, retryable in (
        ({"crc32c_checksum": 0}, ErrorCode.PROVIDER_UNAVAILABLE, True),
        ({"data": b""}, ErrorCode.PROVIDER_UNAVAILABLE, True),
        ({"data": None}, ErrorCode.PROVIDER_UNAVAILABLE, True),
        ({"name": KEY + "/cryptoKeyVersions/9"}, ErrorCode.KEY_VERSION_STALE, False),
        ({"algorithm": "ML_KEM_1024"}, ErrorCode.KEY_VERSION_STALE, False),
        (
            {"data": b"\xff" * 1184, "crc32c_checksum": crc32c(b"\xff" * 1184)},
            ErrorCode.PROVIDER_UNAVAILABLE,
            False,
        ),
    ):
        monkeypatch.setattr(kms, "get_public_key", public_key_with(**changes))
        with pytest.raises(ProviderError) as captured:
            _wrap(GcpKmsProvider(kms), version)
        assert (captured.value.code, captured.value.retryable) == (code, retryable)
    monkeypatch.setattr(kms, "get_public_key", real_public)

    provider = GcpKmsProvider(kms)
    wrapped = _wrap(provider, version)
    real_decapsulate = kms.decapsulate
    decapsulate_cases: list[tuple[dict[str, Any], type[Exception]]] = [
        ({"shared_secret": None}, ProviderError),
        ({"shared_secret_crc32c": 0}, ProviderError),
        ({"verified_ciphertext_crc32c": False}, ProviderError),
        ({"name": KEY + "/cryptoKeyVersions/9"}, AuthenticationError),
    ]
    for changes, error in decapsulate_cases:

        def answer(
            *,
            request: dict[str, Any],
            changes: dict[str, Any] = changes,
            **options: Any,
        ) -> Any:
            response = real_decapsulate(request=request, **options)
            for name, value in changes.items():
                setattr(response, name, value)
            return response

        monkeypatch.setattr(kms, "decapsulate", answer)
        with pytest.raises(error):
            _unwrap(provider, wrapped)
    monkeypatch.setattr(kms, "decapsulate", real_decapsulate)
    kms.faults["decapsulate"] = [_error("InvalidArgument")]
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped)


def test_clients_without_ml_kem_can_still_unwrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runs on every backend: wrapping needs ML-KEM, recovery does not."""

    class NoMlKem:
        @staticmethod
        def mlkem_supported() -> bool:
            return False

    def unsupported(algorithm: str, public_key: bytes) -> tuple[bytes, bytes]:
        raise UnsupportedAlgorithm("no ML-KEM")

    version = f"{KEY}/cryptoKeyVersions/1"
    public = bytes(1184)
    kms = SimpleNamespace(
        encrypt=None,
        decrypt=None,
        get_crypto_key=lambda request, **options: SimpleNamespace(
            purpose="KEY_ENCAPSULATION",
            primary=SimpleNamespace(
                name=version, algorithm="ML_KEM_768", state="ENABLED"
            ),
        ),
        get_crypto_key_version=lambda request, **options: SimpleNamespace(
            name=version, algorithm="ML_KEM_768"
        ),
        get_public_key=lambda request, **options: SimpleNamespace(
            name=version,
            algorithm="ML_KEM_768",
            public_key=SimpleNamespace(data=public, crc32c_checksum=crc32c(public)),
        ),
    )
    for operation in ("encrypt", "decrypt"):
        setattr(kms, operation, lambda request, **options: None)
    monkeypatch.setattr(gcp_module, "_backend", NoMlKem())
    monkeypatch.setattr(gcp_module, "_encapsulate", unsupported)
    assert post_quantum_available() is False
    provider = GcpKmsProvider(kms)
    described = provider.describe_key(KeyRef(PROVIDER_ID, KEY), request=REQUEST)
    assert described.capabilities == {KeyCapability.UNWRAP}
    with pytest.raises(ProviderError) as captured:
        _wrap(provider, version)
    assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED


@requires_ml_kem
@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_requests_are_valid_cloud_kms_messages(
    algorithm: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every request the provider sends parses as the real SDK message type.

    proto-plus rejects unknown fields and wrong types, so a misspelled field
    or enum name fails here instead of against the live service.
    """
    kms_types = pytest.importorskip("google.cloud.kms")
    message_types = {
        "get_crypto_key": kms_types.GetCryptoKeyRequest,
        "get_crypto_key_version": kms_types.GetCryptoKeyVersionRequest,
        "get_public_key": kms_types.GetPublicKeyRequest,
        "decapsulate": kms_types.DecapsulateRequest,
    }
    kms = FakeKemKms()
    version = kms.create(algorithm)
    sent: list[tuple[str, dict[str, Any]]] = []
    for operation in message_types:
        real = getattr(kms, operation)

        def recording(
            *,
            request: dict[str, Any],
            operation: str = operation,
            real: Any = real,
            **options: Any,
        ) -> Any:
            sent.append((operation, dict(request)))
            return real(request=request, **options)

        monkeypatch.setattr(kms, operation, recording)
    provider = GcpKmsProvider(kms)
    protector = Protector(
        provider=provider, policy=Policy(), primary_key=KeyRef(PROVIDER_ID, KEY)
    )
    envelope = protector.seal(b"x", context=CONTEXT)
    protector.open(envelope, context=CONTEXT)
    provider.describe_key(KeyRef(PROVIDER_ID, KEY, version), request=REQUEST)
    assert {operation for operation, _ in sent} == set(message_types)
    for operation, request in sent:
        message = message_types[operation](request)
        assert message.name == request["name"]
        if operation == "get_public_key":
            assert message.public_key_format.name == request["public_key_format"]
        if operation == "decapsulate":
            assert message.ciphertext_crc32c == crc32c(request["ciphertext"])


@requires_ml_kem
def test_a_version_of_another_key_is_refused_before_kms_is_asked() -> None:
    """RFC-0031 F-2: the decapsulating version must belong to the key_id."""
    kms = FakeKemKms()
    kms.create("ML_KEM_768")
    other = KEY.replace("/archive", "/attacker")
    attacker_version = kms.create("ML_KEM_768", name=other)
    provider = GcpKmsProvider(kms)
    wrapped = provider.wrap_data_key(
        BorrowedSecret(bytes(range(32))),
        key=KeyRef(PROVIDER_ID, other, attacker_version),
        binding=b"h",
        request=REQUEST,
    )
    assert _unwrap(provider, wrapped) == bytes(range(32))
    kms.calls.clear()
    for version in (
        attacker_version,
        f"{KEY}/cryptoKeyVersions/",
        f"{KEY}/cryptoKeyVersions/1x",
        f"{KEY}/cryptoKeyVersions/\uff11",
        KEY,
    ):
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, key_id=KEY, version=version))
    assert kms.calls == []
    with pytest.raises(ProviderError) as unknown:
        provider.describe_key(
            KeyRef(PROVIDER_ID, KEY, f"{KEY}/cryptoKeyVersions/1x"), request=REQUEST
        )
    assert unknown.value.code is ErrorCode.KEY_NOT_FOUND
