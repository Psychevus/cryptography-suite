"""cryptography-suite-gcp-kms against a faithful in-memory Cloud KMS."""

from __future__ import annotations

import enum
import secrets
import struct
from collections import defaultdict
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography_suite_gcp_kms import (
    _ERRORS,
    PROVIDER_ID,
    GcpKmsProvider,
    binding_aad,
    crc32c,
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
from cryptography_suite.providers import (
    KeyCapability,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)
from cryptography_suite.providers import retry as retry_module
from cryptography_suite.providers.conformance import CHECKS, verify_provider

REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_test")
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="analytics")
KEY = "projects/acme/locations/europe-west4/keyRings/data/cryptoKeys/events"


def _check_call_options(retry: object, timeout: object) -> None:
    """The provider turns the client's own retry off and bounds each call."""
    assert retry is None
    assert type(timeout) is float and 0 < timeout <= 600


class Purpose(enum.Enum):
    ENCRYPT_DECRYPT = 1
    ASYMMETRIC_DECRYPT = 6


class State(enum.Enum):
    ENABLED = 1
    DISABLED = 2
    DESTROYED = 3
    DESTROY_SCHEDULED = 4
    PENDING_GENERATION = 5


class Algorithm(enum.Enum):
    GOOGLE_SYMMETRIC_ENCRYPTION = 1
    RSA_DECRYPT_OAEP_2048_SHA256 = 2


def _error(name: str) -> Exception:
    """Exceptions named like google.api_core.exceptions."""
    error_type: type[Exception] = type(name, (Exception,), {})
    return error_type("projects/acme/... sensitive detail")


class FakeCloudKms:
    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.faults: defaultdict[str, list[Exception]] = defaultdict(list)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def create(self, name: str = KEY, **options: Any) -> str:
        self.keys[name] = {
            "purpose": options.get("purpose", Purpose.ENCRYPT_DECRYPT),
            "versions": {},
        }
        return self.add_version(name, **options)

    def add_version(self, name: str = KEY, **options: Any) -> str:
        versions = self.keys[name]["versions"]
        version = f"{name}/cryptoKeyVersions/{len(versions) + 1}"
        versions[version] = SimpleNamespace(
            name=version,
            state=options.get("state", State.ENABLED),
            algorithm=options.get("algorithm", Algorithm.GOOGLE_SYMMETRIC_ENCRYPTION),
            material=AESGCM.generate_key(bit_length=256),
        )
        self.keys[name]["primary"] = version
        return version

    def _enter(self, operation: str, request: dict[str, Any]) -> None:
        self.calls.append((operation, request))
        if self.faults[operation]:
            raise self.faults[operation].pop(0)

    def _key(self, name: str) -> dict[str, Any]:
        if name not in self.keys:
            raise _error("NotFound")
        return self.keys[name]

    def get_crypto_key(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("get_crypto_key", request)
        key = self._key(request["name"])
        primary = key["versions"][key["primary"]]
        return SimpleNamespace(
            name=request["name"], purpose=key["purpose"], primary=primary
        )

    def get_crypto_key_version(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("get_crypto_key_version", request)
        name = request["name"]
        key = self._key(name.split("/cryptoKeyVersions/")[0])
        if name not in key["versions"]:
            raise _error("NotFound")
        return key["versions"][name]

    def encrypt(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("encrypt", request)
        name = request["name"]
        key = self._key(name.split("/cryptoKeyVersions/")[0])
        version = key["versions"].get(name) or key["versions"][key["primary"]]
        if version.state is not State.ENABLED:
            raise _error("FailedPrecondition")
        assert request["plaintext_crc32c"] == crc32c(request["plaintext"])
        aad = request["additional_authenticated_data"]
        assert request["additional_authenticated_data_crc32c"] == crc32c(aad)
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(version.material).encrypt(nonce, request["plaintext"], aad)
        ciphertext = (
            struct.pack(">H", len(version.name))
            + version.name.encode()
            + nonce
            + sealed
        )
        return SimpleNamespace(
            name=version.name,
            ciphertext=ciphertext,
            ciphertext_crc32c=crc32c(ciphertext),
            verified_plaintext_crc32c=True,
            verified_additional_authenticated_data_crc32c=True,
        )

    def decrypt(
        self, *, request: dict[str, Any], retry: object, timeout: object
    ) -> Any:
        _check_call_options(retry, timeout)
        self._enter("decrypt", request)
        key = self._key(request["name"])
        ciphertext: bytes = request["ciphertext"]
        assert request["ciphertext_crc32c"] == crc32c(ciphertext)
        (length,) = struct.unpack(">H", ciphertext[:2])
        version = key["versions"].get(
            ciphertext[2 : 2 + length].decode(errors="replace")
        )
        if version is None:
            raise _error("InvalidArgument")
        if version.state is not State.ENABLED:
            raise _error("FailedPrecondition")
        body = ciphertext[2 + length :]
        try:
            plaintext = AESGCM(version.material).decrypt(
                body[:12], body[12:], request["additional_authenticated_data"]
            )
        except InvalidTag:
            raise _error("InvalidArgument") from None
        return SimpleNamespace(plaintext=plaintext, plaintext_crc32c=crc32c(plaintext))


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


@pytest.fixture
def kms() -> FakeCloudKms:
    service = FakeCloudKms()
    service.create()
    return service


def test_crc32c_matches_the_castagnoli_check_value() -> None:
    assert crc32c(b"123456789") == 0xE3069283
    assert crc32c(b"") == 0


def test_passes_the_provider_conformance_kit(kms: FakeCloudKms) -> None:
    provider = GcpKmsProvider(kms, health_key=KEY)
    assert verify_provider(provider, KeyRef(PROVIDER_ID, KEY)) == CHECKS


def test_rotation_moves_envelopes_to_the_new_primary_version(kms: FakeCloudKms) -> None:
    protector = Protector(
        provider=GcpKmsProvider(kms),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, KEY),
    )
    envelope = protector.seal(b"event stream", context=CONTEXT)
    first = kms.keys[KEY]["primary"]
    assert protector.inspect(envelope).recipients == (KeyRef(PROVIDER_ID, KEY, first),)
    second = kms.add_version()
    rewrapped = protector.rewrap(envelope, destination_key=KeyRef(PROVIDER_ID, KEY))
    assert protector.inspect(rewrapped).recipients == (
        KeyRef(PROVIDER_ID, KEY, second),
    )
    kms.keys[KEY]["versions"][first].state = State.DISABLED
    assert protector.open(rewrapped, context=CONTEXT) == b"event stream"
    assert (
        protector.open(protector.seal(b"x", context=CONTEXT), context=CONTEXT) == b"x"
    )
    assert binding_aad(b"h").startswith(b"cryptography-suite/v4 binding\x00")


def test_quota_errors_are_retried(kms: FakeCloudKms) -> None:
    protector = Protector(
        provider=GcpKmsProvider(kms),
        policy=Policy(provider_max_attempts=3),
        primary_key=KeyRef(PROVIDER_ID, KEY),
    )
    kms.faults["encrypt"] = [_error("ResourceExhausted"), _error("ServiceUnavailable")]
    assert (
        protector.open(protector.seal(b"ok", context=CONTEXT), context=CONTEXT) == b"ok"
    )


@pytest.mark.parametrize(("name", "expected"), sorted(_ERRORS.items()))
def test_service_errors_map_to_stable_errors(
    kms: FakeCloudKms, name: str, expected: tuple[type[Exception], ErrorCode, bool]
) -> None:
    family, code, retryable = expected
    kms.faults["get_crypto_key"] = [_error(name)]
    with pytest.raises(family) as captured:
        GcpKmsProvider(kms).describe_key(KeyRef(PROVIDER_ID, KEY), request=REQUEST)
    assert captured.value.code is code  # type: ignore[attr-defined]
    assert captured.value.retryable is retryable  # type: ignore[attr-defined]
    assert "acme" not in str(captured.value)


def _wrap(provider: GcpKmsProvider, version: str) -> WrappedKey:
    return provider.wrap_data_key(
        BorrowedSecret(bytes(32)),
        key=KeyRef(PROVIDER_ID, KEY, version),
        binding=b"h",
        request=REQUEST,
    )


def test_invalid_arguments_depend_on_the_operation(kms: FakeCloudKms) -> None:
    provider = GcpKmsProvider(kms)
    version = kms.keys[KEY]["primary"]
    wrapped = _wrap(provider, version)
    kms.faults["encrypt"] = [_error("InvalidArgument")]
    with pytest.raises(ProviderError) as on_encrypt:
        _wrap(provider, version)
    assert on_encrypt.value.code is ErrorCode.CAPABILITY_UNSUPPORTED
    kms.faults["decrypt"] = [_error("BadRequest")]
    with pytest.raises(AuthenticationError):
        provider.unwrap_data_key(wrapped, binding=b"h", request=REQUEST)
    kms.faults["decrypt"] = [_error("Teapot")]
    with pytest.raises(ProviderError) as unknown:
        provider.unwrap_data_key(wrapped, binding=b"h", request=REQUEST)
    assert (unknown.value.code, unknown.value.retryable) == (
        ErrorCode.PROVIDER_UNAVAILABLE,
        False,
    )


def test_states_versions_and_capabilities(kms: FakeCloudKms) -> None:
    provider = GcpKmsProvider(kms)
    for state, expected in (
        (State.DISABLED, ProviderKeyState.DISABLED),
        (State.DESTROY_SCHEDULED, ProviderKeyState.DESTROYED),
        (State.PENDING_GENERATION, ProviderKeyState.UNKNOWN),
    ):
        version = kms.add_version(state=state)
        described = provider.describe_key(
            KeyRef(PROVIDER_ID, KEY, version), request=REQUEST
        )
        assert (described.key.version, described.state) == (version, expected)
    asymmetric = kms.add_version(algorithm=Algorithm.RSA_DECRYPT_OAEP_2048_SHA256)
    assert (
        provider.describe_key(
            KeyRef(PROVIDER_ID, KEY, asymmetric), request=REQUEST
        ).capabilities
        == frozenset()
    )
    other = KEY.replace("events", "signing")
    kms.create(other, purpose=Purpose.ASYMMETRIC_DECRYPT)
    assert (
        provider.describe_key(KeyRef(PROVIDER_ID, other), request=REQUEST).capabilities
        == frozenset()
    )
    symmetric = provider.describe_key(
        KeyRef(PROVIDER_ID, KEY, kms.add_version()), request=REQUEST
    )
    assert symmetric.capabilities == {KeyCapability.WRAP, KeyCapability.UNWRAP}
    for bad in (
        KeyRef("example.other", KEY),
        KeyRef(PROVIDER_ID, KEY, other + "/cryptoKeyVersions/1"),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(bad, request=REQUEST)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    kms.keys[KEY]["primary"] = "missing"
    kms.keys[KEY]["versions"]["missing"] = SimpleNamespace(name="", state=State.ENABLED)
    with pytest.raises(ProviderError) as nameless:
        provider.describe_key(KeyRef(PROVIDER_ID, KEY), request=REQUEST)
    assert nameless.value.code is ErrorCode.KEY_NOT_FOUND


@pytest.mark.parametrize(
    "change",
    [
        {"ciphertext": None},
        {"ciphertext": b""},
        {"verified_plaintext_crc32c": False},
        {"verified_additional_authenticated_data_crc32c": False},
        {"ciphertext_crc32c": 0},
    ],
)
def test_encrypt_integrity_failures_are_retryable(
    kms: FakeCloudKms, monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    real = kms.encrypt

    def corrupted(*, request: dict[str, Any], **options: Any) -> Any:
        response = real(request=request, **options)
        for name, value in change.items():
            setattr(response, name, value)
        return response

    monkeypatch.setattr(kms, "encrypt", corrupted)
    with pytest.raises(ProviderError) as captured:
        _wrap(GcpKmsProvider(kms), kms.keys[KEY]["primary"])
    assert (captured.value.code, captured.value.retryable) == (
        ErrorCode.PROVIDER_UNAVAILABLE,
        True,
    )


def test_wrap_unwrap_refusals(
    kms: FakeCloudKms, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = GcpKmsProvider(kms)
    version = kms.keys[KEY]["primary"]
    for key in (KeyRef("example.other", KEY, version), KeyRef(PROVIDER_ID, KEY)):
        with pytest.raises(ProviderError) as refused:
            provider.wrap_data_key(
                BorrowedSecret(bytes(32)), key=key, binding=b"h", request=REQUEST
            )
        assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    wrapped = _wrap(provider, version)
    for candidate, code in (
        (replace(wrapped, provider_id="example.other"), ErrorCode.KEY_NOT_FOUND),
        (
            replace(wrapped, wrapping_algorithm="other"),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.unwrap_data_key(candidate, binding=b"h", request=REQUEST)
        assert captured.value.code is code

    real_encrypt = kms.encrypt

    def other_version(*, request: dict[str, Any], **options: Any) -> Any:
        response = real_encrypt(request=request, **options)
        response.name = KEY + "/cryptoKeyVersions/99"
        return response

    monkeypatch.setattr(kms, "encrypt", other_version)
    with pytest.raises(ProviderError) as stale:
        _wrap(provider, version)
    assert stale.value.code is ErrorCode.KEY_VERSION_STALE

    for response in (
        SimpleNamespace(plaintext=None),
        SimpleNamespace(plaintext=bytes(32), plaintext_crc32c=1),
    ):
        monkeypatch.setattr(kms, "decrypt", lambda response=response, **_: response)
        with pytest.raises(ProviderError) as corrupted:
            provider.unwrap_data_key(wrapped, binding=b"h", request=REQUEST)
        assert corrupted.value.retryable


def test_health_requires_a_configured_key(kms: FakeCloudKms) -> None:
    assert GcpKmsProvider(kms).health_check(request=REQUEST).status is (
        ProviderHealthStatus.UNKNOWN
    )
    provider = GcpKmsProvider(kms, health_key=KEY)
    assert provider.health_check(request=REQUEST).status is ProviderHealthStatus.HEALTHY
    kms.faults["get_crypto_key"] = [_error("ServiceUnavailable")]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.UNAVAILABLE
    )
    kms.faults["get_crypto_key"] = [_error("PermissionDenied")]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.MISCONFIGURED
    )


def test_construction_is_validated(kms: FakeCloudKms) -> None:
    with pytest.raises(TypeError):
        GcpKmsProvider(object())
    with pytest.raises(ValueError):
        GcpKmsProvider(kms, provider_id="Not Valid")
    with pytest.raises(ValueError):
        GcpKmsProvider(kms, health_key="")
    assert (
        repr(GcpKmsProvider(kms))
        == "GcpKmsProvider(provider_id='com.google.cloud.kms')"
    )


def test_a_symmetric_recipient_must_name_a_version_of_its_key(
    kms: FakeCloudKms,
) -> None:
    """RFC-0035 PROV-7: a label that is no version of the key never reaches
    the service. Cloud KMS chooses the version of a symmetric key itself, so
    within one key's versions a pin cannot be enforced (documented)."""
    from dataclasses import replace

    provider = GcpKmsProvider(kms)
    wrapped = _wrap(provider, kms.keys[KEY]["primary"])
    for label in ("anything-at-all", f"{KEY}x/cryptoKeyVersions/1", KEY):
        with pytest.raises(ProviderError) as refused:
            provider.unwrap_data_key(
                replace(wrapped, version=label), binding=b"h", request=REQUEST
            )
        assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    secret = provider.unwrap_data_key(wrapped, binding=b"h", request=REQUEST)
    secret.close()
