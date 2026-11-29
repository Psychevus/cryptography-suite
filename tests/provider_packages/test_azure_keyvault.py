"""cryptography-suite-azure-keyvault against a faithful in-memory Key Vault.

The fake follows azure-keyvault-keys: ``KeyClient.get_key`` returns a
``KeyVaultKey``-shaped object, ``get_cryptography_client`` returns a client
whose ``wrap_key``/``unwrap_key`` perform real RSA-OAEP-SHA256, results
carry the versioned key identifier, failures raise exceptions with the
Azure SDK's names and class hierarchy, and the algorithm must expose
``.value`` as the SDK's local cryptography requires. A final test runs the
provider through the real SDK's local ``CryptographyClient`` when the SDK is
installed.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography_suite_azure_keyvault import (
    _ERRORS,
    _STATUSES,
    KEY_WRAP_ALGORITHM,
    PROVIDER_ID,
    WRAPPING_ALGORITHM,
    AzureKeyVaultProvider,
    _translate,
    binding_digest,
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
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)

REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_test")
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="payments")
VAULT = "https://acme-payments.vault.azure.net"
KEY = "payments"
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


# Exceptions with the azure.core.exceptions names and hierarchy.


def _check_call_options(options: dict[str, Any]) -> None:
    """The provider turns the SDK's retry off and bounds every call."""
    assert options.keys() == {"retry_total", "connection_timeout", "read_timeout"}
    assert options["retry_total"] == 0
    timeout = options["read_timeout"]
    assert type(timeout) is float and 0 < timeout <= 600
    assert options["connection_timeout"] == timeout


class AzureError(Exception):
    pass


class HttpResponseError(AzureError):
    def __init__(self, status_code: int | None = None) -> None:
        super().__init__("(Forbidden) acme-payments vault secret detail")
        self.status_code = status_code


class ResourceNotFoundError(HttpResponseError):
    pass


class ClientAuthenticationError(HttpResponseError):
    pass


class ServiceRequestError(AzureError):
    pass


class ServiceResponseError(AzureError):
    pass


class ServiceRequestTimeoutError(ServiceRequestError):
    pass


class ServiceResponseTimeoutError(ServiceResponseError):
    pass


EXCEPTIONS: dict[str, type[Exception]] = {
    cls.__name__: cls
    for cls in (
        ResourceNotFoundError,
        ClientAuthenticationError,
        ServiceRequestError,
        ServiceResponseError,
        ServiceRequestTimeoutError,
        ServiceResponseTimeoutError,
    )
}


class FakeCryptographyClient:
    def __init__(self, vault: FakeKeyVault, name: str, version: str) -> None:
        self._vault = vault
        self._name = name
        self._version = version

    def _entry(self, operation: str, algorithm: Any) -> Any:
        self._vault.enter(operation)
        # The real SDK reads ``algorithm.value`` on its local path.
        assert algorithm == KEY_WRAP_ALGORITHM
        assert algorithm.value == KEY_WRAP_ALGORITHM
        entry = self._vault.entry(self._name, self._version)
        if not entry.properties.enabled:
            raise HttpResponseError(403)
        if operation not in entry.key_operations:
            raise HttpResponseError(400)
        return entry

    def wrap_key(self, algorithm: Any, key: bytes, **options: Any) -> Any:
        _check_call_options(options)
        entry = self._entry("wrapKey", algorithm)
        return SimpleNamespace(
            key_id=entry.id,
            algorithm=algorithm,
            encrypted_key=entry.private_key.public_key().encrypt(key, OAEP),
        )

    def unwrap_key(self, algorithm: Any, encrypted_key: bytes, **options: Any) -> Any:
        _check_call_options(options)
        entry = self._entry("unwrapKey", algorithm)
        try:
            key = entry.private_key.decrypt(encrypted_key, OAEP)
        except ValueError:
            raise HttpResponseError(400) from None
        return SimpleNamespace(key_id=entry.id, algorithm=algorithm, key=key)


class FakeKeyVault:
    """``KeyClient`` for one vault, with versions and fault injection."""

    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.faults: defaultdict[str, list[Exception]] = defaultdict(list)
        self.calls: list[str] = []

    def add_version(
        self,
        name: str = KEY,
        *,
        key_type: str = "RSA-HSM",
        operations: tuple[str, ...] = ("encrypt", "decrypt", "wrapKey", "unwrapKey"),
        **properties: Any,
    ) -> str:
        versions = self.keys.setdefault(name, {})
        version = f"{len(versions) + 1:032x}"
        versions[version] = SimpleNamespace(
            id=f"{VAULT}/keys/{name}/{version}",
            name=name,
            key_type=key_type,
            key_operations=list(operations),
            properties=SimpleNamespace(
                version=version,
                enabled=properties.get("enabled", True),
                expires_on=properties.get("expires_on"),
                not_before=properties.get("not_before"),
            ),
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        )
        return version

    def enter(self, operation: str) -> None:
        self.calls.append(operation)
        if self.faults[operation]:
            raise self.faults[operation].pop(0)

    def entry(self, name: str, version: str | None) -> Any:
        versions = self.keys.get(name)
        if not versions:
            raise ResourceNotFoundError(404)
        resolved = version if version is not None else next(reversed(versions))
        if resolved not in versions:
            raise ResourceNotFoundError(404)
        return versions[resolved]

    def get_key(self, name: str, version: str | None = None, **options: Any) -> Any:
        _check_call_options(options)
        self.enter("get_key")
        return self.entry(name, version)

    def get_cryptography_client(
        self, key_name: str, *, key_version: str | None = None, **_: Any
    ) -> FakeCryptographyClient:
        self.enter("get_cryptography_client")
        assert key_version is not None
        return FakeCryptographyClient(self, key_name, key_version)

    def list_properties_of_keys(self, **options: Any) -> Iterator[Any]:
        _check_call_options(options)
        self.enter("list_properties_of_keys")
        return iter(
            [
                entry.properties
                for versions in self.keys.values()
                for entry in versions.values()
            ]
        )


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


@pytest.fixture
def vault() -> FakeKeyVault:
    fake = FakeKeyVault()
    fake.add_version()
    return fake


def _protector(vault: FakeKeyVault, **policy: Any) -> Protector:
    return Protector(
        provider=AzureKeyVaultProvider(vault),
        policy=Policy(**policy),
        primary_key=KeyRef(PROVIDER_ID, KEY),
    )


def _wrap(provider: AzureKeyVaultProvider, version: str) -> WrappedKey:
    return provider.wrap_data_key(
        BorrowedSecret(bytes(range(32))),
        key=KeyRef(PROVIDER_ID, KEY, version),
        binding=b"h",
        request=REQUEST,
    )


def _unwrap(
    provider: AzureKeyVaultProvider, wrapped: WrappedKey, binding: bytes = b"h"
) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=binding, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


def _latest(vault: FakeKeyVault) -> str:
    return next(reversed(vault.keys[KEY]))


def test_round_trip_records_the_exact_key_version(vault: FakeKeyVault) -> None:
    protector = _protector(vault)
    envelope = protector.seal(b"card batch 2027-01", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"card batch 2027-01"
    assert protector.inspect(envelope).recipients == (
        KeyRef(PROVIDER_ID, KEY, _latest(vault)),
    )
    wrapped = _wrap(AzureKeyVaultProvider(vault), _latest(vault))
    assert wrapped.wrapping_algorithm == WRAPPING_ALGORITHM
    assert len(wrapped.opaque_bytes) == 256


def test_the_conformance_kit_passes(vault: FakeKeyVault) -> None:
    provider = AzureKeyVaultProvider(vault)
    key = KeyRef(PROVIDER_ID, KEY, _latest(vault))
    assert verify_provider(provider, key) == CHECKS


def test_rotation_disabled_versions_and_rewrap(vault: FakeKeyVault) -> None:
    escrow = HpkeRecipientProvider()
    escrow_key = escrow.add_identity("break-glass", generate_private_key())
    protector = Protector(
        providers=[AzureKeyVaultProvider(vault), escrow],
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, KEY),
        additional_keys=[KeyRef(escrow.provider_id, "break-glass")],
    )
    first = _latest(vault)
    envelope = protector.seal(b"ledger", context=CONTEXT)
    second = vault.add_version()
    assert protector.inspect(protector.seal(b"", context=CONTEXT)).recipients[0] == (
        KeyRef(PROVIDER_ID, KEY, second)
    )
    # The old version keeps unwrapping what it wrapped.
    assert protector.open(envelope, context=CONTEXT) == b"ledger"
    rewrapped = protector.rewrap(envelope, destination_key=KeyRef(PROVIDER_ID, KEY))
    assert protector.inspect(rewrapped).recipients == (
        KeyRef(PROVIDER_ID, KEY, second),
        escrow_key,
    )
    # A disabled version falls back to the escrow recipient.
    vault.keys[KEY][first].properties.enabled = False
    assert protector.open(envelope, context=CONTEXT) == b"ledger"


def test_states_and_capabilities(vault: FakeKeyVault) -> None:
    provider = AzureKeyVaultProvider(vault)
    now = datetime.now(UTC)
    for properties, expected in (
        ({"enabled": False}, ProviderKeyState.DISABLED),
        ({"expires_on": now - timedelta(days=1)}, ProviderKeyState.DISABLED),
        ({"not_before": now + timedelta(days=1)}, ProviderKeyState.DISABLED),
        (
            {"expires_on": now + timedelta(days=1), "not_before": now},
            ProviderKeyState.ENABLED,
        ),
        ({"enabled": None}, ProviderKeyState.UNKNOWN),
    ):
        version = vault.add_version(**properties)
        described = provider.describe_key(
            KeyRef(PROVIDER_ID, KEY, version), request=REQUEST
        )
        assert (described.key.version, described.state) == (version, expected)

    for key_type, operations, expected_capabilities in (
        ("RSA", ("wrapKey", "unwrapKey"), {KeyCapability.WRAP, KeyCapability.UNWRAP}),
        ("RSA-HSM", ("wrapKey",), {KeyCapability.WRAP}),
        ("RSA-HSM", ("unwrapKey",), {KeyCapability.UNWRAP}),
        ("EC-HSM", ("wrapKey", "unwrapKey"), set()),
        ("oct-HSM", ("wrapKey", "unwrapKey"), set()),
    ):
        version = vault.add_version(key_type=key_type, operations=operations)
        described = provider.describe_key(
            KeyRef(PROVIDER_ID, KEY, version), request=REQUEST
        )
        assert described.capabilities == expected_capabilities
    vault.keys[KEY][_latest(vault)].key_operations = None
    assert (
        provider.describe_key(KeyRef(PROVIDER_ID, KEY), request=REQUEST).capabilities
        == frozenset()
    )


def test_describe_refusals(
    vault: FakeKeyVault, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = AzureKeyVaultProvider(vault)
    for key, code in (
        (KeyRef("example.other", KEY), ErrorCode.KEY_NOT_FOUND),
        (KeyRef(PROVIDER_ID, "missing"), ErrorCode.KEY_NOT_FOUND),
        (KeyRef(PROVIDER_ID, KEY, "f" * 32), ErrorCode.KEY_NOT_FOUND),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(key, request=REQUEST)
        assert captured.value.code is code

    entry = vault.keys[KEY][_latest(vault)]
    real = vault.get_key
    for change, code in (
        ({"name": None}, ErrorCode.PROVIDER_UNAVAILABLE),
        ({"properties": SimpleNamespace(version="")}, ErrorCode.PROVIDER_UNAVAILABLE),
        ({"properties": None}, ErrorCode.PROVIDER_UNAVAILABLE),
        ({"name": "other"}, ErrorCode.KEY_NOT_FOUND),
        (
            {"properties": SimpleNamespace(version="e" * 32, enabled=True)},
            ErrorCode.KEY_NOT_FOUND,
        ),
    ):
        shaped = SimpleNamespace(**{**vars(entry), **change})
        monkeypatch.setattr(vault, "get_key", lambda *a, shaped=shaped, **k: shaped)
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(
                KeyRef(PROVIDER_ID, KEY, _latest(vault)), request=REQUEST
            )
        assert captured.value.code is code
    monkeypatch.setattr(vault, "get_key", real)


def test_wraps_are_bound_to_the_envelope_header(vault: FakeKeyVault) -> None:
    provider = AzureKeyVaultProvider(vault)
    wrapped = _wrap(provider, _latest(vault))
    assert _unwrap(provider, wrapped) == bytes(range(32))
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")
    tampered = bytearray(wrapped.opaque_bytes)
    tampered[17] ^= 0x01
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, opaque_bytes=bytes(tampered)))
    # A different version of the same key cannot unwrap it.
    other = vault.add_version()
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, version=other))
    assert binding_digest(b"h") != binding_digest(b"i")


def test_untrustworthy_responses_are_refused(
    vault: FakeKeyVault, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = AzureKeyVaultProvider(vault)
    version = _latest(vault)
    wrapped = _wrap(provider, version)
    entry = vault.keys[KEY][version]

    def client_returning(**results: Any) -> Any:
        return lambda *a, **k: SimpleNamespace(
            wrap_key=lambda *a, **k: SimpleNamespace(**results),
            unwrap_key=lambda *a, **k: SimpleNamespace(**results),
        )

    for results, code in (
        ({"key_id": entry.id, "encrypted_key": None}, ErrorCode.PROVIDER_UNAVAILABLE),
        ({"key_id": entry.id, "encrypted_key": b""}, ErrorCode.PROVIDER_UNAVAILABLE),
        (
            {"key_id": f"{VAULT}/keys/{KEY}/other", "encrypted_key": b"x"},
            ErrorCode.KEY_VERSION_STALE,
        ),
        ({"key_id": None, "encrypted_key": b"x"}, ErrorCode.KEY_VERSION_STALE),
    ):
        monkeypatch.setattr(
            vault, "get_cryptography_client", client_returning(**results)
        )
        with pytest.raises(ProviderError) as captured:
            _wrap(provider, version)
        assert captured.value.code is code

    digest = binding_digest(b"h")
    for results in (
        {"key_id": entry.id, "key": digest},  # no data key before the digest
        {"key_id": entry.id, "key": bytes(32) + bytes(32)},  # wrong digest
        {"key_id": f"{VAULT}/keys/{KEY}/other", "key": bytes(32) + digest},
    ):
        monkeypatch.setattr(
            vault, "get_cryptography_client", client_returning(**results)
        )
        with pytest.raises(AuthenticationError):
            _unwrap(provider, wrapped)
    monkeypatch.setattr(
        vault,
        "get_cryptography_client",
        client_returning(key_id=entry.id, key=None),
    )
    with pytest.raises(ProviderError) as missing:
        _unwrap(provider, wrapped)
    assert missing.value.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_wrap_and_unwrap_refusals(vault: FakeKeyVault) -> None:
    provider = AzureKeyVaultProvider(vault)
    version = _latest(vault)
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
            replace(wrapped, wrapping_algorithm="aws-kms-symmetric-default"),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
    ):
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, candidate)
        assert captured.value.code is code
    # A key without the wrapKey operation is refused by Key Vault (400).
    wrap_only = vault.add_version(operations=("unwrapKey",))
    with pytest.raises(ProviderError) as unsupported:
        _wrap(provider, wrap_only)
    assert unsupported.value.code is ErrorCode.CAPABILITY_UNSUPPORTED


def test_throttling_is_retried_within_the_policy_budget(vault: FakeKeyVault) -> None:
    protector = _protector(vault, provider_max_attempts=3)
    vault.faults["wrapKey"] = [HttpResponseError(429), ServiceRequestTimeoutError()]
    assert (
        protector.open(protector.seal(b"ok", context=CONTEXT), context=CONTEXT) == b"ok"
    )
    assert vault.calls.count("wrapKey") == 3


@pytest.mark.parametrize(("name", "expected"), sorted(_ERRORS.items()))
def test_named_sdk_errors_map_to_stable_errors(
    vault: FakeKeyVault, name: str, expected: tuple[ErrorCode, bool]
) -> None:
    vault.faults["get_key"] = [
        EXCEPTIONS[name](404) if "Http" in name else _raise(name)
    ]
    with pytest.raises(ProviderError) as captured:
        AzureKeyVaultProvider(vault).describe_key(
            KeyRef(PROVIDER_ID, KEY), request=REQUEST
        )
    assert (captured.value.code, captured.value.retryable) == expected
    assert "acme" not in str(captured.value) and "detail" not in repr(captured.value)


def _raise(name: str) -> Exception:
    cls = EXCEPTIONS[name]
    if issubclass(cls, HttpResponseError):
        return cls(None)
    return cls("acme-payments connection detail")


@pytest.mark.parametrize(("status", "expected"), sorted(_STATUSES.items()))
def test_http_statuses_map_to_stable_errors(
    status: int, expected: tuple[ErrorCode, bool]
) -> None:
    translated = _translate(HttpResponseError(status), unwrapping=False)
    assert isinstance(translated, ProviderError)
    assert (translated.code, translated.retryable) == expected


def test_operation_specific_and_unknown_failures() -> None:
    assert isinstance(
        _translate(HttpResponseError(400), unwrapping=True), AuthenticationError
    )
    assert isinstance(
        _translate(ValueError("Decryption failed"), unwrapping=True),
        AuthenticationError,
    )
    for error, unwrapping, code in (
        (NotImplementedError("no private key"), True, ErrorCode.CAPABILITY_UNSUPPORTED),
        (ValueError("bad"), False, ErrorCode.PROVIDER_UNAVAILABLE),
        (HttpResponseError(409), False, ErrorCode.PROVIDER_UNAVAILABLE),
        (HttpResponseError(None), True, ErrorCode.PROVIDER_UNAVAILABLE),
        (RuntimeError("teapot"), False, ErrorCode.PROVIDER_UNAVAILABLE),
    ):
        translated = _translate(error, unwrapping=unwrapping)
        assert isinstance(translated, ProviderError)
        assert (translated.code, translated.retryable) == (code, False)


def test_health(vault: FakeKeyVault) -> None:
    provider = AzureKeyVaultProvider(vault)
    assert provider.health_check(request=REQUEST).status is ProviderHealthStatus.HEALTHY
    vault.faults["list_properties_of_keys"] = [HttpResponseError(503)]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.UNAVAILABLE
    )
    vault.faults["list_properties_of_keys"] = [ClientAuthenticationError(401)]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.MISCONFIGURED
    )
    assert (
        AzureKeyVaultProvider(FakeKeyVault()).health_check(request=REQUEST).status
        is ProviderHealthStatus.HEALTHY
    )


def test_construction_is_validated(vault: FakeKeyVault) -> None:
    with pytest.raises(TypeError):
        AzureKeyVaultProvider(object())
    with pytest.raises(ValueError):
        AzureKeyVaultProvider(vault, provider_id="Not Valid")
    assert repr(AzureKeyVaultProvider(vault)) == (
        "AzureKeyVaultProvider(provider_id='com.azure.keyvault')"
    )
    assert AzureKeyVaultProvider(
        vault, provider_id="com.example.vault"
    ).provider_id == ("com.example.vault")


def test_through_the_real_azure_sdk_local_cryptography() -> None:
    """The SDK's own CryptographyClient performs the RSA operations locally."""
    keys = pytest.importorskip("azure.keyvault.keys")
    crypto = pytest.importorskip("azure.keyvault.keys.crypto")

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.private_numbers()

    def raw(value: int) -> bytes:
        return value.to_bytes((value.bit_length() + 7) // 8, "big")

    version = "0" * 31 + "1"
    kid = f"{VAULT}/keys/{KEY}/{version}"
    public_fields = {
        "kid": kid,
        "kty": "RSA-HSM",
        "key_ops": ["wrapKey", "unwrapKey"],
        "n": raw(numbers.public_numbers.n),
        "e": raw(numbers.public_numbers.e),
    }
    private_fields = {
        "d": raw(numbers.d),
        "p": raw(numbers.p),
        "q": raw(numbers.q),
        "dp": raw(numbers.dmp1),
        "dq": raw(numbers.dmq1),
        "qi": raw(numbers.iqmp),
    }

    class SdkBackedVault(FakeKeyVault):
        def __init__(self, fields: dict[str, Any]) -> None:
            super().__init__()
            self.jwk = keys.JsonWebKey(**fields)

        def get_key(self, name: str, version: str | None = None, **_: Any) -> Any:
            return SimpleNamespace(
                id=kid,
                name=KEY,
                key_type="RSA-HSM",
                key_operations=["wrapKey", "unwrapKey"],
                properties=SimpleNamespace(version=version_, enabled=True),
            )

        def get_cryptography_client(self, key_name: str, **_: Any) -> Any:
            return crypto.CryptographyClient.from_jwk(self.jwk)

    version_ = version
    full = AzureKeyVaultProvider(SdkBackedVault({**public_fields, **private_fields}))
    protector = Protector(
        provider=full, policy=Policy(), primary_key=KeyRef(PROVIDER_ID, KEY)
    )
    envelope = protector.seal(b"through the azure sdk", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"through the azure sdk"
    assert verify_provider(full, KeyRef(PROVIDER_ID, KEY, version)) == CHECKS

    wrapped = _wrap(full, version)
    tampered = bytearray(wrapped.opaque_bytes)
    tampered[0] ^= 0x80
    with pytest.raises(AuthenticationError):
        _unwrap(full, replace(wrapped, opaque_bytes=bytes(tampered)))
    # A client holding only the public key can wrap but never unwrap.
    sealer = AzureKeyVaultProvider(SdkBackedVault(public_fields))
    sealed = _wrap(sealer, version)
    assert _unwrap(full, sealed) == bytes(range(32))
    with pytest.raises(ProviderError) as captured:
        _unwrap(sealer, sealed)
    assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED
