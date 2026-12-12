"""cryptography-suite-hashicorp-vault against an in-memory Vault Transit.

The fake follows the Transit API: versioned keys, ``vault:v<n>:`` ciphertext,
real AES-256-GCM with ``associated_data`` as AAD, ``min_decryption_version``,
and hvac's exception names. The last test drives the real hvac client over
an in-process HTTP transport, so the JSON hvac actually sends is checked.
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography_suite_hashicorp_vault import (
    _ERRORS,
    PROVIDER_ID,
    WRAPPING_ALGORITHM,
    VaultTransitProvider,
    _translate,
    binding_associated_data,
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

REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_vault")
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="payments")
KEY = "payments"


def _error(name: str) -> Exception:
    """Exceptions named like hvac.exceptions (all derive from VaultError)."""
    vault_error: type[Exception] = type("VaultError", (Exception,), {})
    error_type: type[Exception] = type(name, (vault_error,), {})
    return error_type("permission denied for path transit/keys/payments")


class FakeTransit:
    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.faults: dict[str, list[Exception]] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def create(
        self, name: str = KEY, *, key_type: str = "aes256-gcm96", **options: Any
    ) -> None:
        self.keys[name] = {
            "type": key_type,
            "versions": {1: AESGCM.generate_key(bit_length=256)},
            "min_decryption_version": 1,
            "supports_encryption": True,
            "supports_decryption": True,
            **options,
        }

    def rotate(self, name: str = KEY) -> int:
        versions = self.keys[name]["versions"]
        version = int(max(versions)) + 1
        versions[version] = AESGCM.generate_key(bit_length=256)
        return version

    def _enter(self, operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
        assert arguments.pop("mount_point") == "transit"
        self.calls.append((operation, arguments))
        if self.faults.get(operation):
            raise self.faults[operation].pop(0)
        if arguments["name"] not in self.keys:
            raise _error("InvalidPath")
        return self.keys[arguments["name"]]

    def read_key(self, **arguments: Any) -> dict[str, Any]:
        key = self._enter("read_key", arguments)
        public = {name: value for name, value in key.items() if name != "versions"}
        return {
            "data": {
                **public,
                "latest_version": max(key["versions"]),
                "keys": {str(version): 1700000000 for version in key["versions"]},
            }
        }

    def encrypt_data(self, **arguments: Any) -> dict[str, Any]:
        key = self._enter("encrypt_data", arguments)
        version = arguments["key_version"]
        if version not in key["versions"]:
            raise _error("InvalidRequest")
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(key["versions"][version]).encrypt(
            nonce,
            base64.b64decode(arguments["plaintext"]),
            base64.b64decode(arguments["associated_data"]),
        )
        ciphertext = base64.b64encode(nonce + sealed).decode()
        return {
            "data": {
                "ciphertext": f"vault:v{version}:{ciphertext}",
                "key_version": version,
            }
        }

    def decrypt_data(self, **arguments: Any) -> dict[str, Any]:
        key = self._enter("decrypt_data", arguments)
        # Vault answers 400 to any ciphertext it cannot parse or authenticate.
        try:
            _, prefix, body = arguments["ciphertext"].split(":", 2)
            version = int(prefix[1:])
            raw = base64.b64decode(body, validate=True)
            if version < key["min_decryption_version"]:
                raise ValueError("version disallowed by policy")
            plaintext = AESGCM(key["versions"][version]).decrypt(
                raw[:12], raw[12:], base64.b64decode(arguments["associated_data"])
            )
        except Exception:
            raise _error("InvalidRequest") from None
        return {"data": {"plaintext": base64.b64encode(plaintext).decode()}}


def _client(transit: Any) -> Any:
    return SimpleNamespace(secrets=SimpleNamespace(transit=transit))


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


@pytest.fixture
def vault() -> FakeTransit:
    fake = FakeTransit()
    fake.create()
    return fake


def _wrap(provider: VaultTransitProvider, version: str = "1") -> WrappedKey:
    return provider.wrap_data_key(
        BorrowedSecret(bytes(range(32))),
        key=KeyRef(PROVIDER_ID, KEY, version),
        binding=b"h",
        request=REQUEST,
    )


def _unwrap(
    provider: VaultTransitProvider, wrapped: WrappedKey, binding: bytes = b"h"
) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=binding, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


def test_synthetic_trial_report(vault: FakeTransit) -> None:
    from tools.service_trial import exercise

    protector = Protector(
        provider=VaultTransitProvider(_client(vault)),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, KEY),
    )
    result = exercise(protector)
    assert result["round_trip"] == "passed"
    assert result["other_tenant"] == result["modified_data"] == "rejected"
    assert result["service_evidence"] == "operator-required"


def test_round_trip_records_the_exact_version(vault: FakeTransit) -> None:
    protector = Protector(
        provider=VaultTransitProvider(_client(vault)),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, KEY),
    )
    envelope = protector.seal(b"payroll 2027", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"payroll 2027"
    assert protector.inspect(envelope).recipients == (KeyRef(PROVIDER_ID, KEY, "1"),)
    wrapped = _wrap(VaultTransitProvider(_client(vault)))
    assert wrapped.wrapping_algorithm == WRAPPING_ALGORITHM
    assert wrapped.opaque_bytes.startswith(b"vault:v1:")
    encrypt = [arguments for name, arguments in vault.calls if name == "encrypt_data"][
        -1
    ]
    assert encrypt["associated_data"] == binding_associated_data(b"h")
    assert encrypt["key_version"] == 1


@pytest.mark.parametrize(
    "key_type", ["aes256-gcm96", "aes128-gcm96", "chacha20-poly1305"]
)
def test_the_conformance_kit_passes(vault: FakeTransit, key_type: str) -> None:
    vault.create("conformance", key_type=key_type)
    provider = VaultTransitProvider(_client(vault))
    assert verify_provider(provider, KeyRef(PROVIDER_ID, "conformance", "1")) == CHECKS


def test_rotation_minimum_versions_and_escrow_fallback(vault: FakeTransit) -> None:
    escrow = HpkeRecipientProvider()
    escrow_key = escrow.add_identity("break-glass", generate_private_key())
    protector = Protector(
        providers=[VaultTransitProvider(_client(vault)), escrow],
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, KEY),
        additional_keys=[KeyRef(escrow.provider_id, "break-glass")],
    )
    envelope = protector.seal(b"ledger", context=CONTEXT)
    second = vault.rotate()
    moved = protector.rewrap(envelope, destination_key=KeyRef(PROVIDER_ID, KEY))
    assert protector.inspect(moved).recipients == (
        KeyRef(PROVIDER_ID, KEY, str(second)),
        escrow_key,
    )
    vault.keys[KEY]["min_decryption_version"] = second
    provider = VaultTransitProvider(_client(vault))
    assert (
        provider.describe_key(KeyRef(PROVIDER_ID, KEY, "1"), request=REQUEST).state
        is ProviderKeyState.DISABLED
    )
    # Version 1 is disabled; the escrow opens the old envelope.
    assert protector.open(envelope, context=CONTEXT) == b"ledger"
    assert protector.open(moved, context=CONTEXT) == b"ledger"


def test_capabilities_and_states(vault: FakeTransit) -> None:
    provider = VaultTransitProvider(_client(vault))
    for name, options, expected in (
        ("aead", {}, {KeyCapability.WRAP, KeyCapability.UNWRAP}),
        ("rsa", {"key_type": "rsa-4096"}, set()),
        ("derived", {"derived": True}, set()),
        ("convergent", {"convergent_encryption": True}, set()),
        ("decrypt-only", {"supports_encryption": False}, {KeyCapability.UNWRAP}),
        ("encrypt-only", {"supports_decryption": False}, {KeyCapability.WRAP}),
    ):
        vault.create(name, **options)
        described = provider.describe_key(KeyRef(PROVIDER_ID, name), request=REQUEST)
        assert described.capabilities == expected
        assert described.key.version == "1"
    vault.create("unknown-minimum", min_decryption_version=None)
    assert (
        provider.describe_key(
            KeyRef(PROVIDER_ID, "unknown-minimum"), request=REQUEST
        ).state
        is ProviderKeyState.UNKNOWN
    )


def test_describe_refusals(vault: FakeTransit, monkeypatch: pytest.MonkeyPatch) -> None:
    provider = VaultTransitProvider(_client(vault))
    for key in (
        KeyRef("example.other", KEY),
        KeyRef(PROVIDER_ID, "missing"),
        KeyRef(PROVIDER_ID, KEY, "2"),
        KeyRef(PROVIDER_ID, KEY, "01"),
        KeyRef(PROVIDER_ID, KEY, "v1"),
        KeyRef(PROVIDER_ID, KEY, "١"),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(key, request=REQUEST)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    for response in (
        None,
        {"data": None},
        {"data": {"latest_version": 0, "keys": {}}},
        {"data": {"latest_version": "1", "keys": {"1": 0}}},
        {"data": {"latest_version": 1, "keys": None}},
    ):
        monkeypatch.setattr(vault, "read_key", lambda response=response, **_: response)
        with pytest.raises(ProviderError) as corrupted:
            provider.describe_key(KeyRef(PROVIDER_ID, KEY), request=REQUEST)
        assert (corrupted.value.code, corrupted.value.retryable) == (
            ErrorCode.PROVIDER_UNAVAILABLE,
            True,
        )


def test_wraps_are_bound_and_versions_pinned(vault: FakeTransit) -> None:
    provider = VaultTransitProvider(_client(vault))
    wrapped = _wrap(provider)
    assert _unwrap(provider, wrapped) == bytes(range(32))
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")
    body = wrapped.opaque_bytes.split(b":", 2)[2]
    raw = bytearray(base64.b64decode(body))
    raw[-1] ^= 0x01
    tampered = b"vault:v1:" + base64.b64encode(bytes(raw))
    second = vault.rotate()
    for candidate in (
        replace(wrapped, opaque_bytes=tampered),
        replace(wrapped, version=str(second)),  # names v1, recorded as v2
        replace(wrapped, opaque_bytes=b"vault:v1:\xff"),
        replace(wrapped, opaque_bytes=b"vault:v1:not base64!"),
    ):
        with pytest.raises(AuthenticationError):
            _unwrap(provider, candidate)


def test_untrustworthy_responses_and_refusals(
    vault: FakeTransit, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = VaultTransitProvider(_client(vault))
    for key in (KeyRef("example.other", KEY, "1"), KeyRef(PROVIDER_ID, KEY)):
        with pytest.raises(ProviderError) as refused:
            provider.wrap_data_key(
                BorrowedSecret(bytes(32)), key=key, binding=b"h", request=REQUEST
            )
        assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    wrapped = _wrap(provider)
    for candidate, code in (
        (replace(wrapped, provider_id="example.other"), ErrorCode.KEY_NOT_FOUND),
        (
            replace(wrapped, wrapping_algorithm="other"),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
    ):
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, candidate)
        assert captured.value.code is code

    real_encrypt = vault.encrypt_data
    for answer, code in (
        ({"data": {"ciphertext": None}}, ErrorCode.PROVIDER_UNAVAILABLE),
        ({"data": {"ciphertext": "vault:v1:é"}}, ErrorCode.PROVIDER_UNAVAILABLE),
        ({"data": {"ciphertext": "vault:v2:AAAA"}}, ErrorCode.KEY_VERSION_STALE),
    ):
        monkeypatch.setattr(vault, "encrypt_data", lambda answer=answer, **_: answer)
        with pytest.raises(ProviderError) as captured:
            _wrap(provider)
        assert captured.value.code is code
    monkeypatch.setattr(vault, "encrypt_data", real_encrypt)
    for answer in (
        {"data": {"plaintext": None}},
        {"data": {"plaintext": "not base64!"}},
    ):
        monkeypatch.setattr(vault, "decrypt_data", lambda answer=answer, **_: answer)
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, wrapped)
        assert captured.value.retryable


@pytest.mark.parametrize(("name", "expected"), sorted(_ERRORS.items()))
def test_vault_errors_map_to_stable_errors(
    vault: FakeTransit, name: str, expected: tuple[ErrorCode, bool]
) -> None:
    vault.faults["read_key"] = [_error(name)]
    with pytest.raises(ProviderError) as captured:
        VaultTransitProvider(_client(vault)).describe_key(
            KeyRef(PROVIDER_ID, KEY), request=REQUEST
        )
    assert (captured.value.code, captured.value.retryable) == expected
    assert "payments" not in str(captured.value)


def test_invalid_requests_depend_on_the_operation() -> None:
    assert isinstance(
        _translate(_error("InvalidRequest"), decrypting=True), AuthenticationError
    )
    for error in (_error("InvalidRequest"), RuntimeError("teapot")):
        translated = _translate(error, decrypting=False)
        assert isinstance(translated, ProviderError)
    assert _translate(_error("InvalidRequest"), decrypting=False).code is (
        ErrorCode.CAPABILITY_UNSUPPORTED
    )
    assert _translate(RuntimeError("teapot"), decrypting=False).code is (
        ErrorCode.PROVIDER_UNAVAILABLE
    )


def test_throttling_is_retried(vault: FakeTransit) -> None:
    protector = Protector(
        provider=VaultTransitProvider(_client(vault)),
        policy=Policy(provider_max_attempts=3),
        primary_key=KeyRef(PROVIDER_ID, KEY),
    )
    vault.faults["encrypt_data"] = [_error("RateLimitExceeded"), _error("VaultDown")]
    assert (
        protector.open(protector.seal(b"ok", context=CONTEXT), context=CONTEXT) == b"ok"
    )


def test_health_and_construction(vault: FakeTransit) -> None:
    assert VaultTransitProvider(_client(vault)).health_check(
        request=REQUEST
    ).status is (ProviderHealthStatus.UNKNOWN)
    provider = VaultTransitProvider(_client(vault), health_key=KEY)
    assert provider.health_check(request=REQUEST).status is ProviderHealthStatus.HEALTHY
    vault.faults["read_key"] = [_error("VaultDown")]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.UNAVAILABLE
    )
    vault.faults["read_key"] = [_error("Forbidden")]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.MISCONFIGURED
    )
    with pytest.raises(TypeError):
        VaultTransitProvider(object())
    for options in (
        {"mount_point": ""},
        {"mount_point": "a\x00b"},
        {"provider_id": "Not Valid"},
        {"health_key": ""},
    ):
        with pytest.raises(ValueError):
            VaultTransitProvider(_client(vault), **options)
    assert repr(VaultTransitProvider(_client(vault))) == (
        "VaultTransitProvider(provider_id='com.hashicorp.vault.transit')"
    )


def test_through_the_real_hvac_client_over_http(vault: FakeTransit) -> None:
    """hvac builds and sends the real HTTP requests; a transport answers them."""
    hvac = pytest.importorskip("hvac")
    requests = pytest.importorskip("requests")
    adapters = pytest.importorskip("requests.adapters")
    seen: list[tuple[str, str, dict[str, Any]]] = []

    base_adapter: Any = adapters.BaseAdapter

    class TransitOverHttp(base_adapter):  # type: ignore[misc]
        def send(self, request: Any, **_: Any) -> Any:
            path = request.path_url.split("?")[0]
            body = json.loads(request.body) if request.body else {}
            seen.append((request.method, path, body))
            assert request.headers["X-Vault-Token"] == "test-token"
            _, _, mount, operation, name = path.split("/", 4)
            assert mount == "transit"
            handler = {
                "keys": vault.read_key,
                "encrypt": vault.encrypt_data,
                "decrypt": vault.decrypt_data,
            }[operation]
            response = requests.Response()
            response.request = request
            response.url = request.url
            try:
                payload = handler(name=name, mount_point="transit", **body)
                response.status_code = 200
            except Exception as error:
                status = {"InvalidPath": 404, "InvalidRequest": 400}[
                    type(error).__name__
                ]
                payload = {"errors": ["redacted"]}
                response.status_code = status
            response._content = json.dumps(payload).encode()
            response.headers["Content-Type"] = "application/json"
            return response

        def close(self) -> None:
            return None

    session = requests.Session()
    session.mount("https://", TransitOverHttp())
    client = hvac.Client(
        url="https://vault.test:8200", token="test-token", session=session
    )
    provider = VaultTransitProvider(client)
    protector = Protector(
        provider=provider, policy=Policy(), primary_key=KeyRef(PROVIDER_ID, KEY)
    )
    envelope = protector.seal(b"through hvac", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"through hvac"
    assert verify_provider(provider, KeyRef(PROVIDER_ID, KEY, "1")) == CHECKS

    # The JSON hvac put on the wire carries the binding as Transit expects it.
    encrypts = [body for method, path, body in seen if path.endswith(f"/encrypt/{KEY}")]
    assert encrypts and set(encrypts[0]) >= {
        "plaintext",
        "associated_data",
        "key_version",
    }
    for body in encrypts:
        associated = base64.b64decode(body["associated_data"], validate=True)
        assert associated.startswith(b"cryptography-suite/v4 binding\x00")
        assert len(associated) == len(b"cryptography-suite/v4 binding\x00") + 32
        assert type(body["key_version"]) is int
    wrapped = _wrap(provider)
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")
    with pytest.raises(ProviderError) as missing:
        provider.describe_key(KeyRef(PROVIDER_ID, "missing"), request=REQUEST)
    assert missing.value.code is ErrorCode.KEY_NOT_FOUND


def test_key_names_outside_vaults_grammar_never_reach_the_client(
    vault: FakeTransit,
) -> None:
    """RFC-0031 F-3: hvac does not escape "/" or "..", so a name from an
    envelope could reach another mount or API with the reader's token."""
    provider = VaultTransitProvider(_client(vault))
    wrapped = _wrap(provider)
    vault.calls.clear()
    for name in (
        "../../sys/policy/x",
        "transit-b/decrypt/key",
        "a/b",
        "-leading",
        "trailing-",
        ".hidden",
        "has space",
        "\u043a\u043b\u044e\u0447",
    ):
        for attempt in (
            lambda name=name: provider.describe_key(
                KeyRef(PROVIDER_ID, name), request=REQUEST
            ),
            lambda name=name: provider.wrap_data_key(
                BorrowedSecret(bytes(32)),
                key=KeyRef(PROVIDER_ID, name, "1"),
                binding=b"h",
                request=REQUEST,
            ),
            lambda name=name: _unwrap(provider, replace(wrapped, key_id=name)),
        ):
            with pytest.raises(ProviderError) as refused:
                attempt()
            assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    assert vault.calls == []
    for bad in ("../health", "", 5):
        with pytest.raises(ValueError):
            VaultTransitProvider(_client(vault), health_key=bad)  # type: ignore[arg-type]
    # Names Vault itself accepts still work.
    for name in ("p", "team.payments-2026@eu", "_x9"):
        vault.create(name)
        description = provider.describe_key(KeyRef(PROVIDER_ID, name), request=REQUEST)
        assert description.key.key_id == name
