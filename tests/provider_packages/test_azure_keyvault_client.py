"""cryptography-suite-azure-keyvault through the real Azure SDK pipeline.

The provider drives the real ``KeyClient`` and ``CryptographyClient``. Every
call goes through azure-core's real pipeline: the Key Vault challenge
authentication, the ``RetryPolicy`` with the options the provider passes,
and ``RequestsTransport``, down to a ``requests`` adapter. That adapter
answers the Key Vault REST API in process with real RSA-OAEP-256. Errors are
raised by the SDK from real HTTP status codes and Key Vault error bodies.

This test found RFC-0031 F-10: the SDK's default retry policy (ten retries,
with backoff of up to two minutes each) used to stack on the SDK's bounded
retries and outlive the policy's deadline.
"""

from __future__ import annotations

import base64
import io
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import pytest

requests: Any = pytest.importorskip("requests")
urllib3: Any = pytest.importorskip("urllib3")
keys_module: Any = pytest.importorskip("azure.keyvault.keys")
transport_module: Any = pytest.importorskip("azure.core.pipeline.transport")
credentials_module: Any = pytest.importorskip("azure.core.credentials")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography_suite_azure_keyvault import (  # noqa: E402
    PROVIDER_ID,
    AzureKeyVaultProvider,
)

from cryptography_suite import (  # noqa: E402
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import ProviderRequest  # noqa: E402
from cryptography_suite.providers import retry as retry_module  # noqa: E402
from cryptography_suite.providers.conformance import CHECKS, verify_provider  # noqa: E402

VAULT = "https://victim.vault.azure.net"
KEY = "orders"
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="azure-client")
OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _integer(value: int) -> str:
    return _b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class KeyVault(requests.adapters.BaseAdapter):  # type: ignore[misc]
    """The Key Vault REST API for keys, answered in process."""

    def __init__(self) -> None:
        super().__init__()
        self.keys: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str, Any]] = []
        self.faults: dict[str, list[int]] = {}

    def create(self, name: str = KEY) -> str:
        key = self.keys.setdefault(name, {"versions": {}})
        version = f"v{len(key['versions']) + 1:032d}"
        key["versions"][version] = {
            "private": rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "enabled": True,
        }
        key["latest"] = version
        return version

    # -- HTTP ----------------------------------------------------------

    def send(self, request: Any, **kwargs: Any) -> Any:
        if "Authorization" not in request.headers:
            # Key Vault answers an unauthenticated request with a challenge.
            return self._respond(
                request,
                401,
                b"",
                {
                    "WWW-Authenticate": 'Bearer authorization="https://login.'
                    'microsoftonline.com/tenant", resource="https://vault.azure.net"'
                },
            )
        path = urlsplit(request.url).path.strip("/").split("/")
        operation = self._operation(request.method, path)
        self.requests.append((operation, request.method, kwargs.get("timeout")))
        if self.faults.get(operation):
            status = self.faults[operation].pop(0)
            return self._error(request, status, "Injected", "injected failure")
        try:
            status, body = getattr(self, f"_{operation}")(path, request)
        except LookupError:
            return self._error(request, 404, "KeyNotFound", "no such key")
        return self._respond(request, status, json.dumps(body).encode())

    def close(self) -> None:
        return None

    @staticmethod
    def _operation(method: str, path: list[str]) -> str:
        if path == ["keys"]:
            return "list"
        if method == "POST":
            return path[-1].lower()
        return "get"

    def _respond(
        self,
        request: Any,
        status: int,
        content: bytes,
        headers: dict[str, str] | None = None,
    ) -> Any:
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = status
        response.headers["Content-Type"] = "application/json"
        response.headers.update(headers or {})
        response._content = content
        response.raw = urllib3.HTTPResponse(
            body=io.BytesIO(content), status=status, preload_content=False
        )
        return response

    def _error(self, request: Any, status: int, code: str, message: str) -> Any:
        body = json.dumps({"error": {"code": code, "message": message}}).encode()
        return self._respond(request, status, body)

    # -- REST operations -----------------------------------------------

    def _entry(self, name: str, version: str | None) -> tuple[str, dict[str, Any]]:
        key = self.keys[name]
        version = version or key["latest"]
        return version, key["versions"][version]

    def _bundle(self, name: str, version: str, entry: dict[str, Any]) -> Any:
        numbers = entry["private"].public_key().public_numbers()
        return {
            "key": {
                "kid": f"{VAULT}/keys/{name}/{version}",
                "kty": "RSA",
                "key_ops": ["wrapKey", "unwrapKey"],
                "n": _integer(numbers.n),
                "e": _integer(numbers.e),
            },
            "attributes": {
                "enabled": entry["enabled"],
                "created": 1_700_000_000,
                "updated": 1_700_000_000,
            },
        }

    def _get(self, path: list[str], request: Any) -> tuple[int, Any]:
        name = path[1]
        version, entry = self._entry(name, path[2] if len(path) > 2 else None)
        return 200, self._bundle(name, version, entry)

    def _list(self, path: list[str], request: Any) -> tuple[int, Any]:
        items = [
            {"kid": f"{VAULT}/keys/{name}", "attributes": {"enabled": True}}
            for name in self.keys
        ]
        return 200, {"value": items, "nextLink": None}

    def _wrapkey(self, path: list[str], request: Any) -> tuple[int, Any]:
        version, entry = self._entry(path[1], path[2])
        value = _unb64url(json.loads(request.body)["value"])
        wrapped = entry["private"].public_key().encrypt(value, OAEP)
        return 200, {
            "kid": f"{VAULT}/keys/{path[1]}/{version}",
            "value": _b64url(wrapped),
        }

    def _unwrapkey(self, path: list[str], request: Any) -> tuple[int, Any]:
        version, entry = self._entry(path[1], path[2])
        if not entry["enabled"]:
            return 403, {"error": {"code": "Forbidden", "message": "disabled"}}
        try:
            value = entry["private"].decrypt(
                _unb64url(json.loads(request.body)["value"]), OAEP
            )
        except ValueError:
            return 400, {"error": {"code": "BadParameter", "message": "unwrap failed"}}
        return 200, {
            "kid": f"{VAULT}/keys/{path[1]}/{version}",
            "value": _b64url(value),
        }


class Credential:
    def get_token(self, *scopes: str, **kwargs: Any) -> Any:
        return credentials_module.AccessToken("token", int(time.time()) + 3600)


def _client(vault: KeyVault) -> Any:
    session = requests.Session()
    session.mount("https://", vault)
    transport = transport_module.RequestsTransport(session=session)
    return keys_module.KeyClient(VAULT, Credential(), transport=transport)


def _protector(vault: KeyVault, key: str = KEY, **policy: Any) -> Protector:
    return Protector(
        provider=AzureKeyVaultProvider(_client(vault)),
        policy=Policy(**policy),
        primary_key=KeyRef(PROVIDER_ID, key),
    )


def _operations(vault: KeyVault) -> list[str]:
    return [operation for operation, _, _ in vault.requests]


def test_synthetic_trial_report() -> None:
    from tools.service_trial import exercise

    vault = KeyVault()
    vault.create()
    protector = _protector(vault)
    result = exercise(protector)
    assert result["round_trip"] == "passed"
    assert result["other_tenant"] == result["modified_data"] == "rejected"
    assert result["service_evidence"] == "operator-required"


def test_end_to_end_through_the_real_sdk() -> None:
    vault = KeyVault()
    vault.create()
    protector = _protector(vault)
    envelope = protector.seal(b"invoice 9", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"invoice 9"
    second = vault.create()
    rewrapped = protector.rewrap(
        envelope, destination_key=KeyRef(PROVIDER_ID, KEY, second)
    )
    assert protector.open(rewrapped, context=CONTEXT) == b"invoice 9"
    provider = AzureKeyVaultProvider(_client(vault))
    assert verify_provider(provider, KeyRef(PROVIDER_ID, KEY)) == CHECKS
    assert "unwrapkey" in _operations(vault)


def test_the_sdk_never_retries_and_every_call_is_bounded() -> None:
    vault = KeyVault()
    vault.create()
    protector = _protector(vault, provider_max_attempts=2, provider_timeout_ms=5000)
    envelope = protector.seal(b"x", context=CONTEXT)
    vault.faults["unwrapkey"] = [503]
    vault.requests.clear()
    assert protector.open(envelope, context=CONTEXT) == b"x"
    assert _operations(vault).count("unwrapkey") == 2
    for _, _, timeout in vault.requests:
        connect, read = timeout
        assert 0 < connect <= 5.0 and 0 < read <= 5.0
    # Three failures: the policy's two attempts are all there is. (With the
    # SDK's default policy, hidden retries would have succeeded.)
    vault.faults["unwrapkey"] = [503, 503, 503]
    vault.requests.clear()
    with pytest.raises(ProviderError) as unavailable:
        protector.open(envelope, context=CONTEXT)
    assert unavailable.value.code is ErrorCode.PROVIDER_UNAVAILABLE
    assert _operations(vault).count("unwrapkey") == 2


def test_a_passed_deadline_is_not_sent() -> None:
    vault = KeyVault()
    vault.create()
    provider = AzureKeyVaultProvider(_client(vault))
    expired = ProviderRequest(
        deadline=datetime.now(UTC) - timedelta(seconds=1),
        cancel=None,
        operation_id="op_late",
    )
    with pytest.raises(ProviderError) as late:
        provider.describe_key(KeyRef(PROVIDER_ID, KEY), request=expired)
    assert (late.value.code, late.value.retryable) == (ErrorCode.PROVIDER_TIMEOUT, True)
    assert vault.requests == []
    assert provider.health_check(request=expired).status.value == "unavailable"


@pytest.mark.parametrize(
    ("status", "family", "code"),
    [
        (404, ProviderError, ErrorCode.KEY_NOT_FOUND),
        (403, ProviderError, ErrorCode.PROVIDER_AUTH_FAILED),
        (429, ProviderError, ErrorCode.PROVIDER_RATE_LIMITED),
        (503, ProviderError, ErrorCode.PROVIDER_UNAVAILABLE),
        (504, ProviderError, ErrorCode.PROVIDER_TIMEOUT),
        (400, AuthenticationError, ErrorCode.AUTHENTICATION_FAILED),
    ],
)
def test_real_sdk_errors_map_to_stable_errors(
    status: int, family: type[Exception], code: ErrorCode
) -> None:
    vault = KeyVault()
    vault.create()
    protector = _protector(vault, provider_max_attempts=1)
    envelope = protector.seal(b"x", context=CONTEXT)
    vault.faults["unwrapkey"] = [status]
    with pytest.raises(family) as raised:
        protector.open(envelope, context=CONTEXT)
    assert raised.value.code is code  # type: ignore[attr-defined]
    assert "vault.azure.net" not in str(raised.value)


def test_an_untrusted_key_in_the_same_vault_is_never_asked() -> None:
    """RFC-0031 F-1 through the real SDK."""
    vault = KeyVault()
    vault.create()
    vault.create("attacker")
    forged = _protector(vault, "attacker").seal(b"pay mallory", context=CONTEXT)
    reader = _protector(vault)
    vault.requests.clear()
    with pytest.raises(ProviderError) as refused:
        reader.open(forged, context=CONTEXT)
    assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    assert "unwrapkey" not in _operations(vault)


def test_the_key_fetch_and_the_operation_share_the_time_left() -> None:
    """RFC-0035 PROV-4: the SDK may fetch the key before it unwraps; the two
    requests together must end by the deadline."""
    vault = KeyVault()
    vault.create()
    protector = _protector(vault, provider_timeout_ms=4000)
    envelope = protector.seal(b"x", context=CONTEXT)
    vault.requests.clear()
    assert protector.open(envelope, context=CONTEXT) == b"x"
    operations = [operation for operation, _, _ in vault.requests]
    assert "unwrapkey" in operations
    for operation, _, timeout in vault.requests:
        connect, read = timeout
        if operation in ("unwrapkey", "get"):
            assert 0 < connect <= 2.0 and 0 < read <= 2.0, (operation, timeout)
