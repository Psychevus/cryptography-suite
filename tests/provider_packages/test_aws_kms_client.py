"""cryptography-suite-aws-kms through the real boto3 KMS client.

The other AWS tests drive the provider against a fake client. Here it drives
a real ``boto3`` KMS client: botocore validates every request against the
KMS service model, serializes it as the JSON protocol, signs it with SigV4,
runs its retry handler, and parses every response and error document. Only
the network is replaced, by an in-process KMS answering at botocore's
``before-send`` hook.

This test found RFC-0031 F-12: the client configuration the package
recommended, ``retries={"max_attempts": 1}``, means two attempts per call in
botocore (``max_attempts`` counts retries), so throttling doubled the
policy's bounded attempts; and missing credentials were reported as an
unavailable service rather than an authentication failure.
"""

from __future__ import annotations

import base64
import importlib
import json
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest

boto3: Any = pytest.importorskip("boto3")
# botocore is untyped; it is used here as Any.
Config: Any = importlib.import_module("botocore.config").Config
AWSResponse: Any = importlib.import_module("botocore.awsrequest").AWSResponse
exceptions: Any = importlib.import_module("botocore.exceptions")

from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography_suite_aws_kms import (  # noqa: E402
    BINDING_CONTEXT_KEY,
    PROVIDER_ID,
    AwsKmsProvider,
    binding_context,
    envelope_binding_context,
)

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
from cryptography_suite.providers import ProviderHealthStatus, ProviderRequest  # noqa: E402
from cryptography_suite.providers import retry as retry_module  # noqa: E402
from cryptography_suite.providers.conformance import CHECKS, verify_provider  # noqa: E402
from cryptography_suite.providers.hpke import (  # noqa: E402
    HpkeRecipientProvider,
    generate_private_key,
)

REGION = "eu-west-1"
ACCOUNT = "111122223333"
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="aws-client")
REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_aws")
ONE_ATTEMPT = {"total_max_attempts": 1}


def _arn(key_id: str) -> str:
    return f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}"


@dataclass
class _Key:
    material: bytes = field(default_factory=lambda: AESGCM.generate_key(bit_length=256))
    state: str = "Enabled"


class _Raw:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def stream(self, **_: object) -> Iterator[bytes]:
        yield self._body


class _Kms:
    """KMS's JSON API, answering requests that botocore built and signed."""

    def __init__(self) -> None:
        self.keys: dict[str, _Key] = {}
        self.aliases: dict[str, str] = {}
        self.requests: list[tuple[str, dict[str, Any], dict[str, str]]] = []
        self.scripted: list[Any] = []

    def add_key(self, key_id: str, alias: str | None = None) -> str:
        arn = _arn(key_id)
        self.keys[arn] = _Key()
        if alias is not None:
            self.aliases[f"alias/{alias}"] = arn
        return arn

    def _resolve(self, key_id: str) -> str | None:
        if key_id in self.keys:
            return key_id
        if key_id.startswith("alias/"):
            return self.aliases.get(key_id)
        if key_id.startswith(f"arn:aws:kms:{REGION}:{ACCOUNT}:alias/"):
            return self.aliases.get(key_id.split(":", 5)[5])
        return _arn(key_id) if _arn(key_id) in self.keys else None

    def __call__(self, request: Any, **_: object) -> Any:
        operation = request.headers["X-Amz-Target"].decode().split(".")[-1]
        body = json.loads(request.body or b"{}")
        headers = {
            name: value.decode() if isinstance(value, bytes) else value
            for name, value in request.headers.items()
        }
        self.requests.append((operation, body, headers))
        if self.scripted:
            outcome = self.scripted.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return self._error(request, *outcome)
        try:
            payload = getattr(self, f"_{operation}")(body)
        except _Fault as fault:
            return self._error(request, fault.status, fault.kind)
        return self._reply(request, 200, payload)

    @staticmethod
    def _reply(request: Any, status: int, payload: dict[str, Any]) -> Any:
        return AWSResponse(
            request.url,
            status,
            {"x-amzn-RequestId": "00000000-0000-0000-0000-000000000000"},
            _Raw(json.dumps(payload).encode()),
        )

    def _error(self, request: Any, status: int, kind: str) -> Any:
        return self._reply(request, status, {"__type": kind, "message": "refused"})

    def _key(self, key_id: str) -> tuple[str, _Key]:
        arn = self._resolve(key_id)
        if arn is None:
            raise _Fault(400, "NotFoundException")
        return arn, self.keys[arn]

    @staticmethod
    def _usable(key: _Key) -> None:
        if key.state == "Disabled":
            raise _Fault(400, "DisabledException")
        if key.state != "Enabled":
            raise _Fault(400, "KMSInvalidStateException")

    def _DescribeKey(self, body: dict[str, Any]) -> dict[str, Any]:
        arn, key = self._key(body["KeyId"])
        return {
            "KeyMetadata": {
                "AWSAccountId": ACCOUNT,
                "Arn": arn,
                "KeyId": arn.rsplit("/", 1)[1],
                "Enabled": key.state == "Enabled",
                "KeyState": key.state,
                "KeyUsage": "ENCRYPT_DECRYPT",
                "KeySpec": "SYMMETRIC_DEFAULT",
                "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT",
                "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"],
                "KeyManager": "CUSTOMER",
                "Origin": "AWS_KMS",
            }
        }

    def _Encrypt(self, body: dict[str, Any]) -> dict[str, Any]:
        arn, key = self._key(body["KeyId"])
        self._usable(key)
        nonce = struct.pack(">Q", len(self.requests)) + b"\x00" * 4
        aad = json.dumps(body.get("EncryptionContext", {}), sort_keys=True).encode()
        sealed = AESGCM(key.material).encrypt(
            nonce, base64.b64decode(body["Plaintext"]), aad
        )
        blob = struct.pack(">H", len(arn)) + arn.encode() + nonce + sealed
        return {
            "CiphertextBlob": base64.b64encode(blob).decode(),
            "KeyId": arn,
            "EncryptionAlgorithm": body.get("EncryptionAlgorithm", "SYMMETRIC_DEFAULT"),
        }

    def _Decrypt(self, body: dict[str, Any]) -> dict[str, Any]:
        blob = base64.b64decode(body["CiphertextBlob"])
        (length,) = struct.unpack(">H", blob[:2])
        arn = blob[2 : 2 + length].decode()
        if "KeyId" in body and self._resolve(body["KeyId"]) != arn:
            raise _Fault(400, "IncorrectKeyException")
        _, key = self._key(arn)
        self._usable(key)
        aad = json.dumps(body.get("EncryptionContext", {}), sort_keys=True).encode()
        nonce = blob[2 + length : 14 + length]
        try:
            plaintext = AESGCM(key.material).decrypt(nonce, blob[14 + length :], aad)
        except InvalidTag:
            raise _Fault(400, "InvalidCiphertextException") from None
        return {
            "Plaintext": base64.b64encode(plaintext).decode(),
            "KeyId": arn,
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        }

    def _ListKeys(self, body: dict[str, Any]) -> dict[str, Any]:
        limit = body.get("Limit", 100)
        keys = [{"KeyId": arn.rsplit("/", 1)[1], "KeyArn": arn} for arn in self.keys]
        return {"Keys": keys[:limit], "Truncated": len(keys) > limit}

    def sent(self, operation: str) -> list[dict[str, Any]]:
        return [body for name, body, _ in self.requests if name == operation]


class _Fault(Exception):
    def __init__(self, status: int, kind: str) -> None:
        super().__init__(kind)
        self.status = status
        self.kind = kind


def _client(kms: _Kms, retries: dict[str, Any] | None = None) -> Any:
    session = boto3.session.Session(
        aws_access_key_id="AKIDEXAMPLE",
        aws_secret_access_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        region_name=REGION,
    )
    config = Config(
        connect_timeout=3,
        read_timeout=5,
        retries=ONE_ATTEMPT if retries is None else retries,
    )
    client = session.client("kms", config=config)
    client.meta.events.register("before-send.kms", kms)
    return client


@pytest.fixture
def kms() -> _Kms:
    service = _Kms()
    service.add_key("1234abcd-12ab-34cd-56ef-1234567890ab", alias="payments")
    return service


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


def _protector(kms: _Kms, **options: Any) -> Protector:
    return Protector(
        provider=AwsKmsProvider(_client(kms)),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
        **options,
    )


def _protected_bytes(envelope: bytes) -> bytes:
    (header_length,) = struct.unpack(">I", envelope[8:12])
    return envelope[:12] + envelope[16 : 16 + header_length]


def test_synthetic_trial_report(kms: _Kms) -> None:
    from tools.service_trial import exercise

    protector = _protector(kms)
    result = exercise(protector)
    assert result["round_trip"] == "passed"
    assert result["other_tenant"] == result["modified_data"] == "rejected"
    assert result["service_evidence"] == "operator-required"


def test_seal_and_open_through_the_real_client(kms: _Kms) -> None:
    protector = _protector(kms)
    envelope = protector.seal(b"wire 1,000 EUR", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"wire 1,000 EUR"

    arn = kms.aliases["alias/payments"]
    (encrypt,) = kms.sent("Encrypt")
    (decrypt,) = kms.sent("Decrypt")
    binding = binding_context(_protected_bytes(envelope.data))
    assert encrypt["KeyId"] == arn  # the resolved ARN, not the alias
    assert encrypt["EncryptionContext"] == binding
    assert list(binding) == [BINDING_CONTEXT_KEY]
    assert encrypt["EncryptionAlgorithm"] == "SYMMETRIC_DEFAULT"
    assert decrypt["KeyId"] == arn  # Decrypt is pinned to the recorded key
    assert decrypt["EncryptionContext"] == binding
    for _, _, headers in kms.requests:
        assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
        assert headers["X-Amz-Target"].startswith("TrentService.")
    assert protector.inspect(envelope).recipients[0].key_id == arn
    assert envelope_binding_context(envelope) == binding


def test_cloudtrail_contexts_find_the_envelopes_a_call_opened(kms: _Kms) -> None:
    # Runbook "A key-service key may be compromised", containment step 2.
    protector = _protector(kms)
    stored = [protector.seal(f"record {n}".encode(), context=CONTEXT) for n in range(4)]
    kms.requests.clear()
    protector.open(stored[2], context=CONTEXT)  # the suspicious call
    suspicious = [body["EncryptionContext"] for body in kms.sent("Decrypt")]
    exposed = [
        n for n, e in enumerate(stored) if envelope_binding_context(e) in suspicious
    ]
    assert exposed == [2]

    # The context survives rewrap, so envelopes already moved to a new key
    # are still found.
    new_key = kms.add_key("0987dcba-21ba-43dc-65fe-ba0987654321", alias="payments-2027")
    moved = protector.rewrap(stored[2], destination_key=KeyRef(PROVIDER_ID, new_key))
    assert protector.inspect(moved).recipients[0].key_id == new_key
    assert envelope_binding_context(moved) == envelope_binding_context(stored[2])


def test_the_conformance_kit_passes_through_the_real_client(kms: _Kms) -> None:
    provider = AwsKmsProvider(_client(kms))
    passed = verify_provider(
        provider,
        KeyRef(PROVIDER_ID, "alias/payments"),
        missing_key=KeyRef(PROVIDER_ID, "alias/absent"),
    )
    assert passed == CHECKS


@pytest.mark.parametrize(
    "retries",
    [
        None,  # botocore's default: three attempts in standard mode
        {"max_attempts": 1},  # one retry: the setting this package once advised
        {"mode": "legacy"},
        {"total_max_attempts": 2},
    ],
    ids=["default", "max_attempts-1", "legacy", "two-attempts"],
)
def test_a_client_whose_retries_would_stack_is_refused(
    kms: _Kms, retries: dict[str, Any] | None
) -> None:
    session = boto3.session.Session(
        aws_access_key_id="AKIDEXAMPLE", aws_secret_access_key="secret"
    )
    client = session.client(
        "kms",
        region_name=REGION,
        config=None if retries is None else Config(retries=retries),
    )
    with pytest.raises(ValueError, match="total_max_attempts"):
        AwsKmsProvider(client)


@pytest.mark.parametrize(
    "retries", [{"total_max_attempts": 1}, {"max_attempts": 0}], ids=str
)
def test_a_single_attempt_client_is_accepted(
    kms: _Kms, retries: dict[str, Any]
) -> None:
    AwsKmsProvider(_client(kms, retries))


def test_each_policy_attempt_is_exactly_one_request(kms: _Kms) -> None:
    """Throttling is retried by the policy alone: three attempts, three
    requests. With botocore's own retries left on, it was nine."""
    kms.scripted = [(400, "ThrottlingException")] * 10
    protector = Protector(
        provider=AwsKmsProvider(_client(kms)),
        policy=Policy(provider_max_attempts=3),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
    )
    with pytest.raises(ProviderError) as raised:
        protector.seal(b"x", context=CONTEXT)
    assert raised.value.code is ErrorCode.PROVIDER_RATE_LIMITED
    assert raised.value.retryable
    assert len(kms.requests) == 3


@pytest.mark.parametrize(
    ("kind", "status", "family", "code", "retryable"),
    [
        ("NotFoundException", 400, ProviderError, ErrorCode.KEY_NOT_FOUND, False),
        (
            "com.amazonaws.kms#NotFoundException",
            400,
            ProviderError,
            ErrorCode.KEY_NOT_FOUND,
            False,
        ),
        ("DisabledException", 400, PolicyError, ErrorCode.KEY_STATE_DENIED, False),
        (
            "KMSInvalidStateException",
            400,
            PolicyError,
            ErrorCode.KEY_STATE_DENIED,
            False,
        ),
        (
            "AccessDeniedException",
            400,
            ProviderError,
            ErrorCode.PROVIDER_AUTH_FAILED,
            False,
        ),
        (
            "UnrecognizedClientException",
            400,
            ProviderError,
            ErrorCode.PROVIDER_AUTH_FAILED,
            False,
        ),
        (
            "ExpiredTokenException",
            400,
            ProviderError,
            ErrorCode.PROVIDER_AUTH_FAILED,
            False,
        ),
        (
            "InvalidCiphertextException",
            400,
            AuthenticationError,
            ErrorCode.AUTHENTICATION_FAILED,
            False,
        ),
        (
            "IncorrectKeyException",
            400,
            AuthenticationError,
            ErrorCode.AUTHENTICATION_FAILED,
            False,
        ),
        (
            "InvalidKeyUsageException",
            400,
            ProviderError,
            ErrorCode.CAPABILITY_UNSUPPORTED,
            False,
        ),
        (
            "ThrottlingException",
            400,
            ProviderError,
            ErrorCode.PROVIDER_RATE_LIMITED,
            True,
        ),
        (
            "LimitExceededException",
            400,
            ProviderError,
            ErrorCode.PROVIDER_RATE_LIMITED,
            True,
        ),
        (
            "DependencyTimeoutException",
            503,
            ProviderError,
            ErrorCode.PROVIDER_TIMEOUT,
            True,
        ),
        (
            "KMSInternalException",
            500,
            ProviderError,
            ErrorCode.PROVIDER_UNAVAILABLE,
            True,
        ),
        (
            "KeyUnavailableException",
            500,
            ProviderError,
            ErrorCode.PROVIDER_UNAVAILABLE,
            True,
        ),
        (
            "SomethingNewException",
            400,
            ProviderError,
            ErrorCode.PROVIDER_UNAVAILABLE,
            False,
        ),
    ],
)
def test_service_errors_parsed_by_botocore_map_to_stable_codes(
    kms: _Kms,
    kind: str,
    status: int,
    family: type[Exception],
    code: ErrorCode,
    retryable: bool,
) -> None:
    provider = AwsKmsProvider(_client(kms))
    kms.scripted = [(status, kind)]
    with pytest.raises(family) as raised:
        provider.describe_key(KeyRef(PROVIDER_ID, "alias/payments"), request=REQUEST)
    error = raised.value
    assert isinstance(error, (ProviderError, PolicyError, AuthenticationError))
    assert (error.code, error.retryable) == (code, retryable)
    assert "refused" not in str(error)  # the service's text is never kept
    assert len(kms.requests) == 1


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        (
            lambda: exceptions.ReadTimeoutError(endpoint_url="https://kms"),
            ErrorCode.PROVIDER_TIMEOUT,
        ),
        (
            lambda: exceptions.ConnectTimeoutError(endpoint_url="https://kms"),
            ErrorCode.PROVIDER_TIMEOUT,
        ),
        (
            lambda: exceptions.EndpointConnectionError(endpoint_url="https://kms"),
            ErrorCode.PROVIDER_UNAVAILABLE,
        ),
        (
            lambda: exceptions.ConnectionClosedError(endpoint_url="https://kms"),
            ErrorCode.PROVIDER_UNAVAILABLE,
        ),
    ],
    ids=["read-timeout", "connect-timeout", "endpoint", "closed"],
)
def test_transport_failures_are_retryable_and_not_retried_by_botocore(
    kms: _Kms, failure: Any, code: ErrorCode
) -> None:
    provider = AwsKmsProvider(_client(kms))
    kms.scripted = [failure()]
    with pytest.raises(ProviderError) as raised:
        provider.describe_key(KeyRef(PROVIDER_ID, "alias/payments"), request=REQUEST)
    assert (raised.value.code, raised.value.retryable) == (code, True)
    assert len(kms.requests) == 1


def test_missing_credentials_are_an_authentication_failure(
    kms: _Kms, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    for variable in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_ROLE_ARN",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    ):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "absent"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    client = boto3.session.Session().client(
        "kms", region_name=REGION, config=Config(retries=ONE_ATTEMPT)
    )
    client.meta.events.register("before-send.kms", kms)
    with pytest.raises(ProviderError) as raised:
        AwsKmsProvider(client).describe_key(
            KeyRef(PROVIDER_ID, "alias/payments"), request=REQUEST
        )
    assert raised.value.code is ErrorCode.PROVIDER_AUTH_FAILED
    assert not raised.value.retryable
    assert kms.requests == []  # nothing unsigned ever leaves the process


def test_an_untrusted_key_is_never_asked_through_the_real_client(kms: _Kms) -> None:
    """RFC-0031 F-1 end to end: a key the reader's credentials can use, but
    that the reader does not trust, never receives a Decrypt request."""
    attacker = kms.add_key(
        "ffffffff-0000-0000-0000-000000000000", alias="shared-with-you"
    )
    forged = Protector(
        provider=AwsKmsProvider(_client(kms)),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/shared-with-you"),
    ).seal(b"pay the attacker", context=CONTEXT)
    kms.requests.clear()
    with pytest.raises(ProviderError) as raised:
        _protector(kms).open(forged, context=CONTEXT)
    assert raised.value.code is ErrorCode.KEY_NOT_FOUND
    assert all(body.get("KeyId") != attacker for body in kms.sent("Decrypt"))
    assert kms.sent("Decrypt") == []


def test_a_disabled_key_falls_back_to_the_escrow_recipient(kms: _Kms) -> None:
    escrow_identity = generate_private_key()
    escrow = HpkeRecipientProvider(provider_id="com.example.escrow")
    escrow_key = escrow.add_identity("break-glass", escrow_identity)
    protector = Protector(
        providers=[AwsKmsProvider(_client(kms)), escrow],
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
        additional_keys=[escrow_key],
    )
    envelope = protector.seal(b"payroll", context=CONTEXT)
    kms.keys[kms.aliases["alias/payments"]].state = "Disabled"
    assert protector.open(envelope, context=CONTEXT) == b"payroll"
    assert len(kms.sent("Decrypt")) == 1  # refused once, then the escrow key


def test_grant_tokens_reach_every_request(kms: _Kms) -> None:
    provider = AwsKmsProvider(_client(kms), grant_tokens=["grant-token-1"])
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
    )
    protector.open(protector.seal(b"x", context=CONTEXT), context=CONTEXT)
    for operation in ("DescribeKey", "Encrypt", "Decrypt"):
        assert all(
            body["GrantTokens"] == ["grant-token-1"] for body in kms.sent(operation)
        )


@pytest.mark.parametrize(
    ("scripted", "status"),
    [
        ([], ProviderHealthStatus.HEALTHY),
        ([(400, "AccessDeniedException")], ProviderHealthStatus.MISCONFIGURED),
        ([(500, "KMSInternalException")], ProviderHealthStatus.UNAVAILABLE),
    ],
)
def test_health_check_through_the_real_client(
    kms: _Kms, scripted: list[Any], status: ProviderHealthStatus
) -> None:
    kms.scripted = list(scripted)
    health = AwsKmsProvider(_client(kms)).health_check(request=REQUEST)
    assert health.status is status
    assert kms.sent("ListKeys") == [{"Limit": 1}]
