"""cryptography-suite-aws-kms against a faithful in-memory KMS."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from collections import defaultdict
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography_suite_aws_kms import (
    _ERRORS,
    BINDING_CONTEXT_KEY,
    PROVIDER_ID,
    WRAPPING_ALGORITHM,
    AwsKmsProvider,
    binding_context,
    envelope_binding_context,
)
from fake_provider import BorrowedSecret

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    Envelope,
    EnvelopeError,
    ErrorCode,
    KeyRef,
    Policy,
    PolicyError,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)
from cryptography_suite.providers import retry as retry_module
from cryptography_suite.providers.conformance import CHECKS, verify_provider

REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_test")
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="ledger")


class ClientError(Exception):
    """Shaped like botocore.exceptions.ClientError."""

    def __init__(self, code: str) -> None:
        super().__init__(f"{code}: arn:aws:kms:eu-west-1:123456789012:key/secret")
        self.response = {"Error": {"Code": code, "Message": "account 123456789012"}}


class ReadTimeoutError(Exception):
    pass


class EndpointConnectionError(Exception):
    pass


class FakeKms:
    """KMS semantics: aliases, key states, encryption-context AAD, key pinning."""

    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.aliases: dict[str, str] = {}
        self.faults: defaultdict[str, list[Exception]] = defaultdict(list)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def create(self, alias: str | None = None, **metadata: Any) -> str:
        arn = f"arn:aws:kms:eu-west-1:123456789012:key/{secrets.token_hex(8)}"
        self.keys[arn] = {
            "material": AESGCM.generate_key(bit_length=256),
            "KeyState": "Enabled",
            "KeyUsage": "ENCRYPT_DECRYPT",
            "KeySpec": "SYMMETRIC_DEFAULT",
            **metadata,
        }
        if alias:
            self.aliases[alias] = arn
        return arn

    def _enter(self, operation: str, arguments: dict[str, Any]) -> None:
        self.calls.append((operation, arguments))
        if self.faults[operation]:
            raise self.faults[operation].pop(0)

    def _resolve(self, key_id: str) -> str:
        arn = self.aliases.get(key_id, key_id)
        if arn not in self.keys:
            raise ClientError("NotFoundException")
        return arn

    def describe_key(self, **arguments: Any) -> dict[str, Any]:
        self._enter("describe_key", arguments)
        arn = self._resolve(arguments["KeyId"])
        key = self.keys[arn]
        metadata = {name: value for name, value in key.items() if name != "material"}
        return {"KeyMetadata": {"Arn": arn, **metadata}}

    def encrypt(self, **arguments: Any) -> dict[str, Any]:
        self._enter("encrypt", arguments)
        arn = self._resolve(arguments["KeyId"])
        if self.keys[arn]["KeyState"] != "Enabled":
            raise ClientError("DisabledException")
        nonce = secrets.token_bytes(12)
        aad = json.dumps(arguments["EncryptionContext"], sort_keys=True).encode()
        sealed = AESGCM(self.keys[arn]["material"]).encrypt(
            nonce, arguments["Plaintext"], aad
        )
        header = struct.pack(">H", len(arn)) + arn.encode()
        return {"CiphertextBlob": header + nonce + sealed, "KeyId": arn}

    def decrypt(self, **arguments: Any) -> dict[str, Any]:
        self._enter("decrypt", arguments)
        arn = self._resolve(arguments["KeyId"])
        blob: bytes = arguments["CiphertextBlob"]
        (length,) = struct.unpack(">H", blob[:2])
        if blob[2 : 2 + length].decode(errors="replace") != arn:
            raise ClientError("IncorrectKeyException")
        body = blob[2 + length :]
        aad = json.dumps(arguments["EncryptionContext"], sort_keys=True).encode()
        try:
            plaintext = AESGCM(self.keys[arn]["material"]).decrypt(
                body[:12], body[12:], aad
            )
        except InvalidTag:
            raise ClientError("InvalidCiphertextException") from None
        return {"Plaintext": plaintext, "KeyId": arn}

    def list_keys(self, **arguments: Any) -> dict[str, Any]:
        self._enter("list_keys", arguments)
        return {"Keys": [{"KeyArn": arn} for arn in self.keys][: arguments["Limit"]]}


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


@pytest.fixture
def kms() -> FakeKms:
    service = FakeKms()
    service.create("alias/payments")
    return service


def test_passes_the_provider_conformance_kit(kms: FakeKms) -> None:
    provider = AwsKmsProvider(kms)
    assert verify_provider(provider, KeyRef(PROVIDER_ID, "alias/payments")) == CHECKS


def test_end_to_end_with_aliases_resolved_to_the_key_arn(kms: FakeKms) -> None:
    provider = AwsKmsProvider(kms, grant_tokens=["grant-token-1"])
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
    )
    envelope = protector.seal(b"wire 1,000,000 EUR", context=CONTEXT)
    (recipient,) = protector.inspect(envelope).recipients
    arn = kms.aliases["alias/payments"]
    assert recipient == KeyRef(PROVIDER_ID, arn, arn)
    assert protector.open(envelope, context=CONTEXT) == b"wire 1,000,000 EUR"
    encrypt = next(arguments for name, arguments in kms.calls if name == "encrypt")
    assert encrypt["EncryptionContext"].keys() == {BINDING_CONTEXT_KEY}
    assert encrypt["GrantTokens"] == ["grant-token-1"]
    assert all(
        arguments.get("KeyId") != "alias/payments"
        for name, arguments in kms.calls
        if name != "describe_key"
    )


def test_throttling_is_retried_within_the_policy_budget(kms: FakeKms) -> None:
    protector = Protector(
        provider=AwsKmsProvider(kms),
        policy=Policy(provider_max_attempts=3),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
    )
    kms.faults["encrypt"] = [
        ClientError("ThrottlingException"),
        ReadTimeoutError("socket: 10.0.0.1"),
    ]
    envelope = protector.seal(b"retried", context=CONTEXT)
    assert protector.open(envelope, context=CONTEXT) == b"retried"


@pytest.mark.parametrize(("code", "expected"), sorted(_ERRORS.items()))
def test_kms_error_codes_map_to_stable_errors(
    kms: FakeKms, code: str, expected: tuple[type[Exception], ErrorCode, bool]
) -> None:
    family, error_code, retryable = expected
    kms.faults["describe_key"] = [ClientError(code)]
    with pytest.raises(family) as captured:
        AwsKmsProvider(kms).describe_key(
            KeyRef(PROVIDER_ID, "alias/payments"), request=REQUEST
        )
    assert captured.value.code is error_code  # type: ignore[attr-defined]
    assert captured.value.retryable is retryable  # type: ignore[attr-defined]
    assert "123456789012" not in str(captured.value)
    assert captured.value.__cause__ is None


@pytest.mark.parametrize(
    ("error", "code", "retryable"),
    [
        (ReadTimeoutError("x"), ErrorCode.PROVIDER_TIMEOUT, True),
        (EndpointConnectionError("x"), ErrorCode.PROVIDER_UNAVAILABLE, True),
        (ClientError("SomethingNew"), ErrorCode.PROVIDER_UNAVAILABLE, False),
        (RuntimeError("x"), ErrorCode.PROVIDER_UNAVAILABLE, False),
    ],
)
def test_transport_and_unknown_errors(
    kms: FakeKms, error: Exception, code: ErrorCode, retryable: bool
) -> None:
    kms.faults["describe_key"] = [error]
    with pytest.raises(ProviderError) as captured:
        AwsKmsProvider(kms).describe_key(
            KeyRef(PROVIDER_ID, "alias/payments"), request=REQUEST
        )
    assert (captured.value.code, captured.value.retryable) == (code, retryable)


def test_key_states_and_capabilities(kms: FakeKms) -> None:
    provider = AwsKmsProvider(kms)
    for state, expected in (
        ("Disabled", ProviderKeyState.DISABLED),
        ("PendingDeletion", ProviderKeyState.DISABLED),
        ("Creating", ProviderKeyState.UNKNOWN),
    ):
        arn = kms.create(KeyState=state)
        assert (
            provider.describe_key(KeyRef(PROVIDER_ID, arn), request=REQUEST).state
            is expected
        )
    for metadata in ({"KeyUsage": "SIGN_VERIFY"}, {"KeySpec": "RSA_4096"}):
        arn = kms.create(**metadata)
        described = provider.describe_key(KeyRef(PROVIDER_ID, arn), request=REQUEST)
        assert described.capabilities == frozenset()
    legacy = kms.create()
    del kms.keys[legacy]["KeySpec"]
    described = provider.describe_key(KeyRef(PROVIDER_ID, legacy), request=REQUEST)
    assert described.capabilities == {KeyCapability.WRAP, KeyCapability.UNWRAP}


def _wrapped(kms: FakeKms) -> tuple[AwsKmsProvider, WrappedKey]:
    provider = AwsKmsProvider(kms)
    arn = kms.aliases["alias/payments"]
    secret = BorrowedSecret(bytes(32))
    return provider, provider.wrap_data_key(
        secret, key=KeyRef(PROVIDER_ID, arn, arn), binding=b"h", request=REQUEST
    )


def test_refusals_and_malformed_responses(
    kms: FakeKms, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider, wrapped = _wrapped(kms)
    arn = wrapped.version
    for key in (KeyRef("example.other", arn, arn), KeyRef(PROVIDER_ID, arn)):
        with pytest.raises(ProviderError) as refused:
            provider.wrap_data_key(
                BorrowedSecret(bytes(32)), key=key, binding=b"h", request=REQUEST
            )
        assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    with pytest.raises(ProviderError) as foreign:
        provider.describe_key(KeyRef("example.other", arn), request=REQUEST)
    assert foreign.value.code is ErrorCode.KEY_NOT_FOUND

    def unwrap(candidate: WrappedKey) -> object:
        return provider.unwrap_data_key(candidate, binding=b"h", request=REQUEST)

    for candidate, code in (
        (replace(wrapped, provider_id="example.other"), ErrorCode.KEY_NOT_FOUND),
        (
            replace(wrapped, wrapping_algorithm="other"),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
    ):
        with pytest.raises(ProviderError) as captured:
            unwrap(candidate)
        assert captured.value.code is code

    responses: list[Any] = [
        ("describe_key", ["not a mapping"], ErrorCode.PROVIDER_UNAVAILABLE),
        (
            "describe_key",
            [{"KeyMetadata": {"KeyState": "Enabled"}}],
            ErrorCode.PROVIDER_UNAVAILABLE,
        ),
        ("encrypt", [{"KeyId": arn}], ErrorCode.PROVIDER_UNAVAILABLE),
        (
            "encrypt",
            [{"CiphertextBlob": b"x", "KeyId": "arn:other"}],
            ErrorCode.KEY_VERSION_STALE,
        ),
        ("decrypt", [{"KeyId": arn}], ErrorCode.PROVIDER_UNAVAILABLE),
    ]
    for operation, replies, code in responses:
        monkeypatch.setattr(kms, operation, lambda replies=replies, **_: replies.pop(0))
        with pytest.raises(ProviderError) as malformed:
            if operation == "describe_key":
                provider.describe_key(KeyRef(PROVIDER_ID, arn), request=REQUEST)
            elif operation == "encrypt":
                provider.wrap_data_key(
                    BorrowedSecret(bytes(32)),
                    key=KeyRef(PROVIDER_ID, arn, arn),
                    binding=b"h",
                    request=REQUEST,
                )
            else:
                unwrap(wrapped)
        assert malformed.value.code is code
        monkeypatch.undo()
    monkeypatch.setattr(
        kms, "decrypt", lambda **_: {"Plaintext": bytes(32), "KeyId": "arn:other"}
    )
    with pytest.raises(AuthenticationError):
        unwrap(wrapped)


def test_disabled_keys_and_wrong_bindings(kms: FakeKms) -> None:
    provider, wrapped = _wrapped(kms)
    with pytest.raises(AuthenticationError):
        provider.unwrap_data_key(wrapped, binding=b"other header", request=REQUEST)
    kms.keys[wrapped.version]["KeyState"] = "Disabled"
    with pytest.raises(PolicyError) as disabled:
        provider.wrap_data_key(
            BorrowedSecret(bytes(32)),
            key=KeyRef(PROVIDER_ID, wrapped.version, wrapped.version),
            binding=b"h",
            request=REQUEST,
        )
    assert disabled.value.code is ErrorCode.KEY_STATE_DENIED
    digest = hashlib.sha256(b"h").digest()
    assert binding_context(b"h") == {
        BINDING_CONTEXT_KEY: base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    }
    assert WRAPPING_ALGORITHM == wrapped.wrapping_algorithm


def test_health_reflects_the_service(kms: FakeKms) -> None:
    provider = AwsKmsProvider(kms)
    assert provider.health_check(request=REQUEST).status is ProviderHealthStatus.HEALTHY
    kms.faults["list_keys"] = [ClientError("ThrottlingException")]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.UNAVAILABLE
    )
    kms.faults["list_keys"] = [ClientError("AccessDeniedException")]
    assert (
        provider.health_check(request=REQUEST).status
        is ProviderHealthStatus.MISCONFIGURED
    )


def test_construction_is_validated(kms: FakeKms) -> None:
    with pytest.raises(TypeError):
        AwsKmsProvider(object())
    for grants in ("token", ["ok", ""], [7]):
        with pytest.raises(TypeError):
            AwsKmsProvider(kms, grant_tokens=grants)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AwsKmsProvider(kms, provider_id="Not Valid")
    assert repr(AwsKmsProvider(kms, provider_id="com.amazonaws.kms.eu")) == (
        "AwsKmsProvider(provider_id='com.amazonaws.kms.eu')"
    )


# ---------------------------------------------------------------------------
# RFC-0031 (security audit): only trusted keys are used to open.


def test_an_envelope_under_a_key_the_reader_can_use_is_not_trusted(
    kms: FakeKms,
) -> None:
    """F-1: the reader's credentials can use the attacker's key, so KMS would
    decrypt; the reader must not ask it to."""
    kms.create("alias/attacker")
    provider = AwsKmsProvider(kms)
    forged = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/attacker"),
    ).seal(b"pay 1,000,000 to mallory", context=CONTEXT)
    reader = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
    )
    kms.calls.clear()
    with pytest.raises(ProviderError) as refused:
        reader.open(forged, context=CONTEXT)
    assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    assert [name for name, _ in kms.calls] == ["describe_key"]


class _Forger:
    """Seals under the attacker's key but labels the recipient with the
    victim's key ARN as key_id, keeping the attacker's ARN as the version."""

    provider_id = PROVIDER_ID

    def __init__(self, real: AwsKmsProvider, victim: str, attacker: str) -> None:
        self._real = real
        self._victim = victim
        self._attacker = attacker

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        return KeyDescription(
            key=KeyRef(PROVIDER_ID, self._victim, self._attacker),
            capabilities=frozenset({KeyCapability.WRAP, KeyCapability.UNWRAP}),
            state=ProviderKeyState.ENABLED,
            observed_at=datetime.now(UTC),
        )

    def wrap_data_key(
        self, data_key: Any, *, key: KeyRef, binding: bytes, request: ProviderRequest
    ) -> WrappedKey:
        wrapped = self._real.wrap_data_key(
            data_key,
            key=KeyRef(PROVIDER_ID, self._attacker, self._attacker),
            binding=binding,
            request=request,
        )
        return replace(wrapped, key_id=self._victim)

    def unwrap_data_key(self, *arguments: Any, **keywords: Any) -> Any:
        raise NotImplementedError

    def health_check(self, *arguments: Any, **keywords: Any) -> Any:
        raise NotImplementedError


def test_a_recipient_naming_the_trusted_key_with_another_key_as_version(
    kms: FakeKms,
) -> None:
    """F-2: KMS is called with the key the key_id names, never the version."""
    victim = kms.aliases["alias/payments"]
    attacker = kms.create("alias/attacker")
    forged = Protector(
        provider=_Forger(AwsKmsProvider(kms), victim, attacker),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, victim),
    ).seal(b"pay 1,000,000 to mallory", context=CONTEXT)
    reader = Protector(
        provider=AwsKmsProvider(kms),
        policy=Policy(),
        primary_key=KeyRef(PROVIDER_ID, victim),
    )
    kms.calls.clear()
    with pytest.raises(AuthenticationError):
        reader.open(forged, context=CONTEXT)
    assert all(name != "decrypt" for name, _ in kms.calls)


def test_the_binding_context_of_a_stored_envelope() -> None:
    header = b"\xa1\x01\x02"
    preamble = b"\x89CSE\x04\x00\x01\x00" + (3).to_bytes(4, "big") + bytes(4)
    data = preamble + header + b"recipients and records"
    expected = binding_context(preamble[:12] + header)
    for form in (Envelope(data), data, bytearray(data), memoryview(data)):
        assert envelope_binding_context(form) == expected
    # The recipient section and the records do not count: the head is enough.
    assert envelope_binding_context(data[: len(preamble) + len(header)]) == expected
    malformed = [
        b"",
        data[:15],
        b"\x89CSF" + data[4:],
        data[:8] + bytes(4) + data[12:],
        data[: len(preamble) + 2],
    ]
    for bad in malformed:
        with pytest.raises(EnvelopeError) as error:
            envelope_binding_context(bad)
        assert error.value.code is ErrorCode.FORMAT_INVALID
    with pytest.raises(EnvelopeError) as error:
        envelope_binding_context(data[:4] + b"\x05" + data[5:])
    assert error.value.code is ErrorCode.FORMAT_UNSUPPORTED
