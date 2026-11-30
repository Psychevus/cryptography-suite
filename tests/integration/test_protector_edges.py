"""Protector paths that need crafted envelopes or misbehaving providers."""

from __future__ import annotations

import io
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from fake_provider import BorrowedSecret, FakeKeyProvider, MemorySink

from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    EnvelopeError,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite._internal import limits
from cryptography_suite.context import canonical_context_bytes
from cryptography_suite.envelope import codec
from cryptography_suite.envelope.suites import SUITE_1_ID, SuiteKeys
from cryptography_suite.errors import OperationalError
from cryptography_suite.protector import _replace_recipient
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    ProviderKeyState,
    WrappedKey,
)

CONTEXT = EncryptionContext(purpose="edges")


class StaticProvider:
    """Unwraps by stripping a one-byte prefix; wraps are never needed."""

    provider_id = "test.static"

    def unwrap_data_key(self, wrapped_key: WrappedKey, **_: Any) -> BorrowedSecret:
        return BorrowedSecret(wrapped_key.opaque_bytes[1:])

    def wrap_data_key(self, *args: Any, **kwargs: Any) -> WrappedKey:
        raise AssertionError("not used")

    def describe_key(self, key: KeyRef, **_: Any) -> KeyDescription:
        return KeyDescription(
            key=KeyRef(self.provider_id, key.key_id, "1"),
            capabilities=frozenset({KeyCapability.UNWRAP}),
            state=ProviderKeyState.ENABLED,
            observed_at=datetime.now(UTC),
        )

    def health_check(self, **_: Any) -> Any:
        raise AssertionError("not used")


def craft(
    records: list[tuple[bool, bytes]],
    *,
    profile: int = codec.PROFILE_STREAMING,
    plaintext_length: int | None = None,
    chunk_size: int = 4,
) -> bytes:
    """Build a correctly authenticated envelope with arbitrary record layout."""
    dek = secrets.token_bytes(32)
    message_id = secrets.token_bytes(32)
    with SuiteKeys(dek, message_id) as keys:
        header = codec.ProtectedHeader(
            profile=profile,
            suite_id=SUITE_1_ID,
            message_id=message_id,
            chunk_size=chunk_size,
            key_commitment=keys.key_commitment,
            context_commitment=keys.context_commitment(
                canonical_context_bytes(CONTEXT)
            ),
            policy_id="cs-policy-v1:crafted",
            plaintext_length=plaintext_length,
        )
        protected = codec.protected_bytes(profile, codec.encode_header(header))
        digest = codec.header_digest(protected)
        recipient = codec.Recipient("test.static", "k", "1", "static", b"\x00" + dek)
        mac = keys.recipients_mac(digest, codec.encode_recipient_list((recipient,)))
        out = codec.assemble_prefix(
            protected, codec.encode_recipients_section((recipient,), mac)
        )
        for index, (final, chunk) in enumerate(records):
            out += codec.encode_record(
                final, keys.seal_record(digest, index, final, chunk)
            )
    return out


def static_protector(**policy: Any) -> Protector:
    return Protector(
        provider=StaticProvider(),
        policy=Policy(chunk_size=4, max_chunk_size=64, **policy),
        primary_key=KeyRef("test.static", "k"),
    )


def test_crafted_baseline_opens() -> None:
    envelope = craft([(False, b"aaaa"), (True, b"bb")])
    assert static_protector().open(envelope, context=CONTEXT) == b"aaaabb"


@pytest.mark.parametrize(
    ("records", "profile", "declared", "code"),
    [
        (
            [(False, b"aaaa"), (True, b"")],
            codec.PROFILE_STREAMING,
            None,
            "FORMAT_INVALID",
        ),
        ([(True, b"abc")], codec.PROFILE_ONE_SHOT, 2, "FORMAT_INVALID"),
        ([(True, b"abc")], codec.PROFILE_ONE_SHOT, 5, "FORMAT_INVALID"),
    ],
)
def test_non_canonical_or_inconsistent_envelopes_fail(
    records: list[tuple[bool, bytes]],
    profile: int,
    declared: int | None,
    code: str,
) -> None:
    envelope = craft(records, profile=profile, plaintext_length=declared)
    protector = static_protector()
    for operation in (
        lambda: protector.open(envelope, context=CONTEXT),
        lambda: protector.inspect(envelope),
    ):
        with pytest.raises(EnvelopeError) as captured:
            operation()
        assert captured.value.code is ErrorCode(code)


def test_open_limits_streaming_envelopes_to_the_one_shot_budget() -> None:
    envelope = craft([(False, b"aaaa"), (False, b"bbbb"), (True, b"cc")])
    with pytest.raises(EnvelopeError) as captured:
        static_protector(max_plaintext_bytes=8).open(envelope, context=CONTEXT)
    assert captured.value.code is ErrorCode.LIMIT_EXCEEDED


def test_inspect_rejects_trailing_bytes() -> None:
    envelope = craft([(True, b"aa")]) + b"\x00"
    with pytest.raises(EnvelopeError) as captured:
        static_protector().inspect(envelope)
    assert captured.value.code is ErrorCode.TRAILING_DATA


def test_record_count_ceiling_is_enforced_everywhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(limits, "MAX_CHUNK_COUNT", 2)
    envelope = craft([(False, b"aaaa"), (False, b"bbbb"), (True, b"cc")])
    protector = static_protector()
    for operation in (
        lambda: protector.open(envelope, context=CONTEXT),
        lambda: protector.inspect(envelope),
    ):
        with pytest.raises(EnvelopeError) as captured:
            operation()
        assert captured.value.code is ErrorCode.LIMIT_EXCEEDED
    provider = FakeKeyProvider()
    provider.add_key("k")
    sealer = Protector(
        provider=provider,
        policy=Policy(chunk_size=1),
        primary_key=KeyRef(provider.provider_id, "k"),
    )
    with pytest.raises(EnvelopeError):
        sealer.seal(b"abc", context=CONTEXT)


def test_unwrapped_key_failing_commitment_is_an_authentication_error() -> None:
    envelope = craft([(True, b"aa")])

    class LyingProvider(StaticProvider):
        def unwrap_data_key(self, wrapped_key: WrappedKey, **_: Any) -> BorrowedSecret:
            return BorrowedSecret(secrets.token_bytes(32))

    protector = Protector(
        provider=LyingProvider(),
        policy=Policy(chunk_size=4),
        primary_key=KeyRef("test.static", "k"),
    )
    with pytest.raises(AuthenticationError):
        protector.open(envelope, context=CONTEXT)


def test_open_stream_cancellation_during_records_aborts() -> None:
    envelope = craft([(False, b"aaaa"), (True, b"bb")])
    answers = iter([False, False, False, True])
    sink = MemorySink()
    with pytest.raises(OperationalError) as captured:
        static_protector().open_stream(
            io.BytesIO(envelope), sink, context=CONTEXT, cancel=lambda: next(answers)
        )
    assert captured.value.code is ErrorCode.CANCELLED
    assert sink.aborted and sink.committed is None


def _fake_protector() -> tuple[Protector, FakeKeyProvider]:
    provider = FakeKeyProvider()
    provider.add_key("k")
    return (
        Protector(
            provider=provider,
            policy=Policy(),
            primary_key=KeyRef(provider.provider_id, "k"),
        ),
        provider,
    )


def _describe(provider: FakeKeyProvider, key: KeyRef) -> KeyDescription:
    return KeyDescription(
        key=key,
        capabilities=frozenset({KeyCapability.WRAP}),
        state=ProviderKeyState.ENABLED,
        observed_at=datetime.now(UTC),
    )


@pytest.mark.parametrize(
    ("operation", "replacement", "code"),
    [
        (
            "describe_key",
            lambda provider: lambda *a, **k: object(),
            "PROVIDER_UNAVAILABLE",
        ),
        (
            "describe_key",
            lambda provider: (
                lambda *a, **k: _describe(provider, KeyRef("other.provider", "k", "1"))
            ),
            "KEY_VERSION_STALE",
        ),
        (
            "wrap_data_key",
            lambda provider: (
                lambda *a, **k: WrappedKey(
                    provider.provider_id, "k", "2", "w", b"x", {}
                )
            ),
            "KEY_VERSION_STALE",
        ),
        (
            "wrap_data_key",
            lambda provider: (
                lambda *a, **k: WrappedKey(
                    provider.provider_id, "k", "1", "w", b"x" * 17_000, {}
                )
            ),
            "LIMIT_EXCEEDED",
        ),
    ],
)
def test_misbehaving_provider_responses_are_rejected(
    operation: str,
    replacement: Callable[[FakeKeyProvider], Any],
    code: str,
) -> None:
    protector, provider = _fake_protector()
    setattr(provider, operation, replacement(provider))
    with pytest.raises(CryptographySuiteError) as captured:
        protector.seal(b"data", context=CONTEXT)
    assert captured.value.code is ErrorCode(code)


def test_pinned_version_must_match_the_described_version() -> None:
    provider = FakeKeyProvider()
    provider.add_key("k")
    provider.describe_key = lambda *a, **k: _describe(  # type: ignore[method-assign]
        provider, KeyRef(provider.provider_id, "k", "2")
    )
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(provider.provider_id, "k", "1"),
    )
    with pytest.raises(ProviderError) as captured:
        protector.seal(b"data", context=CONTEXT)
    assert captured.value.code is ErrorCode.KEY_VERSION_STALE


def test_argument_validation() -> None:
    protector, provider = _fake_protector()
    envelope = protector.seal(b"data", context=CONTEXT)
    assert protector.open(bytearray(envelope.data), context=CONTEXT) == b"data"
    assert "test.fake" in repr(protector)
    assert "data" not in repr(protector)
    with pytest.raises(TypeError):
        protector.seal(7, context=CONTEXT)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.rewrap(envelope, destination_key="k")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.seal_stream(io.BytesIO(b""), MemorySink(0), context=CONTEXT)
    with pytest.raises(TypeError):
        protector.seal_stream(
            io.BytesIO(b""),
            MemorySink(),
            context=CONTEXT,
            cancel="no",  # type: ignore[arg-type]
        )
    key = KeyRef(provider.provider_id, "k")
    for arguments in (
        {"provider": provider, "policy": "policy", "primary_key": key},
        {"provider": provider, "policy": Policy(), "primary_key": "key"},
        {"provider": provider, "policy": Policy(), "primary_key": key, "audit_sink": 1},
    ):
        with pytest.raises(TypeError):
            Protector(**arguments)  # type: ignore[arg-type]


def test_replace_recipient_drops_duplicate_identities() -> None:
    first = codec.Recipient("test.fake", "k", "1", "w", b"a")
    second = codec.Recipient("test.fake", "k", "2", "w", b"b")
    replacement = codec.Recipient("test.fake", "k", "2", "w", b"c")
    assert _replace_recipient((first, second), first, replacement) == (replacement,)
    assert _replace_recipient((second, first), first, replacement) == (second,)
