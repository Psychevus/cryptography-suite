"""Misuse fails closed with typed errors before any provider side effect."""

from __future__ import annotations

from collections.abc import Callable
from io import BytesIO

import pytest
from fake_provider import FakeKeyProvider, MemorySink

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector


def _protector(provider: FakeKeyProvider) -> Protector:
    provider.add_key("key")
    return Protector(
        provider=provider,
        policy=Policy(required_context_keys=frozenset({"purpose"})),
        primary_key=KeyRef(provider.provider_id, "key"),
    )


def test_invalid_operations_fail_before_any_provider_call() -> None:
    provider = FakeKeyProvider()
    protector = _protector(provider)
    plaintext = b"do-not-leak-plaintext"
    missing_purpose = EncryptionContext({"tenant": "do-not-leak-context"})

    calls: list[Callable[[], object]] = [
        lambda: protector.seal(plaintext, context=missing_purpose),
        lambda: protector.seal("text", context=missing_purpose),  # type: ignore[arg-type]
        lambda: protector.open(b"not-an-envelope", context=missing_purpose),
        lambda: protector.open(b"\x89CSE" + bytes(12), context=missing_purpose),
        lambda: protector.inspect(b"garbage"),
        lambda: protector.rewrap(
            b"garbage", destination_key=KeyRef("test.fake", "key", "1")
        ),
        lambda: protector.seal_stream(
            BytesIO(plaintext), MemorySink(), context=missing_purpose
        ),
        lambda: protector.open_stream(
            BytesIO(b"garbage"), MemorySink(), context=missing_purpose
        ),
        lambda: protector.seal_stream(
            BytesIO(plaintext),
            object(),  # type: ignore[arg-type]
            context=missing_purpose,
        ),
    ]

    for call in calls:
        with pytest.raises(Exception) as captured:
            call()
        rendered = f"{captured.value!s} {captured.value!r}"
        assert "do-not-leak-plaintext" not in rendered
        assert "do-not-leak-context" not in rendered

    assert provider.calls == []


def test_no_fake_provider_is_shipped() -> None:
    with pytest.raises(ModuleNotFoundError):
        __import__("cryptography_suite.providers.fake")
