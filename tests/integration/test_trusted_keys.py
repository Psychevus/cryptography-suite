"""Opening unwraps only with trusted keys (RFC-0031, audit finding F-1).

A key service decrypts with any key the caller's credentials can use. An
attacker who can encrypt under one such key (their own key shared with the
victim, or another tenant's key in the same service) could otherwise build
an envelope that the victim's reader opens and reports as authentic. The
``FakeKeyProvider`` behaves like such a service: it unwraps with any key it
holds.
"""

from __future__ import annotations

import io
import time
from collections.abc import Callable
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from fake_provider import FakeKeyProvider, MemorySink

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite import protector as protector_module
from cryptography_suite.envelope import codec
from cryptography_suite.providers import (
    KeyDescription,
    ProviderRequest,
    SecretBuffer,
    WrappedKey,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="ledger")


def _forged() -> tuple[FakeKeyProvider, KeyRef, bytes]:
    kms = FakeKeyProvider("test.kms")
    payments = kms.add_key("payments")
    attacker = kms.add_key("attacker")
    sealer = Protector(provider=kms, policy=Policy(), primary_key=attacker)
    forged = sealer.seal(b"pay 1,000,000 to mallory", context=CONTEXT).data
    return kms, payments, forged


def test_an_envelope_under_an_untrusted_key_never_reaches_the_provider() -> None:
    kms, payments, forged = _forged()
    reader = Protector(provider=kms, policy=Policy(), primary_key=payments)
    kms.calls.clear()
    attempts: list[Callable[[], object]] = [
        lambda: reader.open(forged, context=CONTEXT),
        lambda: reader.open_range(forged, offset=0, length=4, context=CONTEXT),
        lambda: reader.open_stream(io.BytesIO(forged), MemorySink(), context=CONTEXT),
        lambda: reader.rewrap(forged, destination_key=payments),
        lambda: reader.rewrap_stream(
            io.BytesIO(forged), MemorySink(), destination_key=payments
        ),
    ]
    for attempt in attempts:
        with pytest.raises(ProviderError) as refused:
            attempt()
        assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    assert "unwrap_data_key" not in kms.calls

    # Trust is explicit: declaring the key is what lets it open.
    trusting = Protector(
        provider=kms,
        policy=Policy(),
        primary_key=payments,
        decryption_keys=[KeyRef(kms.provider_id, "attacker")],
    )
    assert trusting.open(forged, context=CONTEXT) == b"pay 1,000,000 to mallory"


def test_untrusted_recipients_are_skipped_and_never_asked() -> None:
    kms = FakeKeyProvider("test.kms")
    payments = kms.add_key("payments")
    attacker = kms.add_key("attacker")
    both = Protector(
        provider=kms,
        policy=Policy(),
        primary_key=attacker,
        additional_keys=[payments],
    ).seal(b"shared", context=CONTEXT)
    reader = Protector(provider=kms, policy=Policy(), primary_key=payments)
    asked: list[str] = []
    unwrap = kms.unwrap_data_key

    def recording(wrapped_key: WrappedKey, **arguments: Any) -> SecretBuffer:
        asked.append(wrapped_key.key_id)
        return unwrap(wrapped_key, **arguments)

    kms.unwrap_data_key = recording  # type: ignore[method-assign]
    assert reader.open(both, context=CONTEXT) == b"shared"
    # The attacker's recipient comes first and would open; it is not asked.
    assert asked == ["payments"]


def test_a_pinned_version_trusts_that_version_only() -> None:
    kms = FakeKeyProvider("test.kms")
    first = kms.add_key("payments", "1")
    kms.add_key("payments", "2")
    other = kms.add_key("other")
    sealed = Protector(provider=kms, policy=Policy(), primary_key=first).seal(
        b"v1", context=CONTEXT
    )
    any_version = Protector(
        provider=kms, policy=Policy(), primary_key=KeyRef(kms.provider_id, "payments")
    )
    assert any_version.open(sealed, context=CONTEXT) == b"v1"
    second_only = Protector(
        provider=kms,
        policy=Policy(),
        primary_key=other,
        decryption_keys=[KeyRef(kms.provider_id, "payments", "2")],
    )
    with pytest.raises(ProviderError) as refused:
        second_only.open(sealed, context=CONTEXT)
    assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    first_only = Protector(
        provider=kms, policy=Policy(), primary_key=other, decryption_keys=[first]
    )
    assert first_only.open(sealed, context=CONTEXT) == b"v1"


def test_each_key_version_is_asked_at_most_once() -> None:
    kms = FakeKeyProvider("test.kms")
    payments = kms.add_key("payments")
    # The widest policy admits 32 recipients, all of which may name one key.
    reader = Protector(
        provider=kms, policy=Policy(max_recipients=32), primary_key=payments
    )
    data = reader.seal(b"x", context=CONTEXT).data
    prefix = codec.read_prefix(
        codec.ByteSource(data),
        codec.ParseLimits(1 << 20, 32, 64 * 1024, 4 * 1024 * 1024, 1 << 26),
    )
    (recipient,) = prefix.recipients
    wrapped = bytearray(recipient.wrapped_dek)
    wrapped[-1] ^= 0x01
    copies = (replace(recipient, wrapped_dek=bytes(wrapped)),) * 32
    amplified = (
        codec.assemble_prefix(
            prefix.protected_bytes,
            codec.encode_recipients_section(copies, prefix.recipients_mac),
        )
        + data[prefix.prefix_length :]
    )
    kms.calls.clear()
    with pytest.raises(AuthenticationError):
        reader.open(amplified, context=CONTEXT)
    assert kms.calls.count("unwrap_data_key") == 1


class AliasingProvider(FakeKeyProvider):
    """A key service with aliases, like AWS KMS: recipients name the key."""

    def __init__(self, provider_id: str) -> None:
        super().__init__(provider_id)
        self.aliases: dict[str, str] = {}
        self.broken = False

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        if self.broken:
            return "not a description"  # type: ignore[return-value]
        target = self.aliases.get(key.key_id, key.key_id)
        return super().describe_key(
            KeyRef(key.provider_id, target, key.version), request=request
        )


def test_aliases_are_resolved_cached_and_re_resolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kms = AliasingProvider("test.aliasing")
    kms.add_key("payments-2026")
    kms.aliases["alias/payments"] = "payments-2026"
    alias = KeyRef(kms.provider_id, "alias/payments")
    protector = Protector(provider=kms, policy=Policy(), primary_key=alias)
    sealed = protector.seal(b"under the alias", context=CONTEXT)
    (recipient,) = protector.inspect(sealed).recipients
    assert recipient.key_id == "payments-2026"

    kms.calls.clear()
    assert protector.open(sealed, context=CONTEXT) == b"under the alias"
    assert protector.open(sealed, context=CONTEXT) == b"under the alias"
    assert kms.calls.count("describe_key") == 1  # cached

    # An expired resolution is described again.
    monkeypatch.setattr(protector_module, "_RESOLUTION_TTL_SECONDS", -1.0)
    uncached = Protector(provider=kms, policy=Policy(), primary_key=alias)
    kms.calls.clear()
    assert uncached.open(sealed, context=CONTEXT) == b"under the alias"
    assert uncached.open(sealed, context=CONTEXT) == b"under the alias"
    assert kms.calls.count("describe_key") == 2

    # The alias moves to a new key. A cached resolution still trusts the old
    # key until it expires; after that, only declaring the old key does.
    kms.add_key("payments-2027")
    kms.aliases["alias/payments"] = "payments-2027"
    assert protector.open(sealed, context=CONTEXT) == b"under the alias"
    with pytest.raises(ProviderError) as refused:
        uncached.open(sealed, context=CONTEXT)
    assert refused.value.code is ErrorCode.KEY_NOT_FOUND
    declared = Protector(
        provider=kms,
        policy=Policy(),
        primary_key=alias,
        decryption_keys=[KeyRef(kms.provider_id, "payments-2026")],
    )
    assert declared.open(sealed, context=CONTEXT) == b"under the alias"


def test_resolution_failures_are_reported_only_when_nothing_else_opens() -> None:
    kms = AliasingProvider("test.aliasing")
    kms.add_key("payments-2026")
    kms.aliases["alias/payments"] = "payments-2026"
    escrow = FakeKeyProvider("test.escrow")
    recovery = escrow.add_key("recovery")
    alias = KeyRef(kms.provider_id, "alias/payments")
    both = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=alias,
        additional_keys=[recovery],
    )
    sealed = both.seal(b"two recipients", context=CONTEXT)
    only_kms = Protector(provider=kms, policy=Policy(), primary_key=alias).seal(
        b"one recipient", context=CONTEXT
    )

    # The key service is down: the escrow recipient still opens.
    reader = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=alias,
        additional_keys=[recovery],
    )
    kms.inject("describe_key", ProviderError(ErrorCode.PROVIDER_UNAVAILABLE))
    assert reader.open(sealed, context=CONTEXT) == b"two recipients"

    # With nothing else to try, the resolution failure is the answer.
    kms.inject("describe_key", ProviderError(ErrorCode.PROVIDER_AUTH_FAILED))
    with pytest.raises(ProviderError) as failed:
        reader.open(only_kms, context=CONTEXT)
    assert failed.value.code is ErrorCode.PROVIDER_AUTH_FAILED

    # A malformed description is a provider failure, not a match.
    kms.broken = True
    with pytest.raises(ProviderError) as malformed:
        reader.open(only_kms, context=CONTEXT)
    assert malformed.value.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_a_description_for_another_provider_is_refused() -> None:
    kms = AliasingProvider("test.aliasing")
    kms.add_key("payments-2026")
    kms.aliases["alias/payments"] = "payments-2026"
    alias = KeyRef(kms.provider_id, "alias/payments")
    sealed = Protector(provider=kms, policy=Policy(), primary_key=alias).seal(
        b"x", context=CONTEXT
    )
    original = kms.describe_key

    def elsewhere(key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        description = original(key, request=request)
        return replace(description, key=KeyRef("test.other", "payments-2026", "1"))

    kms.describe_key = elsewhere  # type: ignore[method-assign]
    reader = Protector(provider=kms, policy=Policy(), primary_key=alias)
    with pytest.raises(ProviderError) as refused:
        reader.open(sealed, context=CONTEXT)
    assert refused.value.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_decryption_keys_are_validated() -> None:
    kms = FakeKeyProvider("test.kms")
    payments = kms.add_key("payments")
    other = kms.add_key("other")

    def build(decryption_keys: object) -> Protector:
        return Protector(
            provider=kms,
            policy=Policy(),
            primary_key=payments,
            decryption_keys=decryption_keys,  # type: ignore[arg-type]
        )

    for bad_type in (other, 5, [other, "key"]):
        with pytest.raises(TypeError):
            build(bad_type)
    for bad_value in (
        [KeyRef("test.unknown", "k")],
        [payments],
        [other, other],
        [KeyRef(kms.provider_id, f"k{index}") for index in range(257)],
    ):
        with pytest.raises(ValueError):
            build(bad_value)
    assert build((other, KeyRef(kms.provider_id, "payments", "2"))) is not None


def test_a_resolution_expires_exactly_at_its_lifetime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kms = AliasingProvider("test.aliasing")
    kms.add_key("payments-2026")
    kms.aliases["alias/payments"] = "payments-2026"
    alias = KeyRef(kms.provider_id, "alias/payments")
    protector = Protector(provider=kms, policy=Policy(), primary_key=alias)
    sealed = protector.seal(b"x", context=CONTEXT)
    now = [1000.0]
    clock = SimpleNamespace(monotonic=lambda: now[0], time=time.time)
    monkeypatch.setattr(protector_module, "time", clock)
    kms.calls.clear()
    protector.open(sealed, context=CONTEXT)
    now[0] += protector_module._RESOLUTION_TTL_SECONDS - 0.5
    protector.open(sealed, context=CONTEXT)
    assert kms.calls.count("describe_key") == 1  # still fresh
    now[0] += 0.5  # exactly the lifetime: expired
    protector.open(sealed, context=CONTEXT)
    assert kms.calls.count("describe_key") == 2
