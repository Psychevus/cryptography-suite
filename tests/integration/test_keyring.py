"""Multi-provider keyrings: several recipients per envelope (escrow, DR)."""

from __future__ import annotations

import io

import pytest
from fake_provider import FakeKeyProvider, ListAuditSink, MemorySink

from cryptography_suite import (
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    PolicyError,
    Protector,
    ProviderError,
)
from cryptography_suite.audit import AuditEvent
from cryptography_suite.providers import ProviderKeyState
from cryptography_suite.providers import retry as retry_module

CONTEXT = EncryptionContext({"tenant": "acme-corp"}, purpose="ledger")
SECRET = b"wire transfer 2026-11-29: 1,000,000.00 EUR"


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


@pytest.fixture
def regions() -> tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef]:
    primary = FakeKeyProvider("test.region-a")
    escrow = FakeKeyProvider("test.escrow")
    return primary, escrow, primary.add_key("ledger"), escrow.add_key("recovery")


def _pair(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
    **options: object,
) -> Protector:
    primary, escrow, primary_key, escrow_key = regions
    return Protector(
        providers=[primary, escrow],
        policy=Policy(chunk_size=16, max_chunk_size=1024),
        primary_key=KeyRef(primary.provider_id, primary_key.key_id),
        additional_keys=[escrow_key],
        **options,  # type: ignore[arg-type]
    )


def test_every_recipient_key_can_open_the_envelope(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, escrow, primary_key, escrow_key = regions
    envelope = _pair(regions).seal(SECRET, context=CONTEXT)

    metadata = _pair(regions).inspect(envelope)
    assert metadata.recipients == (primary_key, escrow_key)

    only_primary = Protector(provider=primary, policy=Policy(), primary_key=primary_key)
    only_escrow = Protector(provider=escrow, policy=Policy(), primary_key=escrow_key)
    assert only_primary.open(envelope, context=CONTEXT) == SECRET
    assert only_escrow.open(envelope, context=CONTEXT) == SECRET
    # Both wraps are bound to the same protected header.
    assert primary.bindings[0] == escrow.bindings[0]


def test_streams_report_every_recipient(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    _, _, primary_key, escrow_key = regions
    sink = MemorySink()
    metadata = _pair(regions).seal_stream(io.BytesIO(SECRET), sink, context=CONTEXT)
    assert metadata.recipients == (primary_key, escrow_key)
    assert sink.committed is not None
    opened = MemorySink()
    _pair(regions).open_stream(io.BytesIO(sink.committed), opened, context=CONTEXT)
    assert opened.committed == SECRET


def test_escrow_opens_when_the_primary_provider_fails(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, escrow, _, _ = regions
    protector = _pair(regions)
    envelope = protector.seal(SECRET, context=CONTEXT)
    primary.inject("unwrap_data_key", ProviderError(ErrorCode.PROVIDER_AUTH_FAILED))
    assert protector.open(envelope, context=CONTEXT) == SECRET
    assert escrow.calls[-1] == "unwrap_data_key"


def test_rotation_never_drops_the_escrow_recipient(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, escrow, primary_key, escrow_key = regions
    protector = _pair(regions)
    envelope = protector.seal(SECRET, context=CONTEXT)
    rotated = primary.add_key("ledger", "2")
    # The old primary version is disabled, so the escrow recipient unwraps.
    primary.inject("unwrap_data_key", PolicyError(ErrorCode.KEY_STATE_DENIED))

    rewrapped = protector.rewrap(envelope, destination_key=rotated)

    assert protector.inspect(rewrapped).recipients == (rotated, escrow_key)
    assert rewrapped.data[-48:] == envelope.data[-48:]
    escrow_only = Protector(provider=escrow, policy=Policy(), primary_key=escrow_key)
    assert escrow_only.open(rewrapped, context=CONTEXT) == SECRET
    assert protector.open(rewrapped, context=CONTEXT) == SECRET
    assert protector.rewrap(rewrapped, destination_key=rotated) == rewrapped
    del primary_key


def test_migration_to_a_new_logical_key_replaces_the_unwrapping_recipient(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, _, _, escrow_key = regions
    protector = _pair(regions)
    envelope = protector.seal(SECRET, context=CONTEXT)
    successor = primary.add_key("ledger-2027")

    rewrapped = protector.rewrap(envelope, destination_key=successor)

    assert protector.inspect(rewrapped).recipients == (successor, escrow_key)
    assert protector.open(rewrapped, context=CONTEXT) == SECRET


def test_other_policy_refusals_during_unwrap_are_final(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, escrow, _, _ = regions
    protector = _pair(regions)
    envelope = protector.seal(SECRET, context=CONTEXT)
    primary.inject("unwrap_data_key", PolicyError(ErrorCode.POLICY_DENIED))
    with pytest.raises(PolicyError) as captured:
        protector.open(envelope, context=CONTEXT)
    assert captured.value.code is ErrorCode.POLICY_DENIED
    assert "unwrap_data_key" not in escrow.calls


def test_unwrapping_via_another_provider_keeps_same_version_idempotent(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, _, primary_key, _ = regions
    protector = _pair(regions)
    envelope = protector.seal(SECRET, context=CONTEXT)
    primary.inject("unwrap_data_key", ProviderError(ErrorCode.PROVIDER_AUTH_FAILED))
    assert protector.rewrap(envelope, destination_key=primary_key) == envelope


def test_audit_names_the_provider_of_the_key_in_use(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    primary, escrow, _, _ = regions
    audit = ListAuditSink()
    protector = _pair(regions, audit_sink=audit)
    envelope = protector.seal(SECRET, context=CONTEXT)
    primary.inject("unwrap_data_key", ProviderError(ErrorCode.PROVIDER_AUTH_FAILED))
    protector.open(envelope, context=CONTEXT)
    protector.inspect(envelope)
    events = [event for event in audit.events if isinstance(event, AuditEvent)]
    by_type = {event.event_type: event.provider_id for event in events}
    assert by_type["seal.succeeded"] == primary.provider_id
    assert by_type["open.succeeded"] == escrow.provider_id
    assert by_type["inspect.succeeded"] == primary.provider_id


def test_a_disabled_additional_key_blocks_sealing(
    regions: tuple[FakeKeyProvider, FakeKeyProvider, KeyRef, KeyRef],
) -> None:
    _, escrow, _, escrow_key = regions
    escrow.set_state(escrow_key.key_id, "1", ProviderKeyState.DISABLED)
    with pytest.raises(PolicyError) as captured:
        _pair(regions).seal(SECRET, context=CONTEXT)
    assert captured.value.code is ErrorCode.KEY_STATE_DENIED


def test_provider_configuration_is_validated() -> None:
    alpha = FakeKeyProvider("test.alpha")
    beta = FakeKeyProvider("test.beta")
    key = alpha.add_key("k")
    policy = Policy()
    with pytest.raises(TypeError):
        Protector(policy=policy, primary_key=key)
    with pytest.raises(TypeError):
        Protector(provider=alpha, providers=[alpha], policy=policy, primary_key=key)
    with pytest.raises(TypeError):
        Protector(providers=7, policy=policy, primary_key=key)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Protector(providers=[], policy=policy, primary_key=key)
    with pytest.raises(TypeError):
        Protector(providers=[alpha, object()], policy=policy, primary_key=key)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        Protector(
            providers=[alpha, FakeKeyProvider("test.alpha")],
            policy=policy,
            primary_key=key,
        )
    with pytest.raises(PolicyError) as denied:
        Protector(
            providers=[alpha, beta],
            policy=Policy(allowed_provider_ids=frozenset({"test.alpha"})),
            primary_key=key,
        )
    assert denied.value.code is ErrorCode.POLICY_DENIED


def test_recipient_keys_are_validated() -> None:
    alpha = FakeKeyProvider("test.alpha")
    beta = FakeKeyProvider("test.beta")
    key = alpha.add_key("k")
    other = beta.add_key("escrow")
    policy = Policy()

    def build(primary: object, additional: object) -> Protector:
        return Protector(
            providers=[alpha, beta],
            policy=policy,
            primary_key=primary,  # type: ignore[arg-type]
            additional_keys=additional,  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError):
        build("k", ())
    with pytest.raises(TypeError):
        build(key, other)
    with pytest.raises(TypeError):
        build(key, 5)
    with pytest.raises(TypeError):
        build(key, ["escrow"])
    with pytest.raises(ValueError):
        build(key, [KeyRef("test.gamma", "escrow")])
    with pytest.raises(ValueError):
        build(key, [KeyRef("test.alpha", "k", "2")])
    with pytest.raises(PolicyError) as too_many:
        Protector(
            providers=[alpha, beta],
            policy=Policy(max_recipients=1),
            primary_key=key,
            additional_keys=[other],
        )
    assert too_many.value.code is ErrorCode.POLICY_DENIED
    assert "test.beta" in repr(build(key, [other]))
