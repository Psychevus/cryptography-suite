"""End-to-end behaviour of the v4 Protector against a test-only provider."""

from __future__ import annotations

import io
import struct
from pathlib import Path

import pytest
from conftest import property_examples
from fake_provider import FakeKeyProvider, ListAuditSink, MemorySink
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cryptography_suite import (
    AuthenticationError,
    ContextMismatchError,
    CryptographySuiteError,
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
from cryptography_suite.audit import AuditEvent
from cryptography_suite.envelope import AuthenticationStatus
from cryptography_suite.errors import OperationalError
from cryptography_suite.providers import KeyCapability, ProviderKeyState
from cryptography_suite.providers import retry as retry_module

CONTEXT = EncryptionContext({"tenant": "acme-corp"}, purpose="invoice-archive")
OTHER_CONTEXT = EncryptionContext({"tenant": "other-corp"}, purpose="invoice-archive")
SECRET = b"card=4111-1111-1111-1111; ssn=078-05-1120"


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retry_module, "_sleep", lambda seconds: None)


def _protector(
    *,
    chunk_size: int = 16,
    provider: FakeKeyProvider | None = None,
    audit: ListAuditSink | None = None,
    **policy: object,
) -> tuple[Protector, FakeKeyProvider, KeyRef]:
    provider = provider or FakeKeyProvider()
    key = provider.add_key("orders")
    protector = Protector(
        provider=provider,
        policy=Policy(chunk_size=chunk_size, max_chunk_size=1024, **policy),  # type: ignore[arg-type]
        primary_key=KeyRef(provider.provider_id, "orders"),
        audit_sink=audit,
    )
    return protector, provider, key


# ---------------------------------------------------------------- round trips


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 33, 100, 4096])
def test_one_shot_round_trip_at_chunk_boundaries(size: int) -> None:
    protector, _, _ = _protector()
    plaintext = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
    envelope = protector.seal(plaintext, context=CONTEXT)
    assert isinstance(envelope, Envelope)
    assert protector.open(envelope, context=CONTEXT) == plaintext
    assert protector.open(envelope.data, context=CONTEXT) == plaintext
    metadata = protector.inspect(envelope)
    assert metadata.plaintext_size == size
    assert metadata.chunk_count == max(1, -(-size // 16))
    assert metadata.ciphertext_size == len(envelope.data)


def test_bytes_like_inputs_and_exact_return_types() -> None:
    protector, _, _ = _protector()
    for value in (bytearray(SECRET), memoryview(SECRET)):
        assert (
            protector.open(protector.seal(value, context=CONTEXT), context=CONTEXT)
            == SECRET
        )
    with pytest.raises(TypeError):
        protector.seal("text", context=CONTEXT)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.seal(SECRET, context={"tenant": "x"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.open(object(), context=CONTEXT)  # type: ignore[arg-type]


def test_every_envelope_is_fresh_and_hides_plaintext_and_context() -> None:
    protector, _, _ = _protector()
    first = protector.seal(SECRET, context=CONTEXT).data
    second = protector.seal(SECRET, context=CONTEXT).data
    assert first != second
    for envelope in (first, second):
        assert b"4111-1111-1111-1111" not in envelope
        assert b"acme-corp" not in envelope
        assert b"invoice-archive" not in envelope


def test_inspect_is_offline_and_redacted() -> None:
    protector, provider, key = _protector(record_creation_time=True)
    envelope = protector.seal(SECRET, context=CONTEXT)
    calls_before = list(provider.calls)
    metadata = protector.inspect(envelope)
    assert provider.calls == calls_before
    assert metadata.authentication_status is AuthenticationStatus.NOT_VERIFIED
    assert metadata.recipients == (key,)
    assert metadata.profile == "one-shot"
    assert metadata.algorithm_suite == "CS4-AES256GCM-HKDF-SHA512-COMMIT"
    assert metadata.policy_id == protector._policy.policy_id
    assert metadata.created_at is not None
    assert metadata.context_commitment_id is not None
    assert metadata.context_commitment_id.startswith("cs4-ctx:")
    assert "acme" not in repr(metadata)


@pytest.mark.parametrize("created_at", [0, 1798761600, 253402300799])
def test_every_valid_creation_time_is_reported(
    monkeypatch: pytest.MonkeyPatch, created_at: int
) -> None:
    """Regression: datetime.fromtimestamp raised OSError on Windows for the
    largest valid created_at (9999-12-31T23:59:59Z). Found when envelopes
    sealed by the JavaScript implementation were opened in Python."""

    protector, _, _ = _protector(record_creation_time=True)
    monkeypatch.setattr(
        "cryptography_suite.protector.time.time", lambda: float(created_at)
    )
    envelope = protector.seal(SECRET, context=CONTEXT)
    monkeypatch.undo()
    created = protector.inspect(envelope).created_at
    assert created is not None
    assert int(created.timestamp()) == created_at
    assert created.tzinfo is not None
    assert protector.open(envelope, context=CONTEXT) == SECRET


# ------------------------------------------------------------ authentication


def test_wrong_context_is_a_distinct_but_equally_quiet_failure() -> None:
    protector, _, _ = _protector()
    envelope = protector.seal(SECRET, context=CONTEXT)
    with pytest.raises(ContextMismatchError) as captured:
        protector.open(envelope, context=OTHER_CONTEXT)
    assert captured.value.code is ErrorCode.CONTEXT_MISMATCH
    assert str(captured.value) == str(AuthenticationError())
    with pytest.raises(ContextMismatchError):
        protector.open(envelope, context=EncryptionContext())


def test_every_single_byte_modification_is_rejected() -> None:
    protector, _, _ = _protector(chunk_size=8)
    envelope = protector.seal(b"0123456789abcdef-tail", context=CONTEXT).data
    for position in range(len(envelope)):
        tampered = bytearray(envelope)
        tampered[position] ^= 0x01
        with pytest.raises(CryptographySuiteError):
            protector.open(bytes(tampered), context=CONTEXT)


def test_every_truncation_and_any_extension_is_rejected() -> None:
    protector, _, _ = _protector(chunk_size=8)
    envelope = protector.seal(b"0123456789abcdef-tail", context=CONTEXT).data
    for length in range(len(envelope)):
        with pytest.raises(CryptographySuiteError):
            protector.open(envelope[:length], context=CONTEXT)
    with pytest.raises(EnvelopeError) as captured:
        protector.open(envelope + b"\x00", context=CONTEXT)
    assert captured.value.code is ErrorCode.TRAILING_DATA


def _split_records(protector: Protector, envelope: bytes) -> tuple[bytes, list[bytes]]:
    from cryptography_suite.envelope import codec

    source = codec.ByteSource(envelope)
    prefix = codec.read_prefix(source, protector._limits(1 << 20))
    records = []
    offset = prefix.prefix_length
    while offset < len(envelope):
        _, length = struct.unpack(">BI", envelope[offset : offset + 5])
        records.append(envelope[offset : offset + 5 + length])
        offset += 5 + length
    return envelope[: prefix.prefix_length], records


def test_reordered_duplicated_and_dropped_records_are_rejected() -> None:
    protector, _, _ = _protector(chunk_size=4)
    envelope = protector.seal(b"aaaabbbbccccdd", context=CONTEXT).data
    prefix, records = _split_records(protector, envelope)
    assert len(records) == 4
    variants = [
        records[1] + records[0] + records[2] + records[3],
        records[0] + records[0] + records[2] + records[3],
        records[0] + records[1] + records[3],
        records[0] + records[1] + records[2],
        records[0] + records[1] + records[2] + records[3] + records[3],
    ]
    for body in variants:
        with pytest.raises(CryptographySuiteError):
            protector.open(prefix + body, context=CONTEXT)


def test_final_flag_cannot_be_moved() -> None:
    protector, _, _ = _protector(chunk_size=4)
    envelope = protector.seal(b"aaaabbbb", context=CONTEXT).data
    prefix, records = _split_records(protector, envelope)
    early_final = bytes([1]) + records[0][1:]
    with pytest.raises(CryptographySuiteError):
        protector.open(prefix + early_final, context=CONTEXT)


def test_records_cannot_be_spliced_between_envelopes() -> None:
    protector, _, _ = _protector(chunk_size=4)
    first = protector.seal(b"aaaabbbb", context=CONTEXT).data
    second = protector.seal(b"ccccdddd", context=CONTEXT).data
    prefix_one, records_one = _split_records(protector, first)
    _, records_two = _split_records(protector, second)
    with pytest.raises(AuthenticationError):
        protector.open(prefix_one + records_one[0] + records_two[1], context=CONTEXT)


def test_key_commitment_rejects_a_recipient_with_a_different_data_key() -> None:
    from cryptography_suite.envelope import codec

    protector, _, _ = _protector()
    envelope = protector.seal(SECRET, context=CONTEXT).data
    donor = protector.seal(SECRET, context=CONTEXT).data
    source = codec.ByteSource(envelope)
    prefix = codec.read_prefix(source, protector._limits(1 << 20))
    donor_prefix = codec.read_prefix(
        codec.ByteSource(donor), protector._limits(1 << 20)
    )
    # Keep envelope one's header and records but substitute donor's wrapped
    # DEK (which is bound to donor's header, so re-bind is impossible) and
    # also try the attacker-favourable case where the binding matches.
    forged_section = codec.encode_recipients_section(
        donor_prefix.recipients, prefix.recipients_mac
    )
    forged = codec.assemble_prefix(prefix.protected_bytes, forged_section)
    with pytest.raises((AuthenticationError, ProviderError)):
        protector.open(forged + envelope[prefix.prefix_length :], context=CONTEXT)


def test_header_binding_is_enforced_by_the_provider() -> None:
    protector, provider, _ = _protector()
    protector.seal(SECRET, context=CONTEXT)
    assert provider.bindings and provider.bindings[0][:4] == b"\x89CSE"


# -------------------------------------------------------------------- rewrap


def test_rewrap_preserves_ciphertext_and_is_idempotent() -> None:
    protector, provider, _ = _protector()
    envelope = protector.seal(SECRET * 3, context=CONTEXT)
    original_prefix, original_records = _split_records(protector, envelope.data)
    new_key = provider.add_key("orders", "2")

    rewrapped = protector.rewrap(envelope, destination_key=new_key)
    _, records = _split_records(protector, rewrapped.data)
    assert records == original_records
    assert protector.inspect(rewrapped).recipients == (new_key,)
    assert protector.open(rewrapped, context=CONTEXT) == SECRET * 3
    assert protector.rewrap(rewrapped, destination_key=new_key) == rewrapped
    del original_prefix


def test_rewrap_detects_recipient_manifest_tampering() -> None:
    from cryptography_suite.envelope import codec

    protector, provider, _ = _protector()
    envelope = protector.seal(SECRET, context=CONTEXT).data
    prefix = codec.read_prefix(codec.ByteSource(envelope), protector._limits(1 << 20))
    tampered_mac = bytes(32)
    section = codec.encode_recipients_section(prefix.recipients, tampered_mac)
    forged = codec.assemble_prefix(prefix.protected_bytes, section)
    forged += envelope[prefix.prefix_length :]
    with pytest.raises(AuthenticationError):
        protector.rewrap(forged, destination_key=provider.add_key("orders", "2"))
    with pytest.raises(AuthenticationError):
        protector.open(forged, context=CONTEXT)


def test_rewrap_to_another_provider_is_refused() -> None:
    protector, _, _ = _protector()
    envelope = protector.seal(SECRET, context=CONTEXT)
    with pytest.raises(ProviderError) as captured:
        protector.rewrap(envelope, destination_key=KeyRef("other.provider", "k", "1"))
    assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED


# ------------------------------------------------------------------- policy


def test_policy_limits_and_requirements_fail_before_provider_calls() -> None:
    provider = FakeKeyProvider()
    provider.add_key("orders")
    key = KeyRef(provider.provider_id, "orders")
    strict = Policy(
        required_context_keys=frozenset({"tenant", "region"}),
        max_plaintext_bytes=8,
        max_context_bytes=64,
    )
    protector = Protector(provider=provider, policy=strict, primary_key=key)
    with pytest.raises(EnvelopeError) as too_big:
        protector.seal(b"x" * 9, context=CONTEXT)
    assert too_big.value.code is ErrorCode.LIMIT_EXCEEDED
    with pytest.raises(PolicyError) as missing:
        protector.seal(b"x", context=CONTEXT)
    assert missing.value.code is ErrorCode.POLICY_DENIED
    huge = EncryptionContext({"tenant": "t" * 100, "region": "eu"})
    with pytest.raises(EnvelopeError):
        protector.seal(b"x", context=huge)
    assert provider.calls == []


def test_construction_enforces_provider_allowlist_and_mandatory_audit() -> None:
    provider = FakeKeyProvider()
    key = provider.add_key("orders")
    with pytest.raises(PolicyError) as denied:
        Protector(
            provider=provider,
            policy=Policy(allowed_provider_ids=frozenset({"kms.example"})),
            primary_key=key,
        )
    assert denied.value.code is ErrorCode.POLICY_DENIED
    with pytest.raises(PolicyError):
        Protector(
            provider=provider,
            policy=Policy.enterprise(approved_providers=[provider.provider_id]),
            primary_key=key,
        )
    with pytest.raises(ValueError):
        Protector(
            provider=provider,
            policy=Policy(),
            primary_key=KeyRef("other.provider", "orders"),
        )
    with pytest.raises(TypeError):
        Protector(provider=object(), policy=Policy(), primary_key=key)  # type: ignore[arg-type]


def test_opener_policy_bounds_attacker_controlled_chunk_size() -> None:
    sealer, provider, _ = _protector(chunk_size=1024)
    envelope = sealer.seal(b"x" * 2000, context=CONTEXT)
    opener = Protector(
        provider=provider,
        policy=Policy(chunk_size=64, max_chunk_size=512),
        primary_key=KeyRef(provider.provider_id, "orders"),
    )
    with pytest.raises(EnvelopeError) as captured:
        opener.open(envelope, context=CONTEXT)
    assert captured.value.code is ErrorCode.LIMIT_EXCEEDED


# ------------------------------------------------------------------ providers


def test_transient_provider_errors_are_retried_within_budget() -> None:
    protector, provider, _ = _protector(provider_max_attempts=3)
    provider.inject(
        "wrap_data_key",
        ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True),
        ProviderError(ErrorCode.PROVIDER_RATE_LIMITED, retryable=True),
    )
    envelope = protector.seal(SECRET, context=CONTEXT)
    assert provider.calls.count("wrap_data_key") == 3
    provider.inject(
        "unwrap_data_key",
        *[ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, retryable=True)] * 3,
    )
    with pytest.raises(ProviderError) as exhausted:
        protector.open(envelope, context=CONTEXT)
    assert exhausted.value.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_permanent_and_untyped_provider_errors_are_not_retried_or_leaked() -> None:
    protector, provider, _ = _protector(provider_max_attempts=3)
    provider.inject("describe_key", ProviderError(ErrorCode.PROVIDER_AUTH_FAILED))
    with pytest.raises(ProviderError) as permanent:
        protector.seal(SECRET, context=CONTEXT)
    assert permanent.value.code is ErrorCode.PROVIDER_AUTH_FAILED
    assert provider.calls.count("describe_key") == 1
    provider.inject("wrap_data_key", RuntimeError("https://kms/?token=leaked-token"))
    with pytest.raises(ProviderError) as untyped:
        protector.seal(SECRET, context=CONTEXT)
    assert "leaked-token" not in f"{untyped.value!s}{untyped.value!r}"
    assert untyped.value.__cause__ is None


def test_key_state_capability_and_version_are_checked() -> None:
    provider = FakeKeyProvider()
    provider.add_key("orders", state=ProviderKeyState.DISABLED)
    provider.add_key("wrapless", capabilities=frozenset({KeyCapability.UNWRAP}))
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(provider.provider_id, "orders"),
    )
    with pytest.raises(PolicyError) as disabled:
        protector.seal(SECRET, context=CONTEXT)
    assert disabled.value.code is ErrorCode.KEY_STATE_DENIED
    wrapless = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(provider.provider_id, "wrapless"),
    )
    with pytest.raises(ProviderError) as capability:
        wrapless.seal(SECRET, context=CONTEXT)
    assert capability.value.code is ErrorCode.CAPABILITY_UNSUPPORTED
    pinned = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(provider.provider_id, "orders", "9"),
    )
    with pytest.raises(ProviderError):
        pinned.seal(SECRET, context=CONTEXT)


def test_provider_returning_bad_key_material_cannot_open() -> None:
    protector, provider, _ = _protector()
    envelope = protector.seal(SECRET, context=CONTEXT)

    class ShortSecret:
        def __len__(self) -> int:
            return 16

        def readonly_view(self) -> memoryview:
            return memoryview(bytes(16))

        def close(self) -> None:
            pass

    provider.unwrap_data_key = lambda *args, **kwargs: ShortSecret()  # type: ignore[method-assign]
    with pytest.raises(AuthenticationError):
        protector.open(envelope, context=CONTEXT)
    provider.unwrap_data_key = lambda *args, **kwargs: b"\x00" * 32  # type: ignore[method-assign,assignment]
    with pytest.raises(ProviderError):
        protector.open(envelope, context=CONTEXT)


def test_data_key_handed_to_provider_is_released_after_wrap() -> None:
    protector, provider, _ = _protector()
    protector.seal(SECRET, context=CONTEXT)
    secret = provider.secrets_seen[0]
    with pytest.raises(ValueError):
        secret.readonly_view()


# ---------------------------------------------------------------------- audit


def test_audit_events_are_complete_and_secret_free() -> None:
    audit = ListAuditSink()
    protector, _, _ = _protector(audit=audit)
    envelope = protector.seal(SECRET, context=CONTEXT)
    protector.open(envelope, context=CONTEXT)
    with pytest.raises(ContextMismatchError):
        protector.open(envelope, context=OTHER_CONTEXT)
    events = [event for event in audit.events if isinstance(event, AuditEvent)]
    assert [event.event_type for event in events] == [
        "seal.started",
        "seal.succeeded",
        "open.started",
        "open.succeeded",
        "open.started",
        "open.failed",
    ]
    assert events[-1].error_code is ErrorCode.CONTEXT_MISMATCH
    assert events[1].key_identifier_hash is not None
    assert events[1].envelope_identifier_hash is not None
    rendered = repr(events)
    # Whole values only: a four-digit fragment such as "4111" can occur by
    # chance in the random hexadecimal identifiers the events carry.
    for secret in (
        "4111-1111-1111-1111",
        "078-05-1120",
        "acme-corp",
        "invoice-archive",
        "orders",
    ):
        assert secret not in rendered


def test_mandatory_audit_failure_blocks_and_optional_failure_does_not() -> None:
    audit = ListAuditSink()
    provider = FakeKeyProvider()
    key = provider.add_key("orders")
    mandatory = Protector(
        provider=provider,
        policy=Policy(audit_required=True),
        primary_key=key,
        audit_sink=audit,
    )
    audit.fail = True
    with pytest.raises(OperationalError) as blocked:
        mandatory.seal(SECRET, context=CONTEXT)
    assert blocked.value.code is ErrorCode.IO_FAILED
    assert "secret-token-123" not in repr(blocked.value)
    assert provider.calls == []
    optional = Protector(
        provider=provider, policy=Policy(), primary_key=key, audit_sink=audit
    )
    assert (
        optional.open(optional.seal(SECRET, context=CONTEXT), context=CONTEXT) == SECRET
    )


# -------------------------------------------------------------------- streams


@pytest.mark.parametrize("size", [0, 1, 16, 17, 100, 1000])
@pytest.mark.parametrize("write_size", [1, 7, 1 << 20])
def test_stream_round_trip(size: int, write_size: int) -> None:
    protector, _, _ = _protector()
    plaintext = bytes(index % 251 for index in range(size))
    sealed = MemorySink(max_write_size=write_size)
    metadata = protector.seal_stream(io.BytesIO(plaintext), sealed, context=CONTEXT)
    assert sealed.committed is not None
    assert metadata.profile == "streaming"
    assert metadata.plaintext_size == size
    assert metadata.ciphertext_size == len(sealed.committed)
    opened = MemorySink(max_write_size=write_size)
    result = protector.open_stream(
        io.BytesIO(sealed.committed), opened, context=CONTEXT
    )
    assert opened.committed == plaintext
    assert result.authentication_status is AuthenticationStatus.VERIFIED
    assert protector.open(sealed.committed, context=CONTEXT) == plaintext


def test_one_shot_envelopes_open_as_streams() -> None:
    protector, _, _ = _protector()
    envelope = protector.seal(SECRET, context=CONTEXT)
    sink = MemorySink()
    protector.open_stream(io.BytesIO(envelope.data), sink, context=CONTEXT)
    assert sink.committed == SECRET


def test_stream_open_failure_aborts_and_commits_nothing() -> None:
    protector, _, _ = _protector()
    sealed = MemorySink()
    protector.seal_stream(io.BytesIO(SECRET * 4), sealed, context=CONTEXT)
    assert sealed.committed is not None
    tampered = bytearray(sealed.committed)
    tampered[-3] ^= 0x80
    sink = MemorySink()
    with pytest.raises(AuthenticationError):
        protector.open_stream(io.BytesIO(bytes(tampered)), sink, context=CONTEXT)
    assert sink.aborted and sink.committed is None
    truncated = MemorySink()
    with pytest.raises(EnvelopeError):
        protector.open_stream(
            io.BytesIO(sealed.committed[:-10]), truncated, context=CONTEXT
        )
    assert truncated.aborted and truncated.committed is None


@pytest.mark.parametrize("cancel_after", [0, 1, 3])
def test_cancellation_aborts_streams(cancel_after: int) -> None:
    protector, provider, _ = _protector()
    calls = {"count": 0}

    def cancel() -> bool:
        calls["count"] += 1
        return calls["count"] > cancel_after

    sink = MemorySink()
    with pytest.raises(OperationalError) as captured:
        protector.seal_stream(
            io.BytesIO(b"x" * 100), sink, context=CONTEXT, cancel=cancel
        )
    assert captured.value.code is ErrorCode.CANCELLED
    assert sink.aborted and sink.committed is None
    if cancel_after == 0:
        assert "wrap_data_key" not in provider.calls


def test_stream_limits_and_unsupported_sources() -> None:
    protector, _, _ = _protector(max_stream_bytes=50)
    sink = MemorySink()
    with pytest.raises(EnvelopeError) as captured:
        protector.seal_stream(io.BytesIO(b"x" * 51), sink, context=CONTEXT)
    assert captured.value.code is ErrorCode.LIMIT_EXCEEDED
    assert sink.aborted

    class NonBlocking:
        def read(self, size: int = -1) -> None:
            return None

    with pytest.raises(OperationalError):
        protector.seal_stream(NonBlocking(), MemorySink(), context=CONTEXT)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.seal_stream(io.BytesIO(b""), object(), context=CONTEXT)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.seal_stream(b"not a stream", MemorySink(), context=CONTEXT)  # type: ignore[arg-type]


def test_open_stream_into_atomic_file_sink_publishes_only_authenticated_output(
    tmp_path: Path,
) -> None:
    from cryptography_suite.streaming.atomic import AtomicFileSink

    protector, _, _ = _protector(chunk_size=64)
    plaintext = b"confidential ledger row\n" * 200
    sealed = MemorySink()
    protector.seal_stream(io.BytesIO(plaintext), sealed, context=CONTEXT)
    assert sealed.committed is not None

    with AtomicFileSink(
        output_root=tmp_path.absolute(), relative_destination="ledger.csv"
    ) as sink:
        protector.open_stream(io.BytesIO(sealed.committed), sink, context=CONTEXT)
    assert (tmp_path / "ledger.csv").read_bytes() == plaintext

    tampered = bytearray(sealed.committed)
    tampered[-1] ^= 1
    with pytest.raises(AuthenticationError):
        with AtomicFileSink(
            output_root=tmp_path.absolute(), relative_destination="tampered.csv"
        ) as sink:
            protector.open_stream(io.BytesIO(bytes(tampered)), sink, context=CONTEXT)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["ledger.csv"]


# -------------------------------------------------------------- robustness


@settings(
    max_examples=property_examples(150),
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(data=st.data())
def test_random_mutations_only_raise_typed_errors(data: st.DataObject) -> None:
    protector, _, _ = _protector(chunk_size=8)
    plaintext = data.draw(st.binary(max_size=64))
    envelope = bytearray(protector.seal(plaintext, context=CONTEXT).data)
    for _ in range(data.draw(st.integers(1, 4))):
        operation = data.draw(st.sampled_from(["flip", "insert", "delete"]))
        position = data.draw(st.integers(0, max(0, len(envelope) - 1)))
        if operation == "flip" and envelope:
            envelope[position] ^= data.draw(st.integers(1, 255))
        elif operation == "insert":
            envelope.insert(position, data.draw(st.integers(0, 255)))
        elif envelope:
            del envelope[position]
    try:
        result = protector.open(bytes(envelope), context=CONTEXT)
    except CryptographySuiteError:
        return
    assert result == plaintext
