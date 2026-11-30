"""RFC-0032: ``rewrap(replace=...)`` names the recipient to replace.

Without it, a rewrap to a key with a new name replaces the recipient that
unwrapped, which is normally the primary key: moving an escrow recipient to
an escrow key with a new name used to drop the primary recipient and keep
the old escrow one.
"""

from __future__ import annotations

import io

import pytest
from fake_provider import WRAPPING_ALGORITHM, FakeKeyProvider

from cryptography_suite import (
    EncryptionContext,
    Envelope,
    ErrorCode,
    KeyRef,
    Policy,
    PolicyError,
    Protector,
    ProviderError,
)
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)
from cryptography_suite.streaming import TransactionalSink

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="rewrap-replace")
ESCROW = "com.example.escrow"


class _Sink:
    max_write_size = 1 << 20

    def __init__(self) -> None:
        self.data = b""
        self._parts: list[bytes] = []

    def write(self, chunk: bytes) -> None:
        self._parts.append(chunk)

    def commit(self) -> None:
        self.data = b"".join(self._parts)

    def abort(self) -> None:
        self._parts.clear()


def _setup() -> tuple[Protector, FakeKeyProvider, HpkeRecipientProvider, Envelope]:
    kms = FakeKeyProvider("com.example.kms")
    kms.add_key("payments")
    escrow = HpkeRecipientProvider(provider_id=ESCROW)
    escrow.add_recipient("break-glass", generate_private_key().public_key())
    protector = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=KeyRef(kms.provider_id, "payments"),
        additional_keys=[KeyRef(ESCROW, "break-glass")],
    )
    return protector, kms, escrow, protector.seal(b"wire", context=CONTEXT)


def _names(protector: Protector, envelope: Envelope) -> list[str]:
    return [key.key_id for key in protector.inspect(envelope).recipients]


def test_without_replace_a_new_name_replaces_the_primary() -> None:
    """The documented default, kept for compatibility (spec section 8.4)."""
    protector, _, escrow, envelope = _setup()
    new = escrow.add_recipient("break-glass-2027", generate_private_key().public_key())
    assert _names(protector, protector.rewrap(envelope, destination_key=new)) == [
        "break-glass-2027",
        "break-glass",
    ]


def test_replace_moves_exactly_the_named_recipient() -> None:
    protector, _, escrow, envelope = _setup()
    identity = generate_private_key()
    new = escrow.add_recipient("break-glass-2027", identity.public_key())
    rotated = protector.rewrap(
        envelope, destination_key=new, replace=KeyRef(ESCROW, "break-glass")
    )
    assert _names(protector, rotated) == ["payments", "break-glass-2027"]
    assert protector.open(rotated, context=CONTEXT) == b"wire"
    # The new escrow identity alone opens it.
    console = HpkeRecipientProvider(provider_id=ESCROW)
    key = console.add_identity("break-glass-2027", identity)
    recovery = Protector(provider=console, policy=Policy(), primary_key=key)
    assert recovery.open(rotated, context=CONTEXT) == b"wire"
    # The one record (a 5-byte header, 4 bytes of data, a 16-byte tag) is
    # copied unchanged.
    assert rotated.data[-25:] == envelope.data[-25:]


def test_a_rewrap_job_can_be_rerun() -> None:
    protector, _, escrow, envelope = _setup()
    new = escrow.add_recipient("break-glass-2027", generate_private_key().public_key())
    replace = KeyRef(ESCROW, "break-glass")
    once = protector.rewrap(envelope, destination_key=new, replace=replace)
    twice = protector.rewrap(once, destination_key=new, replace=replace)
    assert twice.data == once.data


def test_a_recipient_that_is_not_there_is_refused_before_any_key_is_used() -> None:
    protector, kms, escrow, envelope = _setup()
    new = escrow.add_recipient("break-glass-2027", generate_private_key().public_key())
    kms.calls.clear()
    for absent in (
        KeyRef(ESCROW, "no-such-key"),
        KeyRef("com.example.other", "break-glass"),
        KeyRef(ESCROW, "break-glass", "x25519-" + "0" * 64),
    ):
        with pytest.raises(ProviderError) as raised:
            protector.rewrap(envelope, destination_key=new, replace=absent)
        assert raised.value.code is ErrorCode.KEY_NOT_FOUND
    assert "unwrap" not in kms.calls


def test_a_named_version_must_match() -> None:
    protector, _, escrow, envelope = _setup()
    version = protector.inspect(envelope).recipients[1].version
    new = escrow.add_recipient("break-glass-2027", generate_private_key().public_key())
    rotated = protector.rewrap(
        envelope, destination_key=new, replace=KeyRef(ESCROW, "break-glass", version)
    )
    assert _names(protector, rotated) == ["payments", "break-glass-2027"]


def test_two_versions_of_one_key_are_refused() -> None:
    """Replacing the escrow with a new version of the primary's key would
    leave two versions of one logical key in the envelope."""
    protector, kms, _, envelope = _setup()
    newer = kms.add_key("payments", "2")
    kms.calls.clear()
    with pytest.raises(PolicyError) as raised:
        protector.rewrap(
            envelope, destination_key=newer, replace=KeyRef(ESCROW, "break-glass")
        )
    assert raised.value.code is ErrorCode.POLICY_DENIED
    assert "unwrap" not in kms.calls


def test_a_recipient_already_superseded_is_removed() -> None:
    """With the destination already present, the named recipient is dropped
    and nothing is wrapped again: for example a compromised escrow key, once
    every envelope also holds its successor."""
    protector, kms, escrow, envelope = _setup()
    successor = escrow.add_recipient(
        "break-glass-2027", generate_private_key().public_key()
    )
    both = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=KeyRef(kms.provider_id, "payments"),
        additional_keys=[KeyRef(ESCROW, "break-glass"), successor],
    ).seal(b"wire", context=CONTEXT)
    kms.calls.clear()
    trimmed = protector.rewrap(
        both, destination_key=successor, replace=KeyRef(ESCROW, "break-glass")
    )
    assert _names(protector, trimmed) == ["payments", "break-glass-2027"]
    assert "wrap" not in kms.calls
    assert protector.open(trimmed, context=CONTEXT) == b"wire"


def test_a_superseded_recipient_is_removed_only_under_an_approved_algorithm() -> None:
    protector, kms, escrow, _ = _setup()
    successor = escrow.add_recipient(
        "break-glass-2027", generate_private_key().public_key()
    )
    both = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=KeyRef(kms.provider_id, "payments"),
        additional_keys=[KeyRef(ESCROW, "break-glass"), successor],
    ).seal(b"wire", context=CONTEXT)
    strict = Protector(
        providers=[kms, escrow],
        policy=Policy(approved_wrapping_algorithms=frozenset({WRAPPING_ALGORITHM})),
        primary_key=KeyRef(kms.provider_id, "payments"),
    )
    with pytest.raises(PolicyError) as raised:
        strict.rewrap(
            both, destination_key=successor, replace=KeyRef(ESCROW, "break-glass")
        )
    assert raised.value.code is ErrorCode.POLICY_DENIED


def test_rewrap_stream_takes_the_same_replace() -> None:
    protector, _, escrow, envelope = _setup()
    new = escrow.add_recipient("break-glass-2027", generate_private_key().public_key())
    replace = KeyRef(ESCROW, "break-glass")
    sink = _Sink()
    assert isinstance(sink, TransactionalSink)
    protector.rewrap_stream(
        io.BytesIO(envelope.data), sink, destination_key=new, replace=replace
    )
    assert _names(protector, Envelope(sink.data)) == ["payments", "break-glass-2027"]
    assert protector.open(Envelope(sink.data), context=CONTEXT) == b"wire"


def test_replace_must_be_a_key_reference() -> None:
    protector, _, escrow, envelope = _setup()
    new = escrow.add_recipient("break-glass-2027", generate_private_key().public_key())
    with pytest.raises(TypeError):
        protector.rewrap(envelope, destination_key=new, replace="break-glass")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        protector.rewrap_stream(
            io.BytesIO(envelope.data),
            _Sink(),
            destination_key=new,
            replace="break-glass",  # type: ignore[arg-type]
        )


def test_rewrap_checks_recipients_before_walking_records() -> None:
    """RFC-0035 CORE-3: an untrusted envelope costs no record work, and a
    trusted one with damaged records is still refused."""
    from fake_provider import FakeKeyProvider as _Fake

    from cryptography_suite import (
        EncryptionContext as _Context,
    )
    from cryptography_suite import (
        EnvelopeError as _EnvelopeError,
    )
    from cryptography_suite import (
        ErrorCode as _Code,
    )
    from cryptography_suite import (
        KeyRef as _KeyRef,
    )
    from cryptography_suite import (
        Policy as _Policy,
    )
    from cryptography_suite import (
        Protector as _Protector,
    )
    from cryptography_suite import (
        ProviderError as _ProviderError,
    )

    context = _Context({"tenant": "acme"}, purpose="rewrap")
    provider = _Fake("test.kms")
    trusted = provider.add_key("trusted")
    stranger = provider.add_key("stranger")
    target = provider.add_key("target")
    tiny = _Policy(chunk_size=1, max_chunk_size=1024)
    reader = _Protector(provider=provider, policy=tiny, primary_key=trusted)
    foreign = _Protector(provider=provider, policy=tiny, primary_key=stranger).seal(
        b"x" * 2000, context=context
    )
    with pytest.raises(_ProviderError) as untrusted:
        reader.rewrap(foreign, destination_key=_KeyRef(target.provider_id, "target"))
    assert untrusted.value.code is _Code.KEY_NOT_FOUND
    assert provider.calls.count("unwrap_data_key") == 0
    damaged = reader.seal(b"y" * 50, context=context).data[:-1]
    with pytest.raises(_EnvelopeError):
        reader.rewrap(damaged, destination_key=_KeyRef(target.provider_id, "target"))
