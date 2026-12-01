"""The incident runbooks, exercised (RFC-0010; RFC-0036 gate 8o).

Each test follows one section of ``docs/guide/runbooks.md`` step by step,
through the public API, with in-memory key services standing in for real
ones, and checks the section's verification. A step that cannot be followed
as written fails here. The AWS-specific step of the first runbook, finding
the envelopes a CloudTrail call opened, is exercised through the real boto3
client in ``tests/provider_packages/test_aws_kms_client.py``. What no drill
here can exercise is listed in ``docs/v4/security/runbook-exercises.md``.
"""

from __future__ import annotations

import io
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from fake_provider import FakeKeyProvider, ListAuditSink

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
    Protector,
    ProviderError,
)
from cryptography_suite.audit.chain import (
    AuditChain,
    AuditChainError,
    AuditCheckpoint,
    verify_audit_chain,
)
from cryptography_suite.audit.events import AuditEvent
from cryptography_suite.cli.main import main as cryptosuite
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    PrivateKey,
    PublicKey,
    generate_private_key,
)
from cryptography_suite.providers.quorum import (
    DEFAULT_PROVIDER_ID,
    QuorumRecipientProvider,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="payments")


def _final_tag(envelope: Envelope) -> bytes:
    # The last record's authentication tag: rewrap copies it unchanged,
    # because the data key and the content stay the same.
    return envelope.data[-16:]


# -- A key-service key may be compromised ------------------------------------


def test_a_compromised_key_service_key_is_retired() -> None:
    kms = HpkeRecipientProvider(provider_id="example.kms")
    kms.add_identity("payments", generate_private_key())
    escrow = HpkeRecipientProvider(provider_id="example.escrow")
    escrow_key = escrow.add_recipient(
        "break-glass", generate_private_key().public_key()
    )
    compromised = KeyRef("example.kms", "payments")
    sealer = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=compromised,
        additional_keys=[escrow_key],
    )
    stored = [sealer.seal(f"payment {n}".encode(), context=CONTEXT) for n in range(3)]
    exposed = 1  # found in containment step 2

    # Recover 1: a new key is primary; the compromised key only opens.
    new_key = kms.add_identity("payments-2027", generate_private_key())
    recovering = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=new_key,
        additional_keys=[escrow_key],
        decryption_keys=[compromised],
    )
    for n, envelope in enumerate(stored):
        assert recovering.open(envelope, context=CONTEXT) == f"payment {n}".encode()

    # Recover 2: rewrap every envelope; the job can be rerun until it finds
    # nothing to move.
    moved = [recovering.rewrap(e, destination_key=new_key) for e in stored]
    assert [recovering.rewrap(e, destination_key=new_key) for e in moved] == moved

    # Recover 3: rewrap kept the data key, which the attacker may hold;
    # re-encryption creates a new one.
    assert _final_tag(moved[exposed]) == _final_tag(stored[exposed])
    plaintext = recovering.open(moved[exposed], context=CONTEXT)
    moved[exposed] = recovering.seal(plaintext, context=CONTEXT)
    assert _final_tag(moved[exposed]) != _final_tag(stored[exposed])

    # Recover 4: the compromised key is no longer trusted.
    recovered = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=new_key,
        additional_keys=[escrow_key],
    )
    # Verify: the new key everywhere, and opening without the old key works.
    for n, envelope in enumerate(moved):
        recipients = recovered.inspect(envelope).recipients
        assert [key.key_id for key in recipients] == ["payments-2027", "break-glass"]
        assert recovered.open(envelope, context=CONTEXT) == f"payment {n}".encode()
    # An envelope the job missed no longer opens: the order of the steps
    # matters.
    with pytest.raises(CryptographySuiteError):
        recovered.open(stored[0], context=CONTEXT)


# -- The escrow key may be compromised ---------------------------------------


def test_a_compromised_escrow_key_is_replaced() -> None:
    kms = HpkeRecipientProvider(provider_id="example.kms")
    primary = kms.add_identity("payments", generate_private_key())
    escrow = HpkeRecipientProvider(provider_id="example.escrow")
    old_identity = generate_private_key()
    old = escrow.add_recipient("break-glass", old_identity.public_key())

    def protector(*escrow_keys: KeyRef) -> Protector:
        return Protector(
            providers=[kms, escrow],
            policy=Policy(),
            primary_key=primary,
            additional_keys=list(escrow_keys),
        )

    stored = protector(old).seal(b"payment 1", context=CONTEXT)

    # 1. A new escrow key pair; its public key becomes every Protector's
    # escrow recipient. A writer that held both during the switch wrote
    # envelopes with both.
    new_identity = generate_private_key()
    new = escrow.add_recipient("break-glass-2028", new_identity.public_key())
    both = protector(old, new).seal(b"payment 2", context=CONTEXT)
    after = protector(new)

    # 2. Rewrap every envelope, naming the recipient to replace (the
    # runbook's code).
    def rewrap(envelope: Envelope) -> Envelope:
        return after.rewrap(
            envelope,
            destination_key=KeyRef(escrow.provider_id, "break-glass-2028"),
            replace=KeyRef(escrow.provider_id, "break-glass"),
        )

    rewrapped = [rewrap(stored), rewrap(both)]
    for envelope in rewrapped:
        recipients = after.inspect(envelope).recipients
        assert [key.key_id for key in recipients] == ["payments", "break-glass-2028"]
        assert recipients[0] == after.inspect(stored).recipients[0]  # kept
    assert [rewrap(envelope) for envelope in rewrapped] == rewrapped  # rerun

    # Verify, on an isolated machine, with only the new escrow key.
    console = HpkeRecipientProvider(provider_id="example.escrow")
    isolated = Protector(
        provider=console,
        policy=Policy(),
        primary_key=console.add_identity("break-glass-2028", new_identity),
    )
    assert isolated.open(rewrapped[0], context=CONTEXT) == b"payment 1"
    assert isolated.open(rewrapped[1], context=CONTEXT) == b"payment 2"
    # The old escrow key opens none of them any more.
    retired = HpkeRecipientProvider(provider_id="example.escrow")
    old_console = Protector(
        provider=retired,
        policy=Policy(),
        primary_key=retired.add_identity("break-glass", old_identity),
    )
    assert old_console.open(stored, context=CONTEXT) == b"payment 1"
    for envelope in rewrapped:
        with pytest.raises(CryptographySuiteError):
            old_console.open(envelope, context=CONTEXT)


# -- A quorum custodian leaves or loses a key --------------------------------


def test_a_departed_custodian_is_replaced_by_a_new_quorum_version() -> None:
    cfo, ciso, counsel, successor = (generate_private_key() for _ in range(4))
    kms = HpkeRecipientProvider(provider_id="example.kms")
    primary = kms.add_identity("minutes", generate_private_key())
    board = QuorumRecipientProvider()
    board.add_quorum(
        "board",
        [cfo.public_key(), ciso.public_key(), counsel.public_key()],
        threshold=2,
    )
    sealer = Protector(
        providers=[kms, board],
        policy=Policy(),
        primary_key=primary,
        additional_keys=[KeyRef(DEFAULT_PROVIDER_ID, "board")],
    )
    envelope = sealer.seal(b"board minutes", context=CONTEXT)

    # The CISO leaves. 1. A new version under the same name, with a
    # successor; 2. rewrap to it.
    custodians = [cfo.public_key(), counsel.public_key(), successor.public_key()]
    new_version = board.add_quorum("board", custodians, threshold=2)
    moved = sealer.rewrap(envelope, destination_key=new_version)
    before, after = sealer.inspect(envelope), sealer.inspect(moved)
    assert after.recipients[0] == before.recipients[0]  # every other recipient kept
    assert after.recipients[1].version == new_version.version
    assert before.recipients[1].version != new_version.version

    def quorum(members: list[PublicKey], *present: PrivateKey) -> Protector:
        together = QuorumRecipientProvider()
        key = together.add_quorum("board", members, threshold=2)
        for identity in present:
            together.add_custodian_identity(identity)
        return Protector(provider=together, policy=Policy(), primary_key=key)

    # The new custodians open the moved envelope, the successor included.
    assert quorum(custodians, cfo, successor).open(moved, context=CONTEXT) == (
        b"board minutes"
    )
    # The old custodian set, the departed CISO included, opened the original
    # but not the moved envelope.
    old_set = [cfo.public_key(), ciso.public_key(), counsel.public_key()]
    assert (
        quorum(old_set, cfo, ciso).open(envelope, context=CONTEXT) == b"board minutes"
    )
    with pytest.raises(CryptographySuiteError):
        quorum(old_set, cfo, ciso).open(moved, context=CONTEXT)


# -- The key service is unavailable ------------------------------------------


class _Region(FakeKeyProvider):
    """A key service in one region, which can go down."""

    down = False

    def _maybe_fail(self, operation: str) -> None:
        super()._maybe_fail(operation)
        if self.down:
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, retryable=True)


def test_an_outage_fails_sealing_closed_and_opening_over() -> None:
    region_a, region_b = _Region("test.region-a"), _Region("test.region-b")
    escrow = FakeKeyProvider("test.escrow")
    a_key, b_key = region_a.add_key("orders"), region_b.add_key("orders")
    escrow_key = escrow.add_key("escrow")
    providers = [region_a, region_b, escrow]
    policy = Policy(provider_max_attempts=1)
    usual = Protector(
        providers=providers,
        policy=policy,
        primary_key=a_key,
        additional_keys=[b_key, escrow_key],
    )
    stored = usual.seal(b"order 1", context=CONTEXT)
    region_a.down = True

    # Opening falls back by itself to the second region.
    assert usual.open(stored, context=CONTEXT) == b"order 1"
    # A reader that holds only the primary key waits for the service.
    primary_only = Protector(provider=region_a, policy=policy, primary_key=a_key)
    with pytest.raises(ProviderError) as waiting:
        primary_only.open(stored, context=CONTEXT)
    assert waiting.value.code is ErrorCode.PROVIDER_UNAVAILABLE

    # Sealing fails closed: no envelope without every recipient.
    with pytest.raises(ProviderError) as closed:
        usual.seal(b"order 2", context=CONTEXT)
    assert closed.value.code is ErrorCode.PROVIDER_UNAVAILABLE

    # Writers switch to the prepared configuration in the healthy region.
    prepared = Protector(
        providers=providers,
        policy=policy,
        primary_key=b_key,
        additional_keys=[escrow_key],
    )
    during = prepared.seal(b"order 2", context=CONTEXT)
    assert usual.open(during, context=CONTEXT) == b"order 2"

    # The service recovers. A rewrap to the primary key replaces the
    # healthy region's recipient; it cannot add one, so only re-encryption
    # restores both regions.
    region_a.down = False
    rewrapped = usual.rewrap(during, destination_key=a_key)
    assert usual.inspect(rewrapped).recipients == (a_key, escrow_key)
    resealed = usual.seal(usual.open(during, context=CONTEXT), context=CONTEXT)
    assert usual.inspect(resealed).recipients == (a_key, b_key, escrow_key)


# -- Authentication failures rise --------------------------------------------


def test_authentication_failures_are_permanent_and_their_causes_separable() -> None:
    kms = HpkeRecipientProvider(provider_id="example.kms")
    audit = ListAuditSink()
    protector = Protector(
        provider=kms,
        policy=Policy(),
        primary_key=kms.add_identity("payments", generate_private_key()),
        audit_sink=audit,
    )
    envelope = protector.seal(b"invoice 7", context=CONTEXT)
    other_context = EncryptionContext({"tenant": "globex"}, purpose="payments")
    changed = Envelope(envelope.data[:-1] + bytes([envelope.data[-1] ^ 1]))

    # 1. Permanent for the same input: not retryable, and the same again.
    # 2. The codes separate the causes; the messages do not.
    failures = []
    for _ in range(2):
        with pytest.raises(ContextMismatchError) as mismatch:
            protector.open(envelope, context=other_context)
        with pytest.raises(AuthenticationError) as failed:
            protector.open(changed, context=CONTEXT)
        failures.append((mismatch.value, failed.value))
    for mismatch_error, failed_error in failures:
        assert mismatch_error.code is ErrorCode.CONTEXT_MISMATCH
        assert failed_error.code is ErrorCode.AUTHENTICATION_FAILED
        assert not mismatch_error.retryable and not failed_error.retryable
        assert str(mismatch_error) == str(failed_error)

    # 3. Storage and transport damage often fails before authentication,
    # with codes of its own.
    damaged = {
        ErrorCode.FORMAT_INVALID: envelope.data[: len(envelope.data) // 2],
        ErrorCode.TRAILING_DATA: envelope.data + b"\r\n",
    }
    for code, data in damaged.items():
        with pytest.raises(EnvelopeError) as damage:
            protector.open(data, context=CONTEXT)
        assert damage.value.code is code

    # 4. inspect reads failing envelopes without keys; recipients naming
    # keys you do not use point to envelopes that are not yours.
    assert (
        protector.inspect(changed).recipients == protector.inspect(envelope).recipients
    )
    stranger = HpkeRecipientProvider(provider_id="example.stranger")
    foreign = Protector(
        provider=stranger,
        policy=Policy(),
        primary_key=stranger.add_identity("theirs", generate_private_key()),
    ).seal(b"not ours", context=CONTEXT)
    assert [key.provider_id for key in protector.inspect(foreign).recipients] == [
        "example.stranger"
    ]
    with pytest.raises(ProviderError) as unknown:
        protector.open(foreign, context=CONTEXT)
    assert unknown.value.code is ErrorCode.KEY_NOT_FOUND

    # 5. The audit trail records every failure with its code.
    codes = [
        event.error_code
        for event in audit.events
        if isinstance(event, AuditEvent) and event.error_code is not None
    ]
    assert codes.count(ErrorCode.CONTEXT_MISMATCH) == 2
    assert codes.count(ErrorCode.AUTHENTICATION_FAILED) >= 2


# -- The audit trail fails verification --------------------------------------


class _Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write_record(self, line: str) -> None:
        self.lines.append(line)


def _trail(
    signing_key: ed25519.Ed25519PrivateKey, chain_id: str, operations: int
) -> tuple[list[str], list[AuditCheckpoint]]:
    """A trail of ``operations`` seal-and-open pairs, with a checkpoint after each."""
    writer = _Lines()
    chain = AuditChain(writer, signing_key, chain_id=chain_id)
    kms = HpkeRecipientProvider(provider_id="example.kms")
    protector = Protector(
        provider=kms,
        policy=Policy(),
        primary_key=kms.add_identity("payments", generate_private_key()),
        audit_sink=chain,
    )
    checkpoints = []
    for n in range(operations):
        protector.open(protector.seal(b"%d" % n, context=CONTEXT), context=CONTEXT)
        checkpoints.append(chain.checkpoint())
    return writer.lines, checkpoints


def _edited(line: str) -> str:
    """The record with its event's outcome changed, and nothing else."""
    record = json.loads(line)
    record["event"]["outcome"] += "-edited"
    return json.dumps(record, separators=(",", ":"), sort_keys=True)


def _failure(
    lines: list[str],
    key: ed25519.Ed25519PublicKey,
    expected_end: AuditCheckpoint | None = None,
) -> str:
    with pytest.raises(AuditChainError) as error:
        verify_audit_chain(
            lines, key, chain_id="prod.payments", expected_end=expected_end
        )
    return f"{error.value.reason.value} {error.value.line}"


def test_each_audit_failure_is_named_and_the_intact_part_found() -> None:
    signing_key = ed25519.Ed25519PrivateKey.generate()
    public_key = signing_key.public_key()
    lines, checkpoints = _trail(signing_key, "prod.payments", 4)
    assert len(lines) == checkpoints[-1].sequence
    end = checkpoints[-1]
    assert verify_audit_chain(lines, public_key, chain_id="prod.payments") == end
    # The same writer and key, forked: a second history of the same chain.
    forked, _ = _trail(signing_key, "prod.payments", 4)
    other_chain, _ = _trail(signing_key, "prod.refunds", 1)
    other_key, _ = _trail(ed25519.Ed25519PrivateKey.generate(), "prod.payments", 1)
    edited_line = _edited(lines[2])

    # Every reason of the runbook's table, from the damage it names.
    assert _failure(["{not a record"], public_key) == "malformed 1"
    assert _failure(other_chain, public_key) == "wrong_chain 1"
    assert _failure(lines[:1] + lines[2:], public_key) == "sequence_gap 2"
    assert _failure(lines[:1] + forked[1:], public_key) == "broken_link 2"
    assert _failure(lines[:2] + [edited_line] + lines[3:], public_key) == (
        "hash_mismatch 3"
    )
    assert _failure(other_key, public_key) == "signature_invalid 1"
    assert _failure(lines[:-1], public_key, expected_end=end) == (
        f"checkpoint_mismatch {len(lines) - 1}"
    )

    # 2. A record after the first published checkpoint was edited. Verify
    # up to the last checkpoint that still matches: everything up to it is
    # intact.
    first, second = checkpoints[0], checkpoints[1]
    damaged = list(lines)
    damaged[first.sequence] = _edited(damaged[first.sequence])
    assert _failure(damaged, public_key, expected_end=end) == (
        f"hash_mismatch {first.sequence + 1}"
    )
    assert _failure(
        damaged[: second.sequence], public_key, expected_end=second
    ).startswith("hash_mismatch")
    assert (
        verify_audit_chain(
            damaged[: first.sequence],
            public_key,
            chain_id="prod.payments",
            expected_end=first,
        )
        == first
    )

    # 3. Re-signed records verify one by one but end at no published
    # checkpoint: the signing key itself is compromised.
    assert verify_audit_chain(forked, public_key, chain_id="prod.payments")
    assert _failure(forked, public_key, expected_end=end).startswith(
        "checkpoint_mismatch"
    )


# -- A vulnerability affects your version ------------------------------------


def test_a_vulnerability_is_acted_on_by_version_suite_and_provider() -> None:
    # 2. Upgrade, and run cryptosuite doctor on the new build.
    out = io.StringIO()
    assert cryptosuite(["--output", "json", "doctor"], stdout=out) == 0
    report = json.loads(out.getvalue())
    assert report["result"]["envelope_format"]["version"] == "4.0"

    # 3. Find the envelopes an advisory names, by format version, suite, or
    # provider, and rewrap them.
    kms = HpkeRecipientProvider(provider_id="example.kms")
    current = kms.add_identity("payments", generate_private_key())
    affected_service = FakeKeyProvider("test.affected")
    affected_key = affected_service.add_key("payments")
    protector = Protector(
        providers=[kms, affected_service],
        policy=Policy(),
        primary_key=current,
        decryption_keys=[affected_key],
    )
    old_writer = Protector(
        provider=affected_service, policy=Policy(), primary_key=affected_key
    )
    stored = [
        protector.seal(b"fine", context=CONTEXT),
        old_writer.seal(b"affected", context=CONTEXT),
    ]

    def is_affected(envelope: Envelope) -> bool:
        metadata = protector.inspect(envelope)
        return (
            (metadata.major_version, metadata.minor_version) == (4, 0)
            and metadata.algorithm_suite == "CS4-AES256GCM-HKDF-SHA512-COMMIT"
            and any(key.provider_id == "test.affected" for key in metadata.recipients)
        )

    assert [is_affected(envelope) for envelope in stored] == [False, True]
    fixed = protector.rewrap(stored[1], destination_key=current)
    assert not is_affected(fixed)
    assert protector.open(fixed, context=CONTEXT) == b"affected"
