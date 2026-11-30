"""Post-quantum hybrid audit trails (RFC-0020): Ed25519 and ML-DSA-65 together."""

from __future__ import annotations

import base64
import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from fake_provider import FakeKeyProvider

from cryptography_suite import EncryptionContext, Policy, Protector
from cryptography_suite.audit import AuditEvent
from cryptography_suite.audit.chain import (
    HYBRID_SCHEMA,
    SCHEMA,
    AuditChain,
    AuditChainError,
    AuditChainFailure,
    HybridSigningKey,
    HybridVerifyingKey,
    verify_audit_chain,
)

pytestmark = pytest.mark.skipif(
    not backend.mldsa_supported(), reason="backend has no ML-DSA"
)

CHAIN = "prod.payments"


class Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write_record(self, line: str) -> None:
        self.lines.append(line)


def _event(number: int) -> AuditEvent:
    return AuditEvent(
        schema_version="cs-audit/1",
        event_id=f"evt_{number}",
        occurred_at=datetime(2026, 11, 29, 12, 0, number, tzinfo=UTC),
        operation_id=f"op_{number}",
        event_type="seal.succeeded",
        outcome="succeeded",
        policy_id="cs-policy-v1:abc",
    )


def _trail(key: HybridSigningKey, count: int = 3) -> list[str]:
    lines = Lines()
    chain = AuditChain(lines, key, chain_id=CHAIN)
    for number in range(1, count + 1):
        chain.emit(_event(number))
    return lines.lines


def test_protector_operations_produce_a_post_quantum_trail() -> None:
    key = HybridSigningKey.generate()
    lines = Lines()
    chain = AuditChain(lines, key, chain_id=CHAIN)
    provider = FakeKeyProvider()
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=provider.add_key("k"),
        audit_sink=chain,
    )
    context = EncryptionContext({"tenant": "acme"})
    protector.open(protector.seal(b"data", context=context), context=context)

    end = verify_audit_chain(
        lines.lines,
        key.public_key(),
        chain_id=CHAIN,
        expected_end=chain.checkpoint(),
    )
    assert end.sequence == len(lines.lines) >= 2
    record = json.loads(lines.lines[0])
    assert record["schema"] == HYBRID_SCHEMA
    signature = base64.urlsafe_b64decode(record["signature"] + "==")
    assert len(signature) == 64 + 3309


def test_both_signatures_are_required() -> None:
    key = HybridSigningKey.generate()
    impostor = HybridSigningKey.generate()
    lines = _trail(key)
    record = json.loads(lines[1])
    signature = base64.urlsafe_b64decode(record["signature"] + "==")
    other = base64.urlsafe_b64decode(
        json.loads(_trail(impostor)[1])["signature"] + "=="
    )
    # Keep one genuine half and replace the other with an impostor's half.
    for forged in (
        signature[:64] + other[64:],
        other[:64] + signature[64:],
        signature[:64],
        signature[:-1],
        b"",
    ):
        tampered = dict(record)
        tampered["signature"] = (
            base64.urlsafe_b64encode(forged).rstrip(b"=").decode("ascii")
        )
        candidate = [*lines]
        candidate[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
        with pytest.raises(AuditChainError) as captured:
            verify_audit_chain(candidate, key.public_key(), chain_id=CHAIN)
        assert (captured.value.reason, captured.value.line) == (
            AuditChainFailure.SIGNATURE_INVALID,
            2,
        )


def test_schemas_cannot_be_mixed_or_downgraded() -> None:
    hybrid = HybridSigningKey.generate()
    hybrid_lines = _trail(hybrid)
    classical = ed25519.Ed25519PrivateKey.generate()
    classical_lines = Lines()
    chain = AuditChain(classical_lines, classical, chain_id=CHAIN)
    chain.emit(_event(1))
    assert json.loads(classical_lines.lines[0])["schema"] == SCHEMA

    # A hybrid trail is not accepted by its Ed25519 half alone, and an
    # Ed25519 trail is not accepted where a hybrid key is expected.
    for lines, public_key in (
        (hybrid_lines, hybrid.ed25519_key.public_key()),
        (classical_lines.lines, hybrid.public_key()),
    ):
        with pytest.raises(AuditChainError) as captured:
            verify_audit_chain(lines, public_key, chain_id=CHAIN)
        assert captured.value.reason is AuditChainFailure.MALFORMED
    # Relabelling a hybrid record as schema 1 breaks its hash.
    relabelled = json.loads(hybrid_lines[0])
    relabelled["schema"] = SCHEMA
    with pytest.raises(AuditChainError) as captured:
        verify_audit_chain(
            [json.dumps(relabelled, sort_keys=True, separators=(",", ":"))],
            hybrid.ed25519_key.public_key(),
            chain_id=CHAIN,
        )
    assert captured.value.reason is AuditChainFailure.HASH_MISMATCH


def test_keys_are_typed_and_redacted() -> None:
    key = HybridSigningKey.generate()
    public = key.public_key()
    assert repr(key) == "HybridSigningKey(ed25519+ml-dsa-65)"
    assert repr(public) == "HybridVerifyingKey(ed25519+ml-dsa-65)"
    assert isinstance(key.mldsa_key, mldsa.MLDSA65PrivateKey)
    assert isinstance(public.mldsa_key, mldsa.MLDSA65PublicKey)
    assert isinstance(public.ed25519_key, ed25519.Ed25519PublicKey)
    message = b"message"
    public.verify(key.sign(message), message)
    with pytest.raises(InvalidSignature):
        public.verify(key.sign(message), b"other")

    ed = ed25519.Ed25519PrivateKey.generate()
    ml44 = mldsa.MLDSA44PrivateKey.generate()
    for arguments in ((ed, ml44), (ml44, ed), (ed.public_key(), key.mldsa_key)):
        with pytest.raises(TypeError):
            HybridSigningKey(*arguments)
    with pytest.raises(TypeError):
        HybridVerifyingKey(ed, key.mldsa_key.public_key())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        AuditChain(Lines(), key.mldsa_key, chain_id=CHAIN)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_audit_chain([], key.mldsa_key.public_key(), chain_id=CHAIN)  # type: ignore[arg-type]
    # The ML-DSA signature carries a fixed context, so a bare ML-DSA
    # signature over the same message from the same key does not verify.
    bare = key.mldsa_key.sign(message)
    with pytest.raises(InvalidSignature):
        public.verify(key.ed25519_key.sign(message) + bare, message)
    assert replace(_event(1), event_id="evt_x").event_id == "evt_x"
