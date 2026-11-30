"""Signed hash-chain audit trail: writing, verification, and tampering."""

from __future__ import annotations

import base64
import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from fake_provider import FakeKeyProvider

from cryptography_suite import EncryptionContext, ErrorCode, Policy, Protector
from cryptography_suite.audit import AuditEvent
from cryptography_suite.audit import chain as chain_module
from cryptography_suite.audit.chain import (
    GENESIS,
    AuditChain,
    AuditChainError,
    AuditChainFailure,
    AuditCheckpoint,
    verify_audit_chain,
)

CHAIN = "prod.payments"
KEY = ed25519.Ed25519PrivateKey.generate()
PUBLIC = KEY.public_key()


class Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.fail_next = False

    def write_record(self, line: str) -> None:
        if self.fail_next:
            self.fail_next = False
            raise OSError("disk full")
        self.lines.append(line)


def _event(number: int, **changes: Any) -> AuditEvent:
    event = AuditEvent(
        schema_version="cs-audit/1",
        event_id=f"evt_{number}",
        occurred_at=datetime(2026, 11, 29, 12, 0, number, tzinfo=UTC),
        operation_id=f"op_{number}",
        event_type="seal.succeeded",
        outcome="succeeded",
        policy_id="cs-policy-v1:abc",
    )
    return replace(event, **changes)


def _trail(count: int = 4) -> tuple[AuditChain, Lines]:
    lines = Lines()
    chain = AuditChain(lines, KEY, chain_id=CHAIN)
    for number in range(1, count + 1):
        chain.emit(_event(number))
    return chain, lines


def _failure(lines: list[Any], **options: Any) -> AuditChainError:
    with pytest.raises(AuditChainError) as captured:
        verify_audit_chain(lines, PUBLIC, chain_id=CHAIN, **options)
    return captured.value


def _edit(line: str, change: Any) -> str:
    document = json.loads(line)
    change(document)
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def test_protector_operations_produce_a_verifiable_trail() -> None:
    lines = Lines()
    chain = AuditChain(lines, KEY, chain_id=CHAIN)
    provider = FakeKeyProvider()
    key = provider.add_key("k")
    protector = Protector(
        provider=provider,
        policy=Policy.enterprise(approved_providers=[provider.provider_id]),
        primary_key=key,
        audit_sink=chain,
    )
    context = EncryptionContext({"tenant": "acme"})
    envelope = protector.seal(b"payload", context=context)
    with pytest.raises(Exception):  # noqa: B017 - any failure is audited
        protector.open(envelope, context=EncryptionContext({"tenant": "other"}))
    end = verify_audit_chain(lines.lines, PUBLIC, chain_id=CHAIN)
    assert end == chain.checkpoint()
    assert end.sequence == len(lines.lines) == 4
    assert '"error_code":"CONTEXT_MISMATCH"' in lines.lines[-1]
    assert "payload" not in "".join(lines.lines)
    assert repr(chain) == "AuditChain(chain_id='prod.payments')"


def test_bytes_lines_and_trailing_newlines_verify() -> None:
    _, lines = _trail(2)
    encoded = [(line + "\n").encode() for line in lines.lines]
    assert verify_audit_chain(encoded, PUBLIC, chain_id=CHAIN).sequence == 2


def test_edits_insertions_deletions_and_reordering_are_detected() -> None:
    _, trail = _trail(4)
    lines = trail.lines
    edited = _edit(lines[1], lambda d: d["event"].update(outcome="failed"))
    assert _failure([lines[0], edited]).reason is AuditChainFailure.HASH_MISMATCH
    assert _failure([lines[0], lines[2]]).reason is AuditChainFailure.SEQUENCE_GAP
    assert _failure([lines[1], lines[0]]).reason is AuditChainFailure.SEQUENCE_GAP
    assert _failure(lines[:2] + lines[1:]).line == 3
    with pytest.raises(AuditChainError) as wrong_chain:
        verify_audit_chain([lines[0]], PUBLIC, chain_id="prod.other")
    assert wrong_chain.value.reason is AuditChainFailure.WRONG_CHAIN


def test_a_rewritten_record_needs_the_signing_key() -> None:
    _, trail = _trail(2)

    def forge(document: dict[str, Any]) -> None:
        document["event"]["outcome"] = "failed"
        body = {k: v for k, v in document.items() if k not in {"hash", "signature"}}
        document["hash"] = chain_module._record_hash(body)

    forged = _edit(trail.lines[1], forge)
    failure = _failure([trail.lines[0], forged])
    assert failure.reason is AuditChainFailure.SIGNATURE_INVALID
    other_key = ed25519.Ed25519PrivateKey.generate().public_key()
    with pytest.raises(AuditChainError) as wrong_key:
        verify_audit_chain(trail.lines, other_key, chain_id=CHAIN)
    assert wrong_key.value.reason is AuditChainFailure.SIGNATURE_INVALID


def test_records_from_another_history_break_the_link() -> None:
    _, first = _trail(2)
    lines = Lines()
    other = AuditChain(lines, KEY, chain_id=CHAIN)
    other.emit(_event(7))
    other.emit(_event(8))
    failure = _failure([first.lines[0], lines.lines[1]])
    assert failure.reason is AuditChainFailure.BROKEN_LINK


def test_external_checkpoints_detect_truncation() -> None:
    chain, trail = _trail(4)
    published = chain.checkpoint()
    assert (
        verify_audit_chain(trail.lines, PUBLIC, chain_id=CHAIN, expected_end=published)
        == published
    )
    truncated = _failure(trail.lines[:3], expected_end=published)
    assert truncated.reason is AuditChainFailure.CHECKPOINT_MISMATCH
    assert verify_audit_chain([], PUBLIC, chain_id=CHAIN).hash == GENESIS
    assert _failure([], expected_end=published).line == 0
    # A trail may grow past the published checkpoint.
    middle = AuditCheckpoint(CHAIN, 2, json.loads(trail.lines[1])["hash"])
    assert (
        verify_audit_chain(trail.lines, PUBLIC, chain_id=CHAIN, expected_end=middle)
        == published
    )
    wrong = AuditCheckpoint(CHAIN, 2, "f" * 64)
    assert _failure(trail.lines, expected_end=wrong).line == 2


def test_resumed_chains_continue_and_segments_verify() -> None:
    chain, trail = _trail(2)
    resumed_lines = Lines()
    resumed = AuditChain(
        resumed_lines, KEY, chain_id=CHAIN, resume_from=chain.checkpoint()
    )
    resumed.emit(_event(3))
    verify_audit_chain(trail.lines + resumed_lines.lines, PUBLIC, chain_id=CHAIN)
    segment_end = verify_audit_chain(
        resumed_lines.lines, PUBLIC, chain_id=CHAIN, start=chain.checkpoint()
    )
    assert segment_end == resumed.checkpoint()
    assert segment_end.sequence == 3


def test_a_failed_write_leaves_no_gap() -> None:
    chain, trail = _trail(1)
    trail.fail_next = True
    with pytest.raises(OSError):
        chain.emit(_event(2))
    chain.emit(_event(3))
    assert verify_audit_chain(trail.lines, PUBLIC, chain_id=CHAIN).sequence == 2


def test_failed_operations_record_their_error_code() -> None:
    lines = Lines()
    chain = AuditChain(lines, KEY, chain_id=CHAIN)
    chain.emit(_event(1, outcome="failed", error_code=ErrorCode.KEY_NOT_FOUND))
    assert verify_audit_chain(lines.lines, PUBLIC, chain_id=CHAIN).sequence == 1


def _signature_variants(line: str) -> list[str]:
    signature = json.loads(line)["signature"]
    return [
        _edit(line, lambda d: d.update(signature=7)),
        _edit(line, lambda d: d.update(signature="é" + signature)),
        _edit(line, lambda d: d.update(signature=signature + "==")),
        _edit(line, lambda d: d.update(signature=signature[:-1])),
        _edit(line, lambda d: d.update(signature="A")),
    ]


def test_signatures_must_be_canonical_and_valid() -> None:
    _, trail = _trail(1)
    for variant in _signature_variants(trail.lines[0]):
        assert _failure([variant]).reason is AuditChainFailure.SIGNATURE_INVALID


def _malformed_lines(line: str) -> list[Any]:
    return [
        b"\xff\xfe",
        "x" * (65 * 1024),
        "not json",
        "[1,2]",
        line.replace('"schema"', ' "schema"'),
        _edit(line, lambda d: d.update(extra=1)),
        _edit(line, lambda d: d.update(schema="cs-audit-chain/2")),
        _edit(line, lambda d: d.update(sequence=True)),
        line.replace('"sequence":1', '"sequence":1.0'),
        line.replace('"sequence":1', '"sequence":NaN'),
        line[:-1] + ',"chain_id":"x"}',
    ]


def _malformed_events(line: str) -> list[str]:
    def event_change(change: Any) -> str:
        def apply(document: dict[str, Any]) -> None:
            body = {k: v for k, v in document.items() if k not in {"hash", "signature"}}
            change(body["event"])
            record_hash = chain_module._record_hash(body)
            signature = KEY.sign(chain_module._signed_message(record_hash))
            document.update(
                body,
                hash=record_hash,
                signature=base64.urlsafe_b64encode(signature).rstrip(b"=").decode(),
            )

        return _edit(line, apply)

    return [
        event_change(lambda e: e.pop("outcome")),
        event_change(lambda e: e.update(occurred_at=5)),
        event_change(lambda e: e.update(error_code="lowercase")),
        event_change(lambda e: e.update(event_type="../escape")),
        _edit(line, lambda d: d.update(event=[])),
    ]


def test_malformed_records_are_rejected() -> None:
    _, trail = _trail(1)
    line = trail.lines[0]
    for candidate in _malformed_lines(line) + _malformed_events(line):
        failure = _failure([candidate])
        assert failure.reason in {
            AuditChainFailure.MALFORMED,
            AuditChainFailure.HASH_MISMATCH,
        }, candidate
    with pytest.raises(TypeError):
        verify_audit_chain([7], PUBLIC, chain_id=CHAIN)  # type: ignore[list-item]


def test_checkpoints_are_validated() -> None:
    for chain_id, sequence, digest in (
        ("Bad Chain", 1, "a" * 64),
        (CHAIN, -1, "a" * 64),
        (CHAIN, True, "a" * 64),
        (CHAIN, 1, "A" * 64),
        (CHAIN, 1, 7),
        (CHAIN, 0, "a" * 64),
        (CHAIN, 1, GENESIS),
    ):
        with pytest.raises(ValueError):
            AuditCheckpoint(chain_id, sequence, digest)  # type: ignore[arg-type]


def test_construction_and_verification_arguments_are_validated() -> None:
    lines = Lines()
    with pytest.raises(TypeError):
        AuditChain(object(), KEY, chain_id=CHAIN)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        AuditChain(lines, PUBLIC, chain_id=CHAIN)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AuditChain(lines, KEY, chain_id="")
    with pytest.raises(ValueError):
        AuditChain(
            lines,
            KEY,
            chain_id=CHAIN,
            resume_from=AuditCheckpoint.genesis("prod.other"),
        )
    with pytest.raises(TypeError):
        AuditChain(lines, KEY, chain_id=CHAIN).emit("event")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_audit_chain([], KEY, chain_id=CHAIN)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        verify_audit_chain(
            [], PUBLIC, chain_id=CHAIN, start=AuditCheckpoint.genesis("prod.other")
        )
    with pytest.raises(ValueError):
        verify_audit_chain(
            [],
            PUBLIC,
            chain_id=CHAIN,
            expected_end=AuditCheckpoint.genesis("prod.other"),
        )
