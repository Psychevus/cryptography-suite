"""Tamper-evident audit trail: a signed hash chain of ``cs-audit/1`` events.

``AuditChain`` is an ``AuditSink`` that turns each event into a record line::

    {"chain_id": ..., "event": {...}, "hash": ..., "previous": ...,
     "schema": "cs-audit-chain/1", "sequence": n, "signature": ...}

``hash`` is SHA-256 over a domain label and the canonical JSON of the record
without ``hash`` and ``signature``; ``previous`` is the hash of the record
before it (64 zeros for the first). ``signature`` is an Ed25519 signature over
the hash. Anyone holding only the public key can therefore verify the trail
with :func:`verify_audit_chain`, and cannot forge it.

A verifier detects any edited, inserted, deleted, reordered, or re-signed
record. Removing records from the *end* is detected only against a
checkpoint held somewhere the writer cannot change, such as a WORM bucket, a
ticketing system, or a transparency log (decision D-008): publish
``AuditChain.checkpoint()`` there periodically and pass it to the verifier.

Records contain only the allowlisted, secret-free event fields. The signing
key belongs to the audit component, not to the data path.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from collections.abc import Iterable
from dataclasses import dataclass, fields
from datetime import datetime
from enum import StrEnum
from typing import Any, Final, NoReturn, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..errors import ErrorCode
from .events import AuditEvent

SCHEMA: Final = "cs-audit-chain/1"
GENESIS: Final = "0" * 64

_HASH_LABEL: Final = b"cryptography-suite/v4 audit chain record\x00"
_SIGNATURE_LABEL: Final = b"cryptography-suite/v4 audit chain signature\x00"
_CHAIN_ID_RE: Final = re.compile(r"[a-z][a-z0-9_.:-]{0,127}")
_HASH_RE: Final = re.compile(r"[0-9a-f]{64}")
_MAX_LINE_BYTES: Final = 64 * 1024
_RECORD_KEYS: Final = frozenset(
    {"chain_id", "event", "hash", "previous", "schema", "sequence", "signature"}
)
_EVENT_FIELDS: Final = tuple(item.name for item in fields(AuditEvent))


class AuditChainFailure(StrEnum):
    MALFORMED = "malformed"
    WRONG_CHAIN = "wrong_chain"
    SEQUENCE_GAP = "sequence_gap"
    BROKEN_LINK = "broken_link"
    HASH_MISMATCH = "hash_mismatch"
    SIGNATURE_INVALID = "signature_invalid"
    CHECKPOINT_MISMATCH = "checkpoint_mismatch"


class AuditChainError(Exception):
    """Verification failure with its reason and the 1-based line number."""

    def __init__(self, reason: AuditChainFailure, line: int) -> None:
        self.reason = reason
        self.line = line
        super().__init__(f"audit chain verification failed: {reason.value} at {line}")


@dataclass(frozen=True)
class AuditCheckpoint:
    """The position of a record: publish it somewhere the writer cannot edit."""

    chain_id: str
    sequence: int
    hash: str

    def __post_init__(self) -> None:
        _validate_chain_id(self.chain_id)
        if type(self.sequence) is not int or self.sequence < 0:
            raise ValueError("sequence must be a nonnegative integer")
        if type(self.hash) is not str or _HASH_RE.fullmatch(self.hash) is None:
            raise ValueError("hash must be 64 lowercase hex characters")
        if (self.sequence == 0) != (self.hash == GENESIS):
            raise ValueError("only sequence 0 has the genesis hash")

    @classmethod
    def genesis(cls, chain_id: str) -> AuditCheckpoint:
        return cls(chain_id, 0, GENESIS)


@runtime_checkable
class AuditRecordWriter(Protocol):
    """Durable storage for record lines, such as an append-only file."""

    def write_record(self, line: str) -> None: ...


def _validate_chain_id(chain_id: object) -> None:
    if type(chain_id) is not str or _CHAIN_ID_RE.fullmatch(chain_id) is None:
        raise ValueError("chain_id must be a bounded lowercase token")


def _canonical(document: dict[str, Any]) -> str:
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _event_document(event: AuditEvent) -> dict[str, Any]:
    document: dict[str, Any] = {}
    for name in _EVENT_FIELDS:
        value = getattr(event, name)
        if isinstance(value, datetime):
            value = value.isoformat(timespec="microseconds")
        elif isinstance(value, ErrorCode):
            value = value.value
        document[name] = value
    return document


def _record_hash(document: dict[str, Any]) -> str:
    return hashlib.sha256(_HASH_LABEL + _canonical(document).encode()).hexdigest()


def _signed_message(record_hash: str) -> bytes:
    return _SIGNATURE_LABEL + bytes.fromhex(record_hash)


class AuditChain:
    """An ``AuditSink`` that writes signed, hash-chained record lines."""

    def __init__(
        self,
        writer: AuditRecordWriter,
        signing_key: ed25519.Ed25519PrivateKey,
        *,
        chain_id: str,
        resume_from: AuditCheckpoint | None = None,
    ) -> None:
        if not isinstance(writer, AuditRecordWriter):
            raise TypeError("writer must implement AuditRecordWriter")
        if not isinstance(signing_key, ed25519.Ed25519PrivateKey):
            raise TypeError("signing_key must be an Ed25519 private key")
        _validate_chain_id(chain_id)
        start = resume_from or AuditCheckpoint.genesis(chain_id)
        if not isinstance(start, AuditCheckpoint) or start.chain_id != chain_id:
            raise ValueError("resume_from must be a checkpoint of this chain")
        self._writer = writer
        self._signing_key = signing_key
        self._chain_id = chain_id
        self._head = start
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"AuditChain(chain_id={self._chain_id!r})"

    def checkpoint(self) -> AuditCheckpoint:
        """Return the position of the last record written."""
        with self._lock:
            return self._head

    def emit(self, event: AuditEvent) -> None:
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")
        with self._lock:
            head = self._head
            document: dict[str, Any] = {
                "chain_id": self._chain_id,
                "event": _event_document(event),
                "previous": head.hash,
                "schema": SCHEMA,
                "sequence": head.sequence + 1,
            }
            record_hash = _record_hash(document)
            signature = self._signing_key.sign(_signed_message(record_hash))
            document["hash"] = record_hash
            document["signature"] = (
                base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
            )
            # The head advances only after the record is stored, so a write
            # failure leaves no gap in the chain.
            self._writer.write_record(_canonical(document))
            self._head = AuditCheckpoint(self._chain_id, head.sequence + 1, record_hash)


def _fail(reason: AuditChainFailure, line: int) -> NoReturn:
    raise AuditChainError(reason, line)


def _reject_constant(value: str) -> NoReturn:
    del value
    raise ValueError("non-finite number")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _parse_line(raw: str | bytes, number: int) -> dict[str, Any]:
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            _fail(AuditChainFailure.MALFORMED, number)
    if not isinstance(raw, str):
        raise TypeError("records must be str or bytes lines")
    line = raw.rstrip("\r\n")
    if len(line) > _MAX_LINE_BYTES:
        _fail(AuditChainFailure.MALFORMED, number)
    try:
        document = json.loads(
            line,
            parse_float=_reject_constant,
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except ValueError:
        _fail(AuditChainFailure.MALFORMED, number)
    if (
        not isinstance(document, dict)
        or set(document) != _RECORD_KEYS
        or document["schema"] != SCHEMA
        or type(document["sequence"]) is not int
        or _canonical(document) != line
    ):
        _fail(AuditChainFailure.MALFORMED, number)
    return document


def _rebuild_event(document: object, number: int) -> None:
    if not isinstance(document, dict) or set(document) != set(_EVENT_FIELDS):
        _fail(AuditChainFailure.MALFORMED, number)
    values = dict(document)
    try:
        values["occurred_at"] = datetime.fromisoformat(values["occurred_at"])
        if values["error_code"] is not None:
            values["error_code"] = ErrorCode(values["error_code"])
        AuditEvent(**values)
    except (TypeError, ValueError):
        _fail(AuditChainFailure.MALFORMED, number)


def verify_audit_chain(
    lines: Iterable[str | bytes],
    public_key: ed25519.Ed25519PublicKey,
    *,
    chain_id: str,
    start: AuditCheckpoint | None = None,
    expected_end: AuditCheckpoint | None = None,
) -> AuditCheckpoint:
    """Verify record lines and return the checkpoint of the last one.

    ``start`` verifies a segment that continues after a known checkpoint
    (for example after log rotation). ``expected_end`` is a checkpoint held
    outside the writer's control; the trail must contain that exact record,
    which detects records removed from the end up to that point. Records
    after it are verified like any other.
    """
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise TypeError("public_key must be an Ed25519 public key")
    _validate_chain_id(chain_id)
    head = start or AuditCheckpoint.genesis(chain_id)
    for checkpoint in (head, expected_end):
        if checkpoint is not None and (
            not isinstance(checkpoint, AuditCheckpoint)
            or checkpoint.chain_id != chain_id
        ):
            raise ValueError("checkpoints must belong to this chain")
    reached = expected_end is None or expected_end == head
    number = 0
    for number, raw in enumerate(lines, start=1):
        document = _parse_line(raw, number)
        if document["chain_id"] != chain_id:
            _fail(AuditChainFailure.WRONG_CHAIN, number)
        if document["sequence"] != head.sequence + 1:
            _fail(AuditChainFailure.SEQUENCE_GAP, number)
        if document["previous"] != head.hash:
            _fail(AuditChainFailure.BROKEN_LINK, number)
        claimed_hash = document.pop("hash")
        encoded_signature = document.pop("signature")
        record_hash = _record_hash(document)
        if claimed_hash != record_hash:
            _fail(AuditChainFailure.HASH_MISMATCH, number)
        try:
            if type(encoded_signature) is not str or not encoded_signature.isascii():
                raise ValueError("signature must be ASCII text")
            signature = base64.urlsafe_b64decode(
                encoded_signature + "=" * (-len(encoded_signature) % 4)
            )
            # One spelling per record: reject padding and stray characters
            # that the decoder would otherwise ignore.
            canonical = base64.urlsafe_b64encode(signature).rstrip(b"=")
            if canonical.decode("ascii") != encoded_signature:
                raise ValueError("signature is not canonical base64url")
            public_key.verify(signature, _signed_message(record_hash))
        except (ValueError, InvalidSignature):
            _fail(AuditChainFailure.SIGNATURE_INVALID, number)
        _rebuild_event(document["event"], number)
        head = AuditCheckpoint(chain_id, document["sequence"], record_hash)
        if expected_end is not None and head.sequence == expected_end.sequence:
            if head.hash != expected_end.hash:
                _fail(AuditChainFailure.CHECKPOINT_MISMATCH, number)
            reached = True
    if not reached:
        _fail(AuditChainFailure.CHECKPOINT_MISMATCH, number)
    return head


__all__ = [
    "GENESIS",
    "SCHEMA",
    "AuditChain",
    "AuditChainError",
    "AuditChainFailure",
    "AuditCheckpoint",
    "AuditRecordWriter",
    "verify_audit_chain",
]
