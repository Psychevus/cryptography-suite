"""Transactional migration of v3 files into v4 envelopes (RFC-0008, RFC-0033).

:func:`migrate_legacy` moves one legacy file into one v4 envelope without
writing plaintext anywhere:

1. **Permission.** The protector's policy must name the legacy format, and
   its migration deadline must not have passed.
2. **Decrypt and re-encrypt.** The declared adapter decrypts the legacy file
   as a stream, straight into :meth:`Protector.seal_stream`, which seals it
   under a fresh data key. The legacy tag is verified at the end of the
   input, before the envelope can be published.
3. **Independent verification.** While the envelope is written, a second
   thread reads the same bytes through :meth:`Protector.open_stream` and
   compares a keyed digest and the length of their plaintext with the
   legacy plaintext's. The destination is committed only if they match.
4. **Promotion.** The destination sink publishes the envelope atomically.
5. **Receipt.** A :class:`MigrationReceipt` (``cs-migration-receipt/1``)
   records digests, sizes, keys, the policy, and the verification, and no
   secret, plaintext, context value, or path.

The source is never modified or deleted. A dry run performs every step,
key-service calls included, and commits nothing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import queue
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, BinaryIO, Final, cast

from .context import EncryptionContext
from .errors import ErrorCode, MigrationError, OperationalError, PolicyError
from .legacy import MAX_STREAM_PLAINTEXT as _MAX_LEGACY_PLAINTEXT
from .legacy import LegacyFormat, LegacyKdf, LegacyReader, open_legacy
from .protector import Protector
from .providers import KeyRef
from .streaming import TransactionalSink

RECEIPT_SCHEMA: Final = "cs-migration-receipt/1"
_QUEUE_DEPTH: Final = 8
_DEFAULT_WRITE: Final = 4 * 1024 * 1024
_END: Final = object()
_ABORT: Final = object()


@dataclass(frozen=True)
class MigrationReceipt:
    """What a migration did, with nothing secret in it."""

    operation_id: str
    dry_run: bool
    legacy_format: str
    kdf: str
    source_sha256: str
    source_bytes: int
    plaintext_bytes: int
    envelope_sha256: str
    envelope_bytes: int
    recipients: tuple[KeyRef, ...]
    policy_id: str
    context_commitment_id: str | None
    started_at: datetime
    completed_at: datetime
    verification: str
    warnings: tuple[str, ...]
    schema_version: str = RECEIPT_SCHEMA

    def to_json(self) -> str:
        """The receipt as canonical ``cs-migration-receipt/1`` JSON."""
        document: dict[str, Any] = {
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "dry_run": self.dry_run,
            "legacy_format": self.legacy_format,
            "kdf": self.kdf,
            "source": {"sha256": self.source_sha256, "bytes": self.source_bytes},
            "plaintext_bytes": self.plaintext_bytes,
            "envelope": {
                "sha256": self.envelope_sha256,
                "bytes": self.envelope_bytes,
                "recipients": [
                    {
                        "provider_id": key.provider_id,
                        "key_id": key.key_id,
                        "version": key.version,
                    }
                    for key in self.recipients
                ],
                "policy_id": self.policy_id,
                "context_commitment_id": self.context_commitment_id,
            },
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "verification": self.verification,
            "warnings": list(self.warnings),
            "source_retained": True,
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":"))


class _DigestingReader:
    """Passes the legacy plaintext through, keeping a keyed digest of it."""

    def __init__(self, reader: LegacyReader, key: bytes) -> None:
        self._reader = reader
        self.mac = hmac.new(key, digestmod=hashlib.sha256)
        self.length = 0

    def read(self, size: int = -1) -> bytes:
        piece = self._reader.read(size)
        self.mac.update(piece)
        self.length += len(piece)
        return piece


class _QueueReader:
    """The envelope bytes being written, read back by the verifier thread."""

    def __init__(self, chunks: queue.Queue[object]) -> None:
        self._chunks = chunks
        self._buffer = bytearray()
        self._ended = False

    def read(self, size: int) -> bytes:
        # The envelope reader always asks for a bounded, positive count.
        while not self._ended and len(self._buffer) < size:
            item = self._chunks.get()
            if item is _END:
                self._ended = True
            elif item is _ABORT:
                # The writer gave up; nothing more will arrive.
                self._ended = True
                raise OperationalError(ErrorCode.CANCELLED)
            else:
                self._buffer += cast(bytes, item)
        piece = bytes(self._buffer[:size])
        del self._buffer[:size]
        return piece

    def drain(self) -> None:
        """Consume what is left, so the writer never blocks on a dead reader."""
        while not self._ended:
            if self._chunks.get() in (_END, _ABORT):
                self._ended = True


class _DigestSink:
    """Receives the verifier's plaintext, keeping only a keyed digest."""

    max_write_size = _DEFAULT_WRITE

    def __init__(self, key: bytes) -> None:
        self.mac = hmac.new(key, digestmod=hashlib.sha256)
        self.length = 0
        self.committed = False

    def write(self, chunk: bytes) -> None:
        self.mac.update(chunk)
        self.length += len(chunk)

    def commit(self) -> None:
        self.committed = True

    def abort(self) -> None:
        self.committed = False


class _VerifyingSink:
    """Writes the envelope and, in parallel, opens it again to verify it."""

    def __init__(
        self,
        protector: Protector,
        destination: TransactionalSink | None,
        context: EncryptionContext,
        plaintext: _DigestingReader,
        key: bytes,
    ) -> None:
        self._destination = destination
        self._plaintext = plaintext
        self.max_write_size = (
            destination.max_write_size if destination is not None else _DEFAULT_WRITE
        )
        self.digest = hashlib.sha256()
        self.length = 0
        self._chunks: queue.Queue[object] = queue.Queue(maxsize=_QUEUE_DEPTH)
        self._reopened = _DigestSink(key)
        self._failure: BaseException | None = None
        self._reader = _QueueReader(self._chunks)

        def verify() -> None:
            try:
                protector.open_stream(
                    cast(BinaryIO, self._reader), self._reopened, context=context
                )
            except BaseException as error:  # noqa: BLE001 - reported by commit
                self._failure = error
            finally:
                self._reader.drain()

        self._thread = threading.Thread(
            target=verify, name="cryptosuite-migration-verify", daemon=True
        )
        self._thread.start()

    def write(self, chunk: bytes) -> None:
        self.digest.update(chunk)
        self.length += len(chunk)
        if self._destination is not None:
            self._destination.write(chunk)
        self._chunks.put(chunk)

    def commit(self) -> None:
        self._chunks.put(_END)
        self._thread.join()
        reopened, legacy = self._reopened, self._plaintext
        if (
            self._failure is not None
            or not reopened.committed
            or reopened.length != legacy.length
            or not hmac.compare_digest(reopened.mac.digest(), legacy.mac.digest())
        ):
            raise MigrationError(ErrorCode.MIGRATION_VERIFY_FAILED)
        if self._destination is not None:
            self._destination.commit()

    def abort(self) -> None:
        if self._thread.is_alive():
            self._chunks.put(_ABORT)
            self._thread.join()
        if self._destination is not None:
            self._destination.abort()


def migrate_legacy(
    protector: Protector,
    source: BinaryIO,
    destination: TransactionalSink | None,
    *,
    legacy_format: LegacyFormat | str,
    password: bytes,
    context: EncryptionContext,
    kdf: LegacyKdf | None = None,
    backup_confirmed: bool = False,
    cancel: Callable[[], bool] | None = None,
) -> MigrationReceipt:
    """Move one v3 file into one verified v4 envelope (RFC-0008).

    Args:
        protector: Seals the envelope. Its policy must permit the format
            (:meth:`Policy.migration`) and its deadline must not have passed.
        source: The legacy file. It is read once and never modified.
        destination: Where the envelope is published, such as a
            :func:`~cryptography_suite.streaming.file_sink`; ``None`` for a
            dry run, which performs every step and publishes nothing.
        legacy_format: The format the caller declares; nothing is detected.
        password: The v3 password, as UTF-8 bytes.
        context: The encryption context of the new envelope.
        kdf: The key derivation; required for ``raw-aes`` and
            ``password-aes-v3``, whose files do not record it.
        backup_confirmed: The caller confirms a recoverable backup of the
            source exists; required unless this is a dry run.
        cancel: Polled while the file is processed.

    Returns:
        The receipt. Store it with the envelope.

    Raises:
        PolicyError: The policy does not permit the format now
            (``LEGACY_DENIED``), or no backup was confirmed
            (``POLICY_DENIED``).
        AuthenticationError: The password is wrong, or the legacy file was
            changed.
        EnvelopeError: The legacy file is malformed or too large.
        MigrationError: The new envelope did not reopen to the same
            plaintext (``MIGRATION_VERIFY_FAILED``); nothing is published.
        OperationalError: Writing failed, or the operation was cancelled.
        ProviderError: A key service failed.
    """
    if not isinstance(protector, Protector):
        raise TypeError("protector must be a Protector")
    if type(backup_confirmed) is not bool:
        raise TypeError("backup_confirmed must be a bool")
    started = datetime.now(UTC)
    declared = LegacyFormat(legacy_format)
    policy = protector.policy
    if not policy.permits_legacy_format(declared.value, now=started):
        raise PolicyError(ErrorCode.LEGACY_DENIED)
    if destination is not None and not backup_confirmed:
        raise PolicyError(ErrorCode.POLICY_DENIED)
    reader = open_legacy(
        source,
        legacy_format=declared,
        password=password,
        kdf=kdf,
        max_plaintext_bytes=min(_MAX_LEGACY_PLAINTEXT, policy.max_stream_bytes),
    )
    key = secrets.token_bytes(32)
    plaintext = _DigestingReader(reader, key)
    sink = _VerifyingSink(protector, destination, context, plaintext, key)
    # seal_stream reads the legacy file to its end, where its tag is
    # verified, and commits the sink only after that and the verification.
    try:
        metadata = protector.seal_stream(
            cast(BinaryIO, plaintext), sink, context=context, cancel=cancel
        )
    except BaseException:
        # seal_stream aborts the sink on its own failures; this also covers
        # one raised before it used the sink, so the verifier never waits.
        sink.abort()
        raise
    warnings = (
        *reader.warnings,
        "the source was left in place; delete it only through your retention process",
    )
    return MigrationReceipt(
        operation_id="mig_" + secrets.token_hex(16),
        dry_run=destination is None,
        legacy_format=declared.value,
        kdf=reader.kdf.algorithm,
        source_sha256=reader.source_sha256,
        source_bytes=reader.source_bytes,
        plaintext_bytes=reader.plaintext_bytes,
        envelope_sha256=sink.digest.hexdigest(),
        envelope_bytes=sink.length,
        recipients=metadata.recipients,
        policy_id=policy.policy_id,
        context_commitment_id=metadata.context_commitment_id,
        started_at=started,
        completed_at=datetime.now(UTC),
        verification="verified",
        warnings=warnings,
    )


__all__ = ["RECEIPT_SCHEMA", "MigrationReceipt", "migrate_legacy"]
