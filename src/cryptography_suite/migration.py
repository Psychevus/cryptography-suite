"""Migration of v3 data and keys into v4 (RFC-0008, RFC-0033, RFC-0034).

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

v3 key material is handled by two more functions (RFC-0034).
:func:`inventory_keystore` describes a v3 local keystore without decrypting
any key, and reports keys left unencrypted, passwords that 3.0.0 stored next
to their keys, and weak key-file encryption. :func:`import_legacy_key`
registers one v3 key file with an HPKE provider, the only v4 provider that
holds local keys, if the policy permits it and the provider can use the
key; it never exports key material.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import queue
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from os import PathLike
from typing import Any, BinaryIO, Final, cast

from .context import EncryptionContext
from .errors import (
    ErrorCode,
    MigrationError,
    OperationalError,
    PolicyError,
    ProviderError,
)
from .legacy import MAX_STREAM_PLAINTEXT as _MAX_LEGACY_PLAINTEXT
from .legacy import LegacyFormat, LegacyKdf, LegacyReader, open_legacy
from .legacy._keys import (
    WEAK_PBKDF2_ITERATIONS,
    KeystoreEntry,
    key_structure,
    parse_key,
    read_keystore,
)
from .policy import Policy
from .protector import Protector
from .providers import KeyRef
from .providers.hpke import (
    _SPECS,
    HpkeRecipientProvider,
    _classical_public_kem,
    public_key_text,
)
from .streaming import TransactionalSink

RECEIPT_SCHEMA: Final = "cs-migration-receipt/1"
#: Schema of :meth:`KeystoreInventory.to_json`.
INVENTORY_SCHEMA: Final = "cs-key-inventory/1"
#: Schema of :meth:`KeyImportReceipt.to_json`.
KEY_IMPORT_SCHEMA: Final = "cs-key-import-receipt/1"
#: The policy grant, beside ``pem-der``, that admits an unencrypted private
#: key: RFC-0008's "exceptional migration policy".
UNENCRYPTED_KEY_GRANT: Final = "pem-der-unencrypted"
_MAX_PASSWORD: Final = 16 * 1024
_SOURCE_RETAINED: Final = (
    "the source was left in place; delete it only through your retention process"
)
_QUEUE_DEPTH: Final = 8
# How often a writer waiting for the verifier checks for cancellation.
_PUT_POLL_SECONDS: Final = 0.05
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


def _abort_quietly(sink: TransactionalSink | _VerifyingSink) -> None:
    """Abort without hiding the failure that caused it (RFC-0035 MIG-2)."""
    with contextlib.suppress(Exception):
        sink.abort()


class _VerifyingSink:
    """Writes the envelope and, in parallel, opens it again to verify it."""

    def __init__(
        self,
        protector: Protector,
        destination: TransactionalSink | None,
        context: EncryptionContext,
        plaintext: _DigestingReader,
        key: bytes,
        *,
        cancel: Callable[[], bool] | None,
        permitted: Callable[[], bool],
    ) -> None:
        self._destination = destination
        self._plaintext = plaintext
        self._cancel = cancel
        self._permitted = permitted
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
                # Cancellation reaches the verifier's key-service calls too
                # (RFC-0035 MIG-3).
                protector.open_stream(
                    cast(BinaryIO, self._reader),
                    self._reopened,
                    context=context,
                    cancel=cancel,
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
        # A writer waiting on a busy verifier still notices cancellation.
        while True:
            try:
                self._chunks.put(chunk, timeout=_PUT_POLL_SECONDS)
                return
            except queue.Full:
                if self._cancel is not None and self._cancel():
                    raise OperationalError(ErrorCode.CANCELLED) from None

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
        # The permission is checked again at publication, so a migration that
        # outlasts its deadline publishes nothing (RFC-0035 MIG-4).
        if not self._permitted():
            raise PolicyError(ErrorCode.LEGACY_DENIED)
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
    sink: _VerifyingSink | None = None
    try:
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
        sink = _VerifyingSink(
            protector,
            destination,
            context,
            plaintext,
            key,
            cancel=cancel,
            permitted=lambda: policy.permits_legacy_format(
                declared.value, now=datetime.now(UTC)
            ),
        )
        # seal_stream reads the legacy file to its end, where its tag is
        # verified, and commits the sink only after that and the
        # verification.
        metadata = protector.seal_stream(
            cast(BinaryIO, plaintext), sink, context=context, cancel=cancel
        )
    except BaseException:
        # Any failure, even before the envelope was begun, releases the
        # destination's staging file and stops the verifier (RFC-0035 MIG-2).
        if sink is not None:
            _abort_quietly(sink)
        elif destination is not None:
            _abort_quietly(destination)
        raise
    warnings = (*reader.warnings, _SOURCE_RETAINED)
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


class KeyPurpose(StrEnum):
    """What an imported v3 key becomes in v4 (RFC-0034)."""

    HPKE_RECIPIENT = "hpke-recipient"
    """An HPKE recipient: an identity for a private key, a sealing-only
    recipient for a public key. Declare it only for a key that was used for
    key agreement or decryption, never for one that signed."""


@dataclass(frozen=True)
class KeystoreInventory:
    """What :func:`inventory_keystore` found, with nothing secret in it."""

    operation_id: str
    policy_id: str
    started_at: datetime
    completed_at: datetime
    entries: tuple[KeystoreEntry, ...]
    ignored_entries: int
    schema_version: str = INVENTORY_SCHEMA

    def to_json(self) -> str:
        """The inventory as canonical ``cs-key-inventory/1`` JSON."""
        listed = [entry for entry in self.entries if entry.status == "listed"]
        document: dict[str, Any] = {
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "legacy_format": LegacyFormat.LOCAL_KEYSTORE.value,
            "policy_id": self.policy_id,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "summary": {
                "listed": len(listed),
                "quarantined": len(self.entries) - len(listed),
                "ignored": self.ignored_entries,
                "unencrypted": sum(entry.encrypted is False for entry in listed),
                "password_in_metadata": sum(
                    "password-in-metadata" in entry.findings for entry in listed
                ),
                "hpke_recipients": sum(
                    entry.v4_use == "hpke-recipient" for entry in listed
                ),
            },
            "entries": [entry.to_dict() for entry in self.entries],
            "source_retained": True,
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":"))


def inventory_keystore(
    directory: str | PathLike[str],
    *,
    policy: Policy,
    include_names: bool = False,
) -> KeystoreInventory:
    """Describe a v3 local keystore without decrypting any key (RFC-0034).

    Each ``<key id>.pem`` and its ``<key id>.json`` metadata become one
    :class:`KeystoreEntry`. Unencrypted keys are parsed to verify their type
    and fingerprint; encrypted keys are described by their metadata, marked
    unverified. Links, other non-regular files, oversized files, and
    malformed keys are quarantined. Nothing is written, and a password found
    in metadata is reported, never read.

    Args:
        directory: The keystore directory.
        policy: Must permit ``local-keystore`` (:meth:`Policy.migration`).
        include_names: Also report the names v3 stored in the metadata,
            which can identify people or systems; omitted by default.

    Raises:
        PolicyError: The policy does not permit ``local-keystore`` now
            (``LEGACY_DENIED``).
        EnvelopeError: The directory has more than 10,000 entries
            (``LIMIT_EXCEEDED``).
        OperationalError: The directory cannot be listed (``IO_FAILED``).
    """
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    if type(include_names) is not bool:
        raise TypeError("include_names must be a bool")
    started = datetime.now(UTC)
    if not policy.permits_legacy_format(LegacyFormat.LOCAL_KEYSTORE.value, now=started):
        raise PolicyError(ErrorCode.LEGACY_DENIED)
    entries, ignored = read_keystore(directory, include_names=include_names)
    return KeystoreInventory(
        operation_id="inv_" + secrets.token_hex(16),
        policy_id=policy.policy_id,
        started_at=started,
        completed_at=datetime.now(UTC),
        entries=entries,
        ignored_entries=ignored,
    )


@dataclass(frozen=True)
class KeyImportReceipt:
    """What :func:`import_legacy_key` did, with nothing secret in it."""

    operation_id: str
    purpose: str
    source_sha256: str
    source_bytes: int
    encoding: str
    private: bool
    encrypted: bool
    algorithm: str
    fingerprint_sha256: str
    key: KeyRef
    wrapping_algorithm: str
    public_key_text: str
    policy_id: str
    started_at: datetime
    completed_at: datetime
    warnings: tuple[str, ...]
    schema_version: str = KEY_IMPORT_SCHEMA

    def to_json(self) -> str:
        """The receipt as canonical ``cs-key-import-receipt/1`` JSON."""
        document: dict[str, Any] = {
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "legacy_format": LegacyFormat.PEM_DER.value,
            "purpose": self.purpose,
            "source": {
                "sha256": self.source_sha256,
                "bytes": self.source_bytes,
                "encoding": self.encoding,
                "private": self.private,
                "encrypted": self.encrypted,
            },
            "algorithm": self.algorithm,
            "fingerprint_sha256": self.fingerprint_sha256,
            "key": {
                "provider_id": self.key.provider_id,
                "key_id": self.key.key_id,
                "version": self.key.version,
            },
            "wrapping_algorithm": self.wrapping_algorithm,
            "public_key_text": self.public_key_text,
            "policy_id": self.policy_id,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "warnings": list(self.warnings),
            "source_retained": True,
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":"))


def import_legacy_key(
    provider: HpkeRecipientProvider,
    key_id: str,
    source: bytes | bytearray,
    *,
    policy: Policy,
    purpose: KeyPurpose | str,
    password: bytes | bytearray | None = None,
) -> KeyImportReceipt:
    """Register one v3 key file with an HPKE provider (RFC-0034).

    The file is a ``pem-der`` key: a PKCS #8 private key, encrypted or not,
    or a SubjectPublicKeyInfo public key, in PEM or DER. A private key
    becomes an identity (:meth:`HpkeRecipientProvider.add_identity`), a
    public key a recipient that can only be sealed to. Nothing is detected
    or retried: the structure comes from the PEM label or the DER shape,
    and the password is required exactly when the key is encrypted.

    Args:
        provider: The provider to register the key with.
        key_id: The logical key name in that provider.
        source: The key file, at most 64 KiB. It is never modified.
        policy: Must permit ``pem-der``; an unencrypted private key also
            needs the ``pem-der-unencrypted`` grant. The provider and the
            key's wrapping algorithm must be ones the policy allows.
        purpose: :attr:`KeyPurpose.HPKE_RECIPIENT`, the caller's
            declaration that the key was used for key agreement or
            decryption.
        password: The key file's password, for an encrypted private key
            only.

    Returns:
        The receipt, with the key's v4 reference and public key text.

    Raises:
        PolicyError: The policy does not permit the import now
            (``LEGACY_DENIED``), or forbids the provider or the algorithm
            (``POLICY_DENIED``).
        AuthenticationError: The password does not decrypt the key.
        EnvelopeError: The file is malformed, of an unsupported structure or
            encryption scheme, or too large.
        ProviderError: An HPKE recipient cannot use this key type
            (``CAPABILITY_UNSUPPORTED``): only X25519 and EC P-384 can.
        ValueError: A password is missing for an encrypted key or given for
            one that is not encrypted, or ``key_id`` or ``purpose`` is not
            valid.
    """
    if not isinstance(provider, HpkeRecipientProvider):
        raise TypeError("provider must be an HpkeRecipientProvider")
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    declared = KeyPurpose(purpose)
    if not isinstance(source, bytes | bytearray):
        raise TypeError("source must be bytes")
    if password is not None and (
        not isinstance(password, bytes | bytearray)
        or not 1 <= len(password) <= _MAX_PASSWORD
    ):
        raise ValueError("password must be 1 to 16384 bytes")
    reference = KeyRef(provider.provider_id, key_id)
    data = bytes(source)
    started = datetime.now(UTC)
    if not policy.permits_legacy_format(LegacyFormat.PEM_DER.value, now=started):
        raise PolicyError(ErrorCode.LEGACY_DENIED)
    allowed = policy.allowed_provider_ids
    if allowed is not None and provider.provider_id not in allowed:
        raise PolicyError(ErrorCode.POLICY_DENIED)
    _, structure, _ = key_structure(data)
    if structure == "private" and not policy.permits_legacy_format(
        UNENCRYPTED_KEY_GRANT, now=started
    ):
        raise PolicyError(ErrorCode.LEGACY_DENIED)
    parsed = parse_key(data, password=None if password is None else bytes(password))
    kem = _classical_public_kem(parsed.public_key)
    if kem is None:
        raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
    algorithm = _SPECS[kem].algorithm
    approved = policy.approved_wrapping_algorithms
    if approved is not None and algorithm not in approved:
        raise PolicyError(ErrorCode.POLICY_DENIED)
    if parsed.private:
        registered = provider.add_identity(reference.key_id, parsed.private_key)
    else:
        registered = provider.add_recipient(reference.key_id, parsed.public_key)
    warnings: list[str] = []
    if parsed.private and not parsed.encrypted:
        warnings.append(
            "the private key was stored unencrypted; it was imported under the "
            f"policy's {UNENCRYPTED_KEY_GRANT} grant"
        )
    if parsed.iterations is not None and parsed.iterations < WEAK_PBKDF2_ITERATIONS:
        warnings.append(
            f"the key file is encrypted with only {parsed.iterations} PBKDF2 "
            "iterations; protect or retire it"
        )
    if parsed.algorithm == "ec-p384":
        warnings.append(
            "v3 used EC keys only for signatures; keep this key as a recipient "
            "only if it never signed anything"
        )
    if parsed.private:
        warnings.append(_SOURCE_RETAINED)
    return KeyImportReceipt(
        operation_id="imp_" + secrets.token_hex(16),
        purpose=declared.value,
        source_sha256=hashlib.sha256(data).hexdigest(),
        source_bytes=len(data),
        encoding=parsed.encoding,
        private=parsed.private,
        encrypted=parsed.encrypted,
        algorithm=parsed.algorithm,
        fingerprint_sha256=parsed.fingerprint,
        key=registered,
        wrapping_algorithm=algorithm,
        public_key_text=public_key_text(parsed.public_key),
        policy_id=policy.policy_id,
        started_at=started,
        completed_at=datetime.now(UTC),
        warnings=tuple(warnings),
    )


__all__ = [
    "INVENTORY_SCHEMA",
    "KEY_IMPORT_SCHEMA",
    "RECEIPT_SCHEMA",
    "UNENCRYPTED_KEY_GRANT",
    "KeyImportReceipt",
    "KeyPurpose",
    "KeystoreEntry",
    "KeystoreInventory",
    "MigrationReceipt",
    "import_legacy_key",
    "inventory_keystore",
    "migrate_legacy",
]
