"""v4 orchestration: seal, open, inspect, rewrap, and transactional streams.

``Protector`` is the only stable entry point for protecting data. Callers
never choose algorithms, nonces, data keys, or KDF parameters; they supply
explicit providers, an immutable policy, a primary key reference (plus any
additional recipient keys, such as a disaster-recovery escrow key), and the
application context. Every failure is a typed, redacted
``CryptographySuiteError``, and no plaintext is released before the data it
came from has been authenticated.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import BinaryIO, Final, TypeVar, cast

from ._internal import cbor
from ._internal import limits as hard
from ._internal.secrets import SecretBytes
from ._internal.validation import validate_provider_id
from .audit import AuditEvent, AuditSink
from .context import EncryptionContext, canonical_context_bytes
from .envelope import AuthenticationStatus, Envelope, EnvelopeMetadata, codec
from .envelope.suites import (
    DEK_LENGTH,
    MESSAGE_ID_LENGTH,
    SUITE_1_ID,
    SUITE_1_NAME,
    TAG_LENGTH,
    RecordAuthenticationError,
    SuiteKeys,
)
from .errors import (
    AuthenticationError,
    ContextMismatchError,
    CryptographySuiteError,
    EnvelopeError,
    ErrorCode,
    OperationalError,
    PolicyError,
    ProviderError,
)
from .policy import Policy, fips_backend_active
from .providers import (
    KeyCapability,
    KeyDescription,
    KeyProvider,
    KeyRef,
    ProviderKeyState,
    ProviderRequest,
    SecretBuffer,
    WrappedKey,
)
from .providers.retry import call_with_retry
from .streaming import TransactionalSink

T = TypeVar("T")

_AUDIT_SCHEMA: Final = "cs-audit/1"
_COMPONENT_ID: Final = "protector"
_CONTEXT_COMMITMENT_PREFIX: Final = "cs4-ctx:"
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
# RFC-0031: how long a trusted key's canonical identifier (for example the
# key ARN an AWS alias names) is reused before it is described again.
_RESOLUTION_TTL_SECONDS: Final = 300.0
_MAX_DECRYPTION_KEYS: Final = 256


@dataclass
class _Operation:
    name: str
    operation_id: str
    request: ProviderRequest
    cancel: Callable[[], bool] | None
    key: KeyRef | None = None
    message_id: bytes | None = None
    # Set once the success event is recorded, before output is published.
    recorded: bool = False


class _SealState:
    """Per-envelope sealing state; wipes derived keys when closed."""

    __slots__ = ("_index", "header", "header_digest", "keys", "prefix", "recipients")

    def __init__(
        self,
        *,
        keys: SuiteKeys,
        header: codec.ProtectedHeader,
        header_digest: bytes,
        prefix: bytes,
        recipients: tuple[KeyRef, ...],
    ) -> None:
        self.keys = keys
        self.header = header
        self.header_digest = header_digest
        self.prefix = prefix
        self.recipients = recipients
        self._index = 0

    @property
    def records(self) -> int:
        return self._index

    def record(self, chunk: bytes | memoryview, final: bool) -> bytes:
        if self._index >= hard.MAX_CHUNK_COUNT:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        ciphertext = self.keys.seal_record(
            self.header_digest, self._index, final, chunk
        )
        self._index += 1
        return codec.encode_record(final, ciphertext)

    def __enter__(self) -> _SealState:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.keys.close()


def _plaintext_view(value: object) -> memoryview:
    if isinstance(value, str):
        raise TypeError("plaintext must be bytes; no implicit text encoding")
    if not isinstance(value, bytes | bytearray | memoryview):
        raise TypeError("plaintext must be bytes")
    return memoryview(value).cast("B")


def _envelope_bytes(value: object) -> bytes:
    if isinstance(value, Envelope):
        return value.data
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray | memoryview):
        return bytes(value)
    raise TypeError("envelope must be an Envelope or bytes")


def _sha256_identifier(*parts: bytes) -> str:
    digest = hashlib.sha256(b"\x00".join(parts)).hexdigest()
    return f"sha256:{digest}"


def _key_identifier_hash(key: KeyRef) -> str:
    return _sha256_identifier(
        key.provider_id.encode("utf-8"),
        key.key_id.encode("utf-8"),
        (key.version or "").encode("utf-8"),
    )


def _validate_sink(destination: object) -> TransactionalSink:
    if not isinstance(destination, TransactionalSink):
        raise TypeError("destination must implement TransactionalSink")
    size = destination.max_write_size
    if type(size) is not int or size < 1:
        raise TypeError("destination.max_write_size must be a positive integer")
    return destination


def _validate_source(source: object) -> BinaryIO:
    if not callable(getattr(source, "read", None)):
        raise TypeError("source must be a readable binary stream")
    return cast(BinaryIO, source)


def _validate_cancel(cancel: object) -> Callable[[], bool] | None:
    if cancel is None:
        return None
    if not callable(cancel):
        raise TypeError("cancel must be callable or None")
    return cast(Callable[[], bool], cancel)


def _collect_providers(
    provider: object,
    providers: object,
) -> Mapping[str, KeyProvider]:
    """Return the configured providers keyed by their unique identifiers."""
    if (provider is None) == (providers is None):
        raise TypeError("pass exactly one of provider or providers")
    if provider is not None:
        candidates: list[object] = [provider]
    else:
        if not isinstance(providers, Iterable):
            raise TypeError("providers must be an iterable of KeyProvider")
        candidates = list(providers)
        if not candidates:
            raise ValueError("providers must not be empty")
    configured: dict[str, KeyProvider] = {}
    for candidate in candidates:
        if not isinstance(candidate, KeyProvider):
            raise TypeError("provider must implement KeyProvider")
        provider_id = validate_provider_id(candidate.provider_id)
        if provider_id in configured:
            raise ValueError("provider identifiers must be unique")
        configured[provider_id] = candidate
    return configured


def _collect_recipient_keys(
    primary_key: object,
    additional_keys: object,
    providers: Mapping[str, KeyProvider],
) -> tuple[KeyRef, ...]:
    """Return the primary key followed by distinct additional keys."""
    if not isinstance(primary_key, KeyRef):
        raise TypeError("primary_key must be a KeyRef")
    if isinstance(additional_keys, KeyRef) or not isinstance(additional_keys, Iterable):
        raise TypeError("additional_keys must be an iterable of KeyRef")
    keys = [primary_key, *additional_keys]
    logical: set[tuple[str, str]] = set()
    for key in keys:
        if not isinstance(key, KeyRef):
            raise TypeError("additional_keys must contain only KeyRef values")
        if key.provider_id not in providers:
            raise ValueError("every recipient key must belong to a configured provider")
        identity = (key.provider_id, key.key_id)
        if identity in logical:
            raise ValueError("recipient keys must name distinct logical keys")
        logical.add(identity)
    return tuple(keys)


def _collect_decryption_keys(
    recipient_keys: tuple[KeyRef, ...],
    decryption_keys: object,
    providers: Mapping[str, KeyProvider],
) -> tuple[KeyRef, ...]:
    """Return every key ``open`` may unwrap with: recipients, then the extras."""
    if isinstance(decryption_keys, KeyRef) or not isinstance(decryption_keys, Iterable):
        raise TypeError("decryption_keys must be an iterable of KeyRef")
    extra = list(decryption_keys)
    if len(extra) > _MAX_DECRYPTION_KEYS:
        raise ValueError(f"at most {_MAX_DECRYPTION_KEYS} decryption keys")
    seen = {(key.provider_id, key.key_id, key.version) for key in recipient_keys}
    for key in extra:
        if not isinstance(key, KeyRef):
            raise TypeError("decryption_keys must contain only KeyRef values")
        if key.provider_id not in providers:
            raise ValueError(
                "every decryption key must belong to a configured provider"
            )
        identity = (key.provider_id, key.key_id, key.version)
        if identity in seen:
            raise ValueError("decryption keys must be distinct from all other keys")
        seen.add(identity)
    return (*recipient_keys, *extra)


def _names(key: KeyRef, recipient: codec.Recipient, canonical: str | None) -> bool:
    """Whether ``recipient`` is a wrap under the trusted ``key``."""
    return (
        key.provider_id == recipient.provider_id
        and (key.version is None or key.version == recipient.key_version)
        and recipient.key_id in (key.key_id, canonical)
    )


def _rotation_target(
    recipients: tuple[codec.Recipient, ...],
    destination: KeyRef,
) -> codec.Recipient | None:
    """Return the recipient holding another version of ``destination``."""
    for recipient in recipients:
        if (
            recipient.provider_id == destination.provider_id
            and recipient.key_id == destination.key_id
        ):
            return recipient
    return None


def _named_recipient(
    recipients: tuple[codec.Recipient, ...],
    key: KeyRef,
) -> codec.Recipient | None:
    """Return the recipient ``key`` names; a version, when given, must match."""
    for recipient in recipients:
        if (
            recipient.provider_id == key.provider_id
            and recipient.key_id == key.key_id
            and key.version in (None, recipient.key_version)
        ):
            return recipient
    return None


def _check_replace(replace: object) -> None:
    if replace is not None and not isinstance(replace, KeyRef):
        raise TypeError("replace must be a KeyRef or None")


def _replace_recipient(
    recipients: tuple[codec.Recipient, ...],
    replaced: codec.Recipient,
    replacement: codec.Recipient,
) -> tuple[codec.Recipient, ...]:
    """Swap one recipient for its replacement, keeping the rest in order."""
    result: list[codec.Recipient] = []
    seen: set[tuple[str, str, str]] = set()
    for recipient in recipients:
        candidate = replacement if recipient is replaced else recipient
        identity = (candidate.provider_id, candidate.key_id, candidate.key_version)
        if identity not in seen:
            seen.add(identity)
            result.append(candidate)
    return tuple(result)


def _range_source(value: object) -> codec.RangeSource:
    if isinstance(value, Envelope):
        return codec.BytesRangeSource(value.data)
    if isinstance(value, bytes):
        return codec.BytesRangeSource(value)
    if isinstance(value, bytearray | memoryview):
        return codec.BytesRangeSource(bytes(value))
    seekable = getattr(value, "seekable", None)
    if (
        not callable(getattr(value, "read", None))
        or not callable(seekable)
        or not seekable()
    ):
        raise TypeError(
            "source must be an envelope, bytes, or a seekable binary stream"
        )
    return codec.StreamRangeSource(cast(BinaryIO, value))


def _framed_records(
    source: codec.ByteSource | codec.StreamSource,
    header: codec.ProtectedHeader,
    limit: int,
    cancel: Callable[[], bool] | None,
) -> Iterator[tuple[bytes, bool, int]]:
    """Yield ``(record_header, final, ciphertext_length)`` for every record.

    This is the one place the record framing rules of specification 6.5 are
    enforced for sequential readers. The caller consumes exactly
    ``ciphertext_length`` bytes before asking for the next record; the end of
    input is checked only after the final record has been consumed.
    """
    index = 0
    total = 0
    while True:
        if cancel is not None and cancel():
            raise OperationalError(ErrorCode.CANCELLED)
        if index >= hard.MAX_CHUNK_COUNT:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        raw = source.read_exact(codec.RECORD_HEADER.size)
        record_type, length = codec.RECORD_HEADER.unpack(raw)
        final, length = codec.validate_record_header(
            record_type, length, header.chunk_size
        )
        plaintext_length = length - TAG_LENGTH
        if final and plaintext_length == 0 and index > 0:
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        total += plaintext_length
        if total > limit:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        if header.plaintext_length is not None and total > header.plaintext_length:
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        yield raw, final, length
        if final:
            break
        index += 1
    if header.plaintext_length is not None and total != header.plaintext_length:
        raise EnvelopeError(ErrorCode.FORMAT_INVALID)
    if not source.at_end():
        raise EnvelopeError(ErrorCode.TRAILING_DATA)


def _parse_limits(policy: Policy, max_plaintext: int) -> codec.ParseLimits:
    return codec.ParseLimits(
        max_header_bytes=policy.max_header_bytes,
        max_recipients=policy.max_recipients,
        max_recipient_entry_bytes=policy.max_recipient_entry_bytes,
        max_chunk_size=policy.max_chunk_size,
        max_plaintext_bytes=min(max_plaintext, hard.MAX_ONE_SHOT_PLAINTEXT),
    )


def _inspect(
    source: codec.ByteSource | codec.StreamSource,
    policy: Policy,
    on_prefix: Callable[[codec.EnvelopePrefix], None],
) -> tuple[codec.EnvelopePrefix, int, int]:
    prefix = codec.read_prefix(source, _parse_limits(policy, policy.max_stream_bytes))
    on_prefix(prefix)
    chunks, plaintext_size = Protector._walk_records(
        source, prefix, policy.max_stream_bytes
    )
    return prefix, chunks, plaintext_size


def inspect_envelope(
    source: Envelope | bytes | bytearray | memoryview | BinaryIO,
    *,
    policy: Policy | None = None,
) -> EnvelopeMetadata:
    """Return structural metadata without keys, providers, or authentication.

    The result is always ``not_verified``. ``source`` may be an envelope,
    bytes, or a readable binary stream, which is read once in bounded pieces
    so that inspecting a large envelope does not load it into memory. The
    policy (default ``Policy()``) bounds what is parsed.
    """
    effective = Policy() if policy is None else policy
    if not isinstance(effective, Policy):
        raise TypeError("policy must be a Policy")
    if isinstance(source, Envelope | bytes | bytearray | memoryview):
        data = _envelope_bytes(source)
        prefix, chunks, plaintext_size = _inspect(
            codec.ByteSource(data), effective, lambda _: None
        )
        ciphertext_size = len(data)
    else:
        reader = codec.StreamSource(_validate_source(source))
        prefix, chunks, plaintext_size = _inspect(reader, effective, lambda _: None)
        ciphertext_size = reader.offset
    return Protector._metadata(
        prefix.header,
        prefix.recipients,
        plaintext_size=plaintext_size,
        ciphertext_size=ciphertext_size,
        chunk_count=chunks,
        status=AuthenticationStatus.NOT_VERIFIED,
    )


def _sink_call(call: Callable[[], None]) -> None:
    """Run one method of a caller's sink, typing what it raises.

    SDK errors pass unchanged. Anything else becomes a redacted
    ``OperationalError(IO_FAILED)``, so a caller catching
    ``CryptographySuiteError`` sees the failure and nothing the sink put in
    its message, such as a path, reaches a log through the SDK (Codex review
    of #198).
    """
    try:
        call()
    except CryptographySuiteError:
        raise
    except Exception:
        raise OperationalError(ErrorCode.IO_FAILED) from None


def _write_all(destination: TransactionalSink, data: bytes) -> None:
    limit = destination.max_write_size
    for offset in range(0, len(data), limit):
        _sink_call(partial(destination.write, data[offset : offset + limit]))


def _abort_quietly(destination: TransactionalSink) -> None:
    # The original failure is the one the caller needs; abort is idempotent,
    # so a caller can call it again to observe a cleanup failure.
    with contextlib.suppress(Exception):
        destination.abort()


class Protector:
    """Seal and open envelopes with explicit providers and a policy.

    Every sealed envelope carries one recipient per configured recipient key:
    the ``primary_key`` first, then each of ``additional_keys`` (for example a
    second region's KMS key or an offline recovery key).

    Opening, rewrapping, and range reads unwrap only with *trusted* keys: the
    recipient keys and any ``decryption_keys`` (for example a key retired from
    sealing whose envelopes must stay readable). An envelope recipient that
    names any other key is never sent to a provider, even one the provider's
    credentials could use, so an envelope made under a key the caller does not
    trust is not accepted as authentic (RFC-0031). A trusted key given by alias
    is matched through the provider's canonical identifier, such as the key ARN
    an AWS alias names; that resolution is cached for five minutes.

    Args:
        policy: The limits and permissions every operation is checked against.
        primary_key: The first recipient of every sealed envelope.
        provider: The provider that owns the keys, when there is only one.
        providers: Several providers, each with a distinct ``provider_id``.
            Give exactly one of ``provider`` and ``providers``.
        additional_keys: Further recipients of every sealed envelope, such as
            an escrow key, a second region, or a quorum.
        decryption_keys: Keys trusted for opening and rewrapping only, never
            for sealing, such as a retired primary key.
        audit_sink: Receives secret-free events as each operation starts
            and ends; required when ``policy.audit_required`` is set.

    Raises:
        PolicyError: The policy does not allow a provider or this many
            recipients, requires an audit sink that is missing, or requires a
            FIPS-mode backend that is not active.
        TypeError: An argument has the wrong type.
        ValueError: The keys and providers do not match each other.

    A ``Protector`` is immutable after construction and safe to share between
    threads.
    """

    def __init__(
        self,
        *,
        policy: Policy,
        primary_key: KeyRef,
        provider: KeyProvider | None = None,
        providers: Iterable[KeyProvider] | None = None,
        additional_keys: Iterable[KeyRef] = (),
        decryption_keys: Iterable[KeyRef] = (),
        audit_sink: AuditSink | None = None,
    ) -> None:
        if not isinstance(policy, Policy):
            raise TypeError("policy must be a Policy")
        configured = _collect_providers(provider, providers)
        recipient_keys = _collect_recipient_keys(
            primary_key, additional_keys, configured
        )
        trusted_keys = _collect_decryption_keys(
            recipient_keys, decryption_keys, configured
        )
        if audit_sink is not None and not isinstance(audit_sink, AuditSink):
            raise TypeError("audit_sink must implement AuditSink")
        if not all(policy.permits_provider(item) for item in configured):
            raise PolicyError(ErrorCode.POLICY_DENIED)
        if len(recipient_keys) > policy.max_recipients:
            raise PolicyError(ErrorCode.POLICY_DENIED)
        if policy.audit_required and audit_sink is None:
            raise PolicyError(ErrorCode.POLICY_INVALID)
        # RFC-0027: a FIPS policy runs only on a FIPS-mode backend.
        if policy.require_fips_backend and not fips_backend_active():
            raise PolicyError(ErrorCode.POLICY_DENIED)
        self._providers = configured
        self._policy = policy
        self._recipient_keys = recipient_keys
        self._trusted_keys = trusted_keys
        self._canonical: dict[KeyRef, tuple[str, float]] = {}
        self._canonical_lock = threading.Lock()
        self._audit_sink = audit_sink

    @property
    def policy(self) -> Policy:
        """The policy every operation of this protector is checked against."""
        return self._policy

    def __repr__(self) -> str:
        return (
            f"Protector(provider_ids={tuple(self._providers)!r}, "
            f"policy_id={self._policy.policy_id!r})"
        )

    # ------------------------------------------------------------------
    # Public operations

    def seal(
        self,
        plaintext: bytes | bytearray | memoryview,
        *,
        context: EncryptionContext,
    ) -> Envelope:
        """Encrypt ``plaintext`` into a new envelope bound to ``context``.

        A fresh data key encrypts the plaintext, and every recipient key wraps
        it, the primary key first. If any recipient key cannot be resolved or
        cannot wrap, no envelope is returned: a missing escrow recipient would
        otherwise surface only during an incident.

        Args:
            plaintext: Up to ``policy.max_plaintext_bytes`` bytes. Use
                :meth:`seal_stream` for larger data.
            context: Authenticated, never stored; :meth:`open` needs the same
                context.

        Returns:
            The envelope. It is not secret; store it anywhere.

        Raises:
            EnvelopeError: The plaintext or context exceeds a policy limit.
            PolicyError: The context lacks a required key, or a recipient's
                key or algorithm is not allowed.
            ProviderError: A key service failed after the policy's retries.
        """
        data = _plaintext_view(plaintext)
        if len(data) > self._policy.max_plaintext_bytes:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)

        def body(operation: _Operation) -> Envelope:
            encoded_context = self._context_bytes(context)
            state = self._begin_seal(
                operation,
                encoded_context,
                profile=codec.PROFILE_ONE_SHOT,
                plaintext_length=len(data),
            )
            with state:
                parts = [state.prefix]
                chunk_size = state.header.chunk_size
                if not data:
                    parts.append(state.record(b"", True))
                for offset in range(0, len(data), chunk_size):
                    end = offset + chunk_size
                    parts.append(state.record(data[offset:end], end >= len(data)))
            return Envelope(b"".join(parts))

        return self._run("seal", body)

    def open(
        self,
        envelope: Envelope | bytes | bytearray | memoryview,
        *,
        context: EncryptionContext,
    ) -> bytes:
        """Verify ``envelope`` completely and return its plaintext.

        Only recipients that name a trusted key are unwrapped, in envelope
        order; a recipient whose key is disabled or unreachable falls back to
        the next one. Nothing is returned until every record and the end of
        the envelope have been authenticated.

        Args:
            envelope: An :class:`Envelope` or its bytes.
            context: The context the envelope was sealed with.

        Returns:
            The plaintext.

        Raises:
            AuthenticationError: The envelope was changed, truncated, or
                extended, or no trusted key opens it.
            ContextMismatchError: The context differs from the sealing one.
                Its message is the same as an authentication failure's.
            EnvelopeError: The envelope is malformed, unsupported, or over a
                policy limit.
            ProviderError: No recipient names a trusted key
                (``KEY_NOT_FOUND``), or a key service failed.
        """
        data = _envelope_bytes(envelope)

        def body(operation: _Operation) -> bytes:
            encoded_context = self._context_bytes(context)
            source = codec.ByteSource(data)
            limit = self._policy.max_plaintext_bytes
            prefix = codec.read_prefix(source, self._limits(limit))
            operation.message_id = prefix.header.message_id
            keys = self._unwrap(prefix, operation)
            with keys:
                self._verify_bindings(keys, prefix, encoded_context)
                return b"".join(
                    self._decrypt_records(source, prefix, keys, limit, None)
                )

        return self._run("open", body)

    def inspect(
        self, envelope: Envelope | bytes | bytearray | memoryview
    ) -> EnvelopeMetadata:
        """Describe ``envelope`` without keys, provider calls, or decryption.

        The structure and record framing are checked, but nothing is
        authenticated, so the result is marked ``not_verified``. It never
        contains plaintext or context values; the context appears only as an
        opaque commitment identifier.

        Raises:
            EnvelopeError: The envelope is malformed, unsupported, or over a
                policy limit.
        """
        data = _envelope_bytes(envelope)

        def body(operation: _Operation) -> EnvelopeMetadata:
            def on_prefix(prefix: codec.EnvelopePrefix) -> None:
                operation.message_id = prefix.header.message_id

            prefix, chunks, plaintext_size = _inspect(
                codec.ByteSource(data), self._policy, on_prefix
            )
            return self._metadata(
                prefix.header,
                prefix.recipients,
                plaintext_size=plaintext_size,
                ciphertext_size=len(data),
                chunk_count=chunks,
                status=AuthenticationStatus.NOT_VERIFIED,
            )

        return self._run("inspect", body)

    def rewrap(
        self,
        envelope: Envelope | bytes | bytearray | memoryview,
        *,
        destination_key: KeyRef,
        replace: KeyRef | None = None,
    ) -> Envelope:
        """Move ``envelope`` to ``destination_key`` without re-encrypting it.

        A trusted key unwraps the data key, which is wrapped again for the
        destination, replacing one recipient:

        * the recipient ``replace`` names, when it is given (RFC-0032);
        * otherwise the recipient for the destination's logical key, when the
          envelope has one (rotation to a new version);
        * otherwise the first recipient, which the sealer always writes as
          its primary (migration to another key). Which recipient unwrapped
          does not matter, so the result never depends on which key service
          was available (RFC-0035 CORE-5).

        Every other recipient is kept, and every record byte is copied
        unchanged. Rewrapping to a version the envelope already holds returns
        it unchanged, so a rewrap job can be rerun. Name the recipient with
        ``replace`` whenever it is not the primary key, for example to move
        an escrow recipient to an escrow key with a new name.

        No context is needed, because the content is not decrypted. Its
        authentication is preserved, not reverified: use :meth:`open` to
        verify the content.

        Args:
            envelope: An :class:`Envelope` or its bytes.
            destination_key: A key of a configured provider. Without a
                version, the provider's current version is used.
            replace: The recipient to replace, by provider and key name, and
                by version when one is given. If the envelope already holds
                the destination and not this recipient, it is returned
                unchanged; if it holds both, this recipient is removed.

        Raises:
            AuthenticationError: No trusted key opens the envelope, or its
                recipient section was changed.
            EnvelopeError: The envelope is malformed or over a policy limit.
            PolicyError: The destination's algorithm is not allowed, or
                another recipient already holds a different version of the
                destination's key (``POLICY_DENIED``).
            ProviderError: The destination belongs to no configured provider
                (``CAPABILITY_UNSUPPORTED``), no recipient names a trusted key
                or the one ``replace`` names (``KEY_NOT_FOUND``), or a key
                service failed.
        """
        data = _envelope_bytes(envelope)
        self._check_destination(destination_key)
        _check_replace(replace)

        def body(operation: _Operation) -> Envelope:
            source = codec.ByteSource(data)
            prefix = codec.read_prefix(
                source, self._limits(self._policy.max_stream_bytes)
            )
            operation.message_id = prefix.header.message_id
            target = self._resolve_wrap_key(destination_key, operation)
            recipients, mac = self._rewrapped_recipients(
                prefix, target, operation, replace
            )
            # The records are walked only for an envelope whose recipients
            # verified, so one that names no trusted key costs no record work
            # (RFC-0035 CORE-3); nothing is returned before they are checked.
            self._walk_records(source, prefix, self._policy.max_stream_bytes)
            if recipients is prefix.recipients:
                return Envelope(data)
            section = codec.encode_recipients_section(recipients, mac)
            return Envelope(
                codec.assemble_prefix(prefix.protected_bytes, section)
                + data[prefix.prefix_length :]
            )

        return self._run("rewrap", body)

    def rewrap_stream(
        self,
        source: BinaryIO,
        destination: TransactionalSink,
        *,
        destination_key: KeyRef,
        replace: KeyRef | None = None,
        cancel: Callable[[], bool] | None = None,
    ) -> EnvelopeMetadata:
        """Rewrap an envelope of any size from a stream into a sink.

        The recipient replaced is chosen as for :meth:`rewrap`, including
        ``replace``. Only the recipient section changes; every record is
        copied unchanged while its framing is checked, so a multi-gigabyte
        archive is rewrapped in bounded memory. Any failure, including a
        framing error after the new recipients were written, aborts the sink.
        Content authentication is preserved, not reverified.
        """
        reader_stream = _validate_source(source)
        sink = _validate_sink(destination)
        check_cancel = _validate_cancel(cancel)
        self._check_destination(destination_key)
        _check_replace(replace)

        def body(operation: _Operation) -> EnvelopeMetadata:
            try:
                reader = codec.StreamSource(reader_stream)
                limit = self._policy.max_stream_bytes
                prefix = codec.read_prefix(reader, self._limits(limit))
                operation.message_id = prefix.header.message_id
                self._check_cancel(check_cancel)
                target = self._resolve_wrap_key(destination_key, operation)
                recipients, mac = self._rewrapped_recipients(
                    prefix, target, operation, replace
                )
                section = codec.encode_recipients_section(recipients, mac)
                new_prefix = codec.assemble_prefix(prefix.protected_bytes, section)
                _write_all(sink, new_prefix)
                written = len(new_prefix)
                chunks = 0
                total = 0
                for raw, _, length in _framed_records(
                    reader, prefix.header, limit, check_cancel
                ):
                    _write_all(sink, raw + reader.read_exact(length))
                    written += len(raw) + length
                    chunks += 1
                    total += length - TAG_LENGTH
                self._check_cancel(check_cancel)
                self._commit(operation, sink)
                return self._metadata(
                    prefix.header,
                    recipients,
                    plaintext_size=total,
                    ciphertext_size=written,
                    chunk_count=chunks,
                    status=AuthenticationStatus.PRESERVED_NOT_REVERIFIED,
                )
            except BaseException:
                _abort_quietly(sink)
                raise

        return self._run("rewrap_stream", body, check_cancel)

    def _check_destination(self, destination_key: object) -> None:
        if not isinstance(destination_key, KeyRef):
            raise TypeError("destination_key must be a KeyRef")
        if destination_key.provider_id not in self._providers:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)

    def _rewrapped_recipients(
        self,
        prefix: codec.EnvelopePrefix,
        target: KeyRef,
        operation: _Operation,
        replace: KeyRef | None,
    ) -> tuple[tuple[codec.Recipient, ...], bytes]:
        """Return the recipients and MAC after rewrapping to ``target``.

        The parsed recipients are returned unchanged (the same tuple) when the
        envelope already holds ``target``'s immutable version.
        """
        holder = _rotation_target(prefix.recipients, target)
        holds_target = holder is not None and holder.key_version == target.version
        named: codec.Recipient | None = None
        if replace is not None:
            # Decided before any key is used, so a request that cannot apply
            # to this envelope makes no provider call.
            named = _named_recipient(prefix.recipients, replace)
            if named is None and not holds_target:
                raise ProviderError(ErrorCode.KEY_NOT_FOUND)
            if named is not None and holder not in (None, named) and not holds_target:
                # Two versions of one logical key in one envelope.
                raise PolicyError(ErrorCode.POLICY_DENIED)
        dek, keys, _ = self._unwrap_with_dek(prefix, operation)
        operation.key = target
        with dek, keys:
            self._verify_recipients(keys, prefix)
            if named is not None and holder is not None and holder is not named:
                # The destination is already a recipient: the named one is
                # removed, and nothing is wrapped again.
                if not self._policy.permits_wrapping_algorithm(
                    holder.wrapping_algorithm
                ):
                    raise PolicyError(ErrorCode.POLICY_DENIED)
                remaining = tuple(
                    recipient
                    for recipient in prefix.recipients
                    if recipient is not named
                )
                mac = keys.recipients_mac(
                    prefix.header_digest, codec.encode_recipient_list(remaining)
                )
                return remaining, mac
            # Rotation replaces the entry for the same logical key, and
            # migration replaces the first entry, the primary, unless the
            # caller named the recipient to replace. Neither depends on which
            # recipient unwrapped, so an escrow recipient that had to unwrap,
            # because the primary's key service was down, is never dropped.
            replaced = named or holder or prefix.recipients[0]
            if (
                replaced.provider_id == target.provider_id
                and replaced.key_id == target.key_id
                and replaced.key_version == target.version
            ):
                # Asking for a destination the policy does not approve is
                # refused even when the envelope already holds it.
                if not self._policy.permits_wrapping_algorithm(
                    replaced.wrapping_algorithm
                ):
                    raise PolicyError(ErrorCode.POLICY_DENIED)
                return prefix.recipients, prefix.recipients_mac
            replacement = self._wrap(dek, target, prefix.protected_bytes, operation)
            # Replacement never adds an entry, so the parsed count bound
            # still holds.
            recipients = _replace_recipient(prefix.recipients, replaced, replacement)
            mac = keys.recipients_mac(
                prefix.header_digest, codec.encode_recipient_list(recipients)
            )
        return recipients, mac

    def seal_stream(
        self,
        source: BinaryIO,
        destination: TransactionalSink,
        *,
        context: EncryptionContext,
        cancel: Callable[[], bool] | None = None,
    ) -> EnvelopeMetadata:
        """Encrypt ``source`` into ``destination`` in bounded memory.

        The plaintext is read in ``policy.chunk_size`` records, up to
        ``policy.max_stream_bytes``. The sink is committed only after the
        final record is written, and any failure, including cancellation,
        aborts it, so a partial envelope is never published.

        Args:
            source: A readable binary stream.
            destination: A :class:`~cryptography_suite.streaming.TransactionalSink`,
                such as :func:`~cryptography_suite.streaming.file_sink`.
            context: Authenticated, never stored.
            cancel: Polled between records; returning ``True`` stops the
                operation with ``CANCELLED``.

        Returns:
            Metadata of the envelope written.

        Raises:
            EnvelopeError: The stream exceeds ``policy.max_stream_bytes``.
            OperationalError: Reading, writing, or committing failed, or the
                operation was cancelled.
            PolicyError: The context lacks a required key.
            ProviderError: A key service failed after the policy's retries.
        """
        reader_stream = _validate_source(source)
        sink = _validate_sink(destination)
        check_cancel = _validate_cancel(cancel)

        def body(operation: _Operation) -> EnvelopeMetadata:
            try:
                encoded_context = self._context_bytes(context)
                self._check_cancel(check_cancel)
                state = self._begin_seal(
                    operation,
                    encoded_context,
                    profile=codec.PROFILE_STREAMING,
                    plaintext_length=None,
                )
                with state:
                    reader = codec.StreamSource(reader_stream)
                    chunk_size = state.header.chunk_size
                    _write_all(sink, state.prefix)
                    written = len(state.prefix)
                    total = 0
                    current = reader.read_up_to(chunk_size)
                    while True:
                        self._check_cancel(check_cancel)
                        following = (
                            reader.read_up_to(chunk_size)
                            if len(current) == chunk_size
                            else b""
                        )
                        final = not following
                        total += len(current)
                        if total > self._policy.max_stream_bytes:
                            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
                        record = state.record(current, final)
                        _write_all(sink, record)
                        written += len(record)
                        if final:
                            break
                        current = following
                    self._check_cancel(check_cancel)
                    self._commit(operation, sink)
                    return self._metadata(
                        state.header,
                        (),
                        plaintext_size=total,
                        ciphertext_size=written,
                        chunk_count=state.records,
                        status=AuthenticationStatus.NOT_VERIFIED,
                        keys=state.recipients,
                    )
            except BaseException:
                _abort_quietly(sink)
                raise

        return self._run("seal_stream", body, check_cancel)

    def open_stream(
        self,
        source: BinaryIO,
        destination: TransactionalSink,
        *,
        context: EncryptionContext,
        cancel: Callable[[], bool] | None = None,
    ) -> EnvelopeMetadata:
        """Verify and decrypt ``source`` into ``destination``.

        Each record is authenticated before its plaintext is written, and the
        sink is committed only after the final record and the end of the
        input verify. A tampered, truncated, or extended envelope aborts the
        sink, so no unauthenticated plaintext is ever published.

        Args:
            source: A readable binary stream holding the envelope.
            destination: A :class:`~cryptography_suite.streaming.TransactionalSink`.
            context: The context the envelope was sealed with.
            cancel: Polled between records; returning ``True`` stops the
                operation with ``CANCELLED``.

        Returns:
            Metadata of the envelope, marked ``verified``.

        Raises:
            AuthenticationError, ContextMismatchError, EnvelopeError,
            ProviderError: As for :meth:`open`.
            OperationalError: Reading, writing, or committing failed, or the
                operation was cancelled.
        """
        reader_stream = _validate_source(source)
        sink = _validate_sink(destination)
        check_cancel = _validate_cancel(cancel)

        def body(operation: _Operation) -> EnvelopeMetadata:
            try:
                encoded_context = self._context_bytes(context)
                reader = codec.StreamSource(reader_stream)
                limit = self._policy.max_stream_bytes
                prefix = codec.read_prefix(reader, self._limits(limit))
                operation.message_id = prefix.header.message_id
                self._check_cancel(check_cancel)
                keys = self._unwrap(prefix, operation)
                total = 0
                chunks = 0
                with keys:
                    self._verify_bindings(keys, prefix, encoded_context)
                    for chunk in self._decrypt_records(
                        reader, prefix, keys, limit, check_cancel
                    ):
                        _write_all(sink, chunk)
                        total += len(chunk)
                        chunks += 1
                self._check_cancel(check_cancel)
                self._commit(operation, sink)
                return self._metadata(
                    prefix.header,
                    prefix.recipients,
                    plaintext_size=total,
                    ciphertext_size=reader.offset,
                    chunk_count=chunks,
                    status=AuthenticationStatus.VERIFIED,
                )
            except BaseException:
                _abort_quietly(sink)
                raise

        return self._run("open_stream", body, check_cancel)

    def open_range(
        self,
        source: Envelope | bytes | bytearray | memoryview | BinaryIO,
        *,
        offset: int,
        length: int,
        context: EncryptionContext,
    ) -> bytes:
        """Return up to ``length`` authenticated plaintext bytes from ``offset``.

        Only the records that cover the range are read and authenticated, so
        reading part of a large object (for example through an object store's
        ranged reads behind a seekable file object) costs a few records, not
        the whole envelope. Every returned byte is authenticated together
        with its position. A range that extends past the end returns the
        bytes up to the end, and that end is authenticated by the final
        record. Records outside the range are not read, so this does not prove
        that the rest of the envelope is intact; ``open`` and ``open_stream``
        verify everything.
        """
        for name, value in (("offset", offset), ("length", length)):
            if type(value) is not int:
                raise TypeError(f"{name} must be an integer")
            if value < 0:
                raise ValueError(f"{name} must not be negative")
        if length > self._policy.max_plaintext_bytes:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        reader = _range_source(source)

        def body(operation: _Operation) -> bytes:
            encoded_context = self._context_bytes(context)
            prefix = codec.read_prefix(
                reader.prefix_source(),
                self._limits(self._policy.max_stream_bytes),
            )
            operation.message_id = prefix.header.message_id
            layout = codec.record_layout(prefix, reader.size)
            if layout.plaintext_size > self._policy.max_stream_bytes:
                raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
            keys = self._unwrap(prefix, operation)
            with keys:
                self._verify_bindings(keys, prefix, encoded_context)
                return self._read_range(
                    reader, prefix, layout, keys, offset=offset, length=length
                )

        return self._run("open_range", body)

    # ------------------------------------------------------------------
    # Operation framing and audit

    def _run(
        self,
        name: str,
        body: Callable[[_Operation], T],
        cancel: Callable[[], bool] | None = None,
    ) -> T:
        # Audit tokens must start with a letter; a type prefix also makes the
        # identifiers self-describing in logs.
        operation_id = "op_" + secrets.token_hex(16)
        deadline = datetime.now(UTC) + timedelta(
            milliseconds=self._policy.provider_timeout_ms
        )
        operation = _Operation(
            name=name,
            operation_id=operation_id,
            request=ProviderRequest(
                deadline=deadline,
                cancel=cancel,
                operation_id=operation_id,
                idempotency_key="idem_" + secrets.token_hex(16),
            ),
            cancel=cancel,
        )
        self._emit(operation, "started")
        try:
            result = body(operation)
        except CryptographySuiteError as error:
            self._emit(operation, "failed", error=error, required=False)
            raise
        except Exception:
            self._emit(
                operation,
                "failed",
                error=OperationalError(ErrorCode.INTERNAL_ERROR),
                required=False,
            )
            raise
        if not operation.recorded:
            self._emit(operation, "succeeded")
        return result

    def _commit(self, operation: _Operation, sink: TransactionalSink) -> None:
        """Record success, then publish (RFC-0035 CORE-2, MIG-6).

        When the policy requires auditing and the event cannot be recorded,
        this raises before anything is published, and the caller aborts the
        sink. A publication that fails after the event is recorded is
        recorded as failed under the same operation.
        """
        self._emit(operation, "succeeded")
        operation.recorded = True
        _sink_call(sink.commit)

    def _emit(
        self,
        operation: _Operation,
        outcome: str,
        *,
        error: CryptographySuiteError | None = None,
        required: bool = True,
    ) -> None:
        sink = self._audit_sink
        if sink is None:
            return
        try:
            event = AuditEvent(
                schema_version=_AUDIT_SCHEMA,
                event_id="evt_" + secrets.token_hex(16),
                occurred_at=datetime.now(UTC),
                operation_id=operation.operation_id,
                event_type=f"{operation.name}.{outcome}",
                outcome=outcome,
                policy_id=self._policy.policy_id,
                error_code=None if error is None else error.code,
                component_id=_COMPONENT_ID,
                provider_id=(
                    self._recipient_keys[0].provider_id
                    if operation.key is None
                    else operation.key.provider_id
                ),
                key_identifier_hash=(
                    None
                    if operation.key is None
                    else _key_identifier_hash(operation.key)
                ),
                envelope_identifier_hash=(
                    None
                    if operation.message_id is None
                    else _sha256_identifier(operation.message_id)
                ),
            )
            sink.emit(event)
        except Exception:
            if required and self._policy.audit_required:
                raise OperationalError(ErrorCode.IO_FAILED) from None

    @staticmethod
    def _check_cancel(cancel: Callable[[], bool] | None) -> None:
        if cancel is not None and cancel():
            raise OperationalError(ErrorCode.CANCELLED)

    # ------------------------------------------------------------------
    # Policy and context

    def _limits(self, max_plaintext: int) -> codec.ParseLimits:
        return _parse_limits(self._policy, max_plaintext)

    def _context_bytes(self, context: EncryptionContext) -> bytes:
        if not isinstance(context, EncryptionContext):
            raise TypeError("context must be an EncryptionContext")
        if not self._policy.required_context_keys.issubset(context.keys()):
            raise PolicyError(ErrorCode.POLICY_DENIED)
        encoded = canonical_context_bytes(context)
        if len(encoded) > self._policy.max_context_bytes:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        return encoded

    # ------------------------------------------------------------------
    # Provider interaction

    def _call(
        self,
        operation: _Operation,
        call: Callable[[], T],
        request: ProviderRequest | None = None,
    ) -> T:
        return call_with_retry(
            call,
            attempts=self._policy.provider_max_attempts,
            deadline=(request or operation.request).deadline,
            cancel=operation.cancel,
        )

    @staticmethod
    def _candidate_request(operation: _Operation, untried: int) -> ProviderRequest:
        """A request whose deadline leaves time for the other candidates.

        The operation's remaining time is shared equally by the ``untried``
        candidates, this one included, so a key service that hangs until the
        deadline cannot use up the time an escrow recipient needs
        (RFC-0035 CORE-1). A candidate that finishes early leaves more for
        the next; the operation's own deadline is never extended.
        """
        request = operation.request
        if request.deadline is None or untried <= 1:
            return request
        # Past the deadline, the share is past it too, and the call is
        # refused as a timeout before anything is asked.
        now = datetime.now(UTC)
        return replace(request, deadline=now + (request.deadline - now) / untried)

    def _resolve_wrap_key(self, key: KeyRef, operation: _Operation) -> KeyRef:
        provider = self._providers[key.provider_id]
        description = self._call(
            operation,
            lambda: provider.describe_key(key, request=operation.request),
        )
        if not isinstance(description, KeyDescription):
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        resolved = description.key
        if resolved.provider_id != key.provider_id or resolved.version is None:
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        if key.version is not None and resolved.version != key.version:
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        if description.state is not ProviderKeyState.ENABLED:
            raise PolicyError(ErrorCode.KEY_STATE_DENIED)
        if KeyCapability.WRAP not in description.capabilities:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        return resolved

    def _wrap(
        self,
        dek: SecretBytes,
        key: KeyRef,
        binding: bytes,
        operation: _Operation,
    ) -> codec.Recipient:
        provider = self._providers[key.provider_id]
        wrapped = self._call(
            operation,
            lambda: provider.wrap_data_key(
                dek,
                key=key,
                binding=binding,
                request=operation.request,
            ),
        )
        if (
            not isinstance(wrapped, WrappedKey)
            or wrapped.provider_id != key.provider_id
            or wrapped.key_id != key.key_id
            or wrapped.version != key.version
        ):
            raise ProviderError(ErrorCode.KEY_VERSION_STALE)
        # No envelope carries a recipient the policy does not approve.
        if not self._policy.permits_wrapping_algorithm(wrapped.wrapping_algorithm):
            raise PolicyError(ErrorCode.POLICY_DENIED)
        recipient = codec.Recipient.from_wrapped_key(wrapped)
        entry_size = len(cbor.encode(recipient.to_cbor_map()))
        if entry_size > self._policy.max_recipient_entry_bytes:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        return recipient

    def _unwrap(self, prefix: codec.EnvelopePrefix, operation: _Operation) -> SuiteKeys:
        dek, keys, _ = self._unwrap_with_dek(prefix, operation)
        dek.close()
        return keys

    def _unwrap_with_dek(
        self,
        prefix: codec.EnvelopePrefix,
        operation: _Operation,
    ) -> tuple[SecretBytes, SuiteKeys, codec.Recipient]:
        trusted, resolution_failure = self._trusted_recipients(prefix, operation)
        candidates = [
            recipient
            for recipient in trusted
            if self._policy.permits_wrapping_algorithm(recipient.wrapping_algorithm)
        ]
        if not candidates:
            if trusted:
                raise PolicyError(ErrorCode.POLICY_DENIED)
            if resolution_failure is not None:
                raise resolution_failure
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        failure: CryptographySuiteError = ProviderError(ErrorCode.KEY_NOT_FOUND)
        attempted: set[tuple[str, str, str]] = set()
        distinct = len(
            {
                (recipient.provider_id, recipient.key_id, recipient.key_version)
                for recipient in candidates
            }
        )
        for recipient in candidates:
            # A key version is asked at most once, however many entries name
            # it, so one envelope cannot multiply key-service calls.
            identity = (recipient.provider_id, recipient.key_id, recipient.key_version)
            if identity in attempted:
                continue
            request = self._candidate_request(operation, distinct - len(attempted))
            attempted.add(identity)
            # The codec validates every field with rules at least as strict as
            # WrappedKey's, so this conversion cannot fail.
            wrapped = recipient.to_wrapped_key()
            operation.key = KeyRef(
                recipient.provider_id, recipient.key_id, recipient.key_version
            )
            try:
                secret = self._call(
                    operation,
                    partial(
                        self._providers[recipient.provider_id].unwrap_data_key,
                        wrapped,
                        binding=prefix.protected_bytes,
                        request=request,
                    ),
                    request,
                )
            except (AuthenticationError, ProviderError) as error:
                failure = error
                continue
            except PolicyError as error:
                # A disabled or destroyed key version is exactly the disaster
                # an escrow recipient exists for; any other policy refusal is
                # final.
                if error.code is not ErrorCode.KEY_STATE_DENIED:
                    raise
                failure = error
                continue
            dek = self._adopt_secret(secret)
            view = dek.readonly_view()
            try:
                keys = SuiteKeys(view, prefix.header.message_id)
            finally:
                view.release()
            try:
                keys.verify_key_commitment(prefix.header.key_commitment)
            except RecordAuthenticationError:
                keys.close()
                dek.close()
                failure = AuthenticationError()
                continue
            return dek, keys, recipient
        raise failure

    def _trusted_recipients(
        self, prefix: codec.EnvelopePrefix, operation: _Operation
    ) -> tuple[list[codec.Recipient], CryptographySuiteError | None]:
        """The envelope's recipients that name a trusted key, in order.

        Literal matches need no provider call. Only when a recipient of a
        configured provider matches no trusted key literally are that
        provider's trusted keys resolved to their canonical identifiers; a
        resolution failure is returned so it can be reported if nothing else
        is usable.
        """
        configured = [
            recipient
            for recipient in prefix.recipients
            if recipient.provider_id in self._providers
        ]
        unmatched = {
            recipient.provider_id
            for recipient in configured
            if not any(_names(key, recipient, None) for key in self._trusted_keys)
        }
        canonical: dict[KeyRef, str] = {}
        failure: CryptographySuiteError | None = None
        for key in self._trusted_keys:
            if key.provider_id not in unmatched:
                continue
            try:
                canonical[key] = self._canonical_key_id(key, operation)
            except CryptographySuiteError as error:
                failure = failure or error
        trusted = [
            recipient
            for recipient in configured
            if any(
                _names(key, recipient, canonical.get(key)) for key in self._trusted_keys
            )
        ]
        return trusted, failure

    def _canonical_key_id(self, key: KeyRef, operation: _Operation) -> str:
        now = time.monotonic()
        with self._canonical_lock:
            cached = self._canonical.get(key)
        if cached is not None and cached[1] > now:
            return cached[0]
        provider = self._providers[key.provider_id]
        description = self._call(
            operation,
            lambda: provider.describe_key(key, request=operation.request),
        )
        if (
            not isinstance(description, KeyDescription)
            or description.key.provider_id != key.provider_id
        ):
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        with self._canonical_lock:
            self._canonical[key] = (
                description.key.key_id,
                now + _RESOLUTION_TTL_SECONDS,
            )
        return description.key.key_id

    @staticmethod
    def _adopt_secret(secret: object) -> SecretBytes:
        if not isinstance(secret, SecretBuffer):
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
        try:
            view = secret.readonly_view()
            try:
                if len(view) != DEK_LENGTH:
                    raise AuthenticationError()
                return SecretBytes(view)
            finally:
                view.release()
        finally:
            secret.close()

    # ------------------------------------------------------------------
    # Envelope construction and verification

    def _begin_seal(
        self,
        operation: _Operation,
        encoded_context: bytes,
        *,
        profile: int,
        plaintext_length: int | None,
    ) -> _SealState:
        targets = tuple(
            self._resolve_wrap_key(key, operation) for key in self._recipient_keys
        )
        operation.key = targets[0]
        message_id = secrets.token_bytes(MESSAGE_ID_LENGTH)
        operation.message_id = message_id
        with SecretBytes.adopt(bytearray(secrets.token_bytes(DEK_LENGTH))) as dek:
            view = dek.readonly_view()
            try:
                keys = SuiteKeys(view, message_id)
            finally:
                view.release()
            try:
                header = codec.ProtectedHeader(
                    profile=profile,
                    suite_id=SUITE_1_ID,
                    message_id=message_id,
                    chunk_size=self._policy.chunk_size,
                    key_commitment=keys.key_commitment,
                    context_commitment=keys.context_commitment(encoded_context),
                    policy_id=self._policy.policy_id,
                    created_at=(
                        int(time.time()) if self._policy.record_creation_time else None
                    ),
                    plaintext_length=plaintext_length,
                )
                # Every header field is fixed-size or bounded (policy ids are at
                # most 128 characters), so the header stays below the smallest
                # permitted max_header_bytes (256) by construction.
                header_bytes = codec.encode_header(header)
                protected = codec.protected_bytes(profile, header_bytes)
                digest = codec.header_digest(protected)
                recipients = tuple(
                    self._wrap(dek, target, protected, operation) for target in targets
                )
                mac = keys.recipients_mac(
                    digest, codec.encode_recipient_list(recipients)
                )
                section = codec.encode_recipients_section(recipients, mac)
                prefix = codec.assemble_prefix(protected, section)
            except BaseException:
                keys.close()
                raise
        return _SealState(
            keys=keys,
            header=header,
            header_digest=digest,
            prefix=prefix,
            recipients=targets,
        )

    @staticmethod
    def _verify_recipients(keys: SuiteKeys, prefix: codec.EnvelopePrefix) -> None:
        try:
            keys.verify_recipients_mac(
                prefix.header_digest,
                codec.encode_recipient_list(prefix.recipients),
                prefix.recipients_mac,
            )
        except RecordAuthenticationError:
            raise AuthenticationError() from None

    def _verify_bindings(
        self,
        keys: SuiteKeys,
        prefix: codec.EnvelopePrefix,
        encoded_context: bytes,
    ) -> None:
        self._verify_recipients(keys, prefix)
        if not keys.context_matches(encoded_context, prefix.header.context_commitment):
            raise ContextMismatchError()

    @staticmethod
    def _decrypt_records(
        source: codec.ByteSource | codec.StreamSource,
        prefix: codec.EnvelopePrefix,
        keys: SuiteKeys,
        limit: int,
        cancel: Callable[[], bool] | None,
    ) -> Iterator[bytes]:
        records = _framed_records(source, prefix.header, limit, cancel)
        for index, (_, final, length) in enumerate(records):
            ciphertext = source.read_exact(length)
            try:
                plaintext = keys.open_record(
                    prefix.header_digest, index, final, ciphertext
                )
            except RecordAuthenticationError:
                raise AuthenticationError() from None
            yield plaintext

    @staticmethod
    def _read_range(
        reader: codec.RangeSource,
        prefix: codec.EnvelopePrefix,
        layout: codec.RecordLayout,
        keys: SuiteKeys,
        *,
        offset: int,
        length: int,
    ) -> bytes:
        chunk_size = layout.chunk_size
        end = min(offset + length, layout.plaintext_size)
        if offset < end:
            indices = range(offset // chunk_size, (end - 1) // chunk_size + 1)
        elif length > 0:
            # The request runs past the end: authenticate that end before
            # reporting it, so a truncated envelope cannot pass as short data.
            indices = range(layout.final_index, layout.final_index + 1)
        else:
            return b""
        parts: list[bytes] = []
        for index in indices:
            final, ciphertext = codec.read_record_at(reader, layout, index)
            try:
                plaintext = keys.open_record(
                    prefix.header_digest, index, final, ciphertext
                )
            except RecordAuthenticationError:
                raise AuthenticationError() from None
            start = index * chunk_size
            parts.append(plaintext[max(offset - start, 0) : end - start])
        return b"".join(parts)

    @staticmethod
    def _walk_records(
        source: codec.ByteSource | codec.StreamSource,
        prefix: codec.EnvelopePrefix,
        limit: int,
    ) -> tuple[int, int]:
        chunks = 0
        total = 0
        for _, _, length in _framed_records(source, prefix.header, limit, None):
            source.skip(length)
            chunks += 1
            total += length - TAG_LENGTH
        return chunks, total

    @staticmethod
    def _metadata(
        header: codec.ProtectedHeader,
        recipients: tuple[codec.Recipient, ...],
        *,
        plaintext_size: int | None,
        ciphertext_size: int,
        chunk_count: int,
        status: AuthenticationStatus,
        keys: tuple[KeyRef, ...] | None = None,
    ) -> EnvelopeMetadata:
        if keys is None:
            keys = tuple(
                KeyRef(item.provider_id, item.key_id, item.key_version)
                for item in recipients
            )
        commitment = base64.urlsafe_b64encode(header.context_commitment)
        return EnvelopeMetadata(
            format_name=codec.FORMAT_NAME,
            profile=codec.PROFILE_NAMES[header.profile],
            major_version=codec.MAJOR_VERSION,
            minor_version=header.minor_version,
            algorithm_suite=SUITE_1_NAME,
            recipients=keys,
            plaintext_size=plaintext_size,
            ciphertext_size=ciphertext_size,
            chunk_count=chunk_count,
            context_commitment_id=(
                _CONTEXT_COMMITMENT_PREFIX + commitment.rstrip(b"=").decode("ascii")
            ),
            # Epoch arithmetic, not fromtimestamp: the platform C library
            # cannot represent every valid created_at (up to year 9999), and
            # Windows raises OSError for large values.
            created_at=(
                None
                if header.created_at is None
                else _EPOCH + timedelta(seconds=header.created_at)
            ),
            critical_features=tuple(str(label) for label in header.critical),
            policy_id=header.policy_id,
            authentication_status=status,
        )


__all__ = ["Protector", "inspect_envelope"]
