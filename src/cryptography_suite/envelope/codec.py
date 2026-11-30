"""Envelope v4.0 wire format: preamble, protected header, recipients, records.

The normative definition is ``docs/v4/spec/envelope-format.md``. This module
only parses and serializes structure; it performs no provider call and no
decryption, and treats every input byte as attacker-controlled. Every length
is checked against the effective limits before the bytes it describes are
read.
"""

from __future__ import annotations

import hashlib
import io
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType
from typing import BinaryIO, Final, Protocol

from .._internal import cbor
from .._internal import limits as hard
from .._internal.validation import validate_provider_id
from ..errors import EnvelopeError, ErrorCode, OperationalError
from ..providers.models import WrappedKey
from .suites import COMMITMENT_LENGTH, MESSAGE_ID_LENGTH, SUITE_1_ID, TAG_LENGTH

MAGIC: Final = b"\x89CSE"
MAJOR_VERSION: Final = 4
MINOR_VERSION: Final = 0
PROFILE_ONE_SHOT: Final = 1
PROFILE_STREAMING: Final = 2
PROFILE_NAMES: Final = MappingProxyType(
    {PROFILE_ONE_SHOT: "one-shot", PROFILE_STREAMING: "streaming"}
)
FORMAT_NAME: Final = "cryptography-suite-envelope"

PREAMBLE: Final = struct.Struct(">4sBBBBII")
PROTECTED_PREAMBLE_LENGTH: Final = 12
RECORD_HEADER: Final = struct.Struct(">BI")
RECORD_NONFINAL: Final = 0
RECORD_FINAL: Final = 1

_MAX_TEXT_FIELD: Final = 2048
_MAX_METADATA_ENTRIES: Final = 32
_MAX_METADATA_TEXT: Final = 1024
_MAX_CREATED_AT: Final = 253_402_300_799  # 9999-12-31T23:59:59Z
_SKIP_PIECE: Final = 1024 * 1024


class HeaderLabel(IntEnum):
    SUITE = 1
    MESSAGE_ID = 2
    CHUNK_SIZE = 3
    KEY_COMMITMENT = 4
    CONTEXT_COMMITMENT = 5
    POLICY_ID = 6
    CRITICAL = 7
    CREATED_AT = 8
    PLAINTEXT_LENGTH = 9


class RecipientLabel(IntEnum):
    PROVIDER_ID = 1
    KEY_ID = 2
    KEY_VERSION = 3
    WRAPPING_ALGORITHM = 4
    WRAPPED_DEK = 5
    METADATA = 6


RECIPIENTS_LIST: Final = 1
RECIPIENTS_MAC: Final = 2
_KNOWN_HEADER_LABELS: Final = frozenset(int(label) for label in HeaderLabel)
_REQUIRED_HEADER_LABELS: Final = frozenset(
    int(label) for label in HeaderLabel if label <= HeaderLabel.CRITICAL
)
_REQUIRED_RECIPIENT_LABELS: Final = frozenset(
    int(label) for label in RecipientLabel if label != RecipientLabel.METADATA
)


def _invalid() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_INVALID)


def _limit() -> EnvelopeError:
    return EnvelopeError(ErrorCode.LIMIT_EXCEEDED)


def _unsupported() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED)


@dataclass(frozen=True)
class ParseLimits:
    """Effective ceilings: the policy value, never above the hard ceiling."""

    max_header_bytes: int
    max_recipients: int
    max_recipient_entry_bytes: int
    max_chunk_size: int
    max_plaintext_bytes: int

    def recipients_section_bound(self) -> int:
        return self.max_recipients * self.max_recipient_entry_bytes + 64


@dataclass(frozen=True)
class ProtectedHeader:
    profile: int
    suite_id: int
    message_id: bytes = field(repr=False)
    chunk_size: int
    key_commitment: bytes = field(repr=False)
    context_commitment: bytes = field(repr=False)
    policy_id: str
    critical: tuple[int, ...] = ()
    created_at: int | None = None
    plaintext_length: int | None = None
    minor_version: int = MINOR_VERSION

    def to_cbor_map(self) -> dict[cbor.CBORKey, object]:
        value: dict[cbor.CBORKey, object] = {
            HeaderLabel.SUITE: self.suite_id,
            HeaderLabel.MESSAGE_ID: self.message_id,
            HeaderLabel.CHUNK_SIZE: self.chunk_size,
            HeaderLabel.KEY_COMMITMENT: self.key_commitment,
            HeaderLabel.CONTEXT_COMMITMENT: self.context_commitment,
            HeaderLabel.POLICY_ID: self.policy_id,
            HeaderLabel.CRITICAL: list(self.critical),
        }
        if self.created_at is not None:
            value[HeaderLabel.CREATED_AT] = self.created_at
        if self.plaintext_length is not None:
            value[HeaderLabel.PLAINTEXT_LENGTH] = self.plaintext_length
        return {int(key): item for key, item in value.items()}


@dataclass(frozen=True)
class Recipient:
    provider_id: str
    key_id: str
    key_version: str
    wrapping_algorithm: str
    wrapped_dek: bytes = field(repr=False)
    metadata: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({}), repr=False
    )

    @classmethod
    def from_wrapped_key(cls, wrapped: WrappedKey) -> Recipient:
        return cls(
            provider_id=wrapped.provider_id,
            key_id=wrapped.key_id,
            key_version=wrapped.version,
            wrapping_algorithm=wrapped.wrapping_algorithm,
            wrapped_dek=wrapped.opaque_bytes,
            metadata=MappingProxyType(dict(wrapped.metadata)),
        )

    def to_wrapped_key(self) -> WrappedKey:
        return WrappedKey(
            provider_id=self.provider_id,
            key_id=self.key_id,
            version=self.key_version,
            wrapping_algorithm=self.wrapping_algorithm,
            opaque_bytes=self.wrapped_dek,
            metadata=dict(self.metadata),
        )

    def to_cbor_map(self) -> dict[cbor.CBORKey, object]:
        value: dict[cbor.CBORKey, object] = {
            int(RecipientLabel.PROVIDER_ID): self.provider_id,
            int(RecipientLabel.KEY_ID): self.key_id,
            int(RecipientLabel.KEY_VERSION): self.key_version,
            int(RecipientLabel.WRAPPING_ALGORITHM): self.wrapping_algorithm,
            int(RecipientLabel.WRAPPED_DEK): self.wrapped_dek,
        }
        if self.metadata:
            value[int(RecipientLabel.METADATA)] = dict(self.metadata)
        return value


@dataclass(frozen=True)
class EnvelopePrefix:
    """Everything before the first record, parsed and validated."""

    header: ProtectedHeader
    protected_bytes: bytes = field(repr=False)
    header_digest: bytes = field(repr=False)
    recipients: tuple[Recipient, ...]
    recipients_mac: bytes = field(repr=False)
    prefix_length: int


# --------------------------------------------------------------------------
# Byte sources


class ByteSource:
    """Exact reads over an in-memory envelope."""

    __slots__ = ("_data", "_offset")

    def __init__(self, data: bytes) -> None:
        self._data = memoryview(data)
        self._offset = 0

    def read_exact(self, count: int) -> bytes:
        end = self._offset + count
        if end > len(self._data):
            raise _invalid()
        chunk = bytes(self._data[self._offset : end])
        self._offset = end
        return chunk

    def skip(self, count: int) -> None:
        if self._offset + count > len(self._data):
            raise _invalid()
        self._offset += count

    def at_end(self) -> bool:
        return self._offset == len(self._data)


class StreamSource:
    """Exact reads over a caller-owned binary stream."""

    __slots__ = ("_offset", "_stream")

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self._offset = 0

    @property
    def offset(self) -> int:
        return self._offset

    def _read(self, count: int) -> bytes:
        try:
            chunk = self._stream.read(count)
        except OSError:
            raise OperationalError(ErrorCode.IO_FAILED) from None
        if chunk is None:
            # Non-blocking streams are not supported by the safe stream API.
            raise OperationalError(ErrorCode.IO_FAILED)
        if not isinstance(chunk, bytes | bytearray | memoryview):
            raise TypeError("source streams must return bytes")
        if len(chunk) > count:
            raise OperationalError(ErrorCode.IO_FAILED)
        return bytes(chunk)

    def read_up_to(self, count: int) -> bytes:
        parts: list[bytes] = []
        remaining = count
        while remaining > 0:
            chunk = self._read(remaining)
            if not chunk:
                break
            parts.append(chunk)
            remaining -= len(chunk)
        data = b"".join(parts)
        self._offset += len(data)
        return data

    def read_exact(self, count: int) -> bytes:
        data = self.read_up_to(count)
        if len(data) != count:
            raise _invalid()
        return data

    def skip(self, count: int) -> None:
        """Consume ``count`` bytes in bounded pieces without retaining them."""
        while count > 0:
            piece = min(count, _SKIP_PIECE)
            self.read_exact(piece)
            count -= piece

    def at_end(self) -> bool:
        return not self.read_up_to(1)


# --------------------------------------------------------------------------
# Serialization


def encode_header(header: ProtectedHeader) -> bytes:
    return cbor.encode(header.to_cbor_map())


def protected_bytes(profile: int, header_bytes: bytes) -> bytes:
    """The preamble fields that never change under rewrap, plus the header."""
    return (
        PREAMBLE.pack(MAGIC, MAJOR_VERSION, MINOR_VERSION, profile, 0, 0, 0)[:8]
        + len(header_bytes).to_bytes(4, "big")
        + header_bytes
    )


def header_digest(protected: bytes) -> bytes:
    return hashlib.sha512(protected).digest()


def encode_recipient_list(recipients: tuple[Recipient, ...]) -> bytes:
    return cbor.encode([recipient.to_cbor_map() for recipient in recipients])


def encode_recipients_section(
    recipients: tuple[Recipient, ...],
    mac: bytes,
) -> bytes:
    return cbor.encode(
        {
            RECIPIENTS_LIST: [recipient.to_cbor_map() for recipient in recipients],
            RECIPIENTS_MAC: mac,
        }
    )


def assemble_prefix(protected: bytes, recipients_section: bytes) -> bytes:
    return (
        protected[:PROTECTED_PREAMBLE_LENGTH]
        + len(recipients_section).to_bytes(4, "big")
        + protected[PROTECTED_PREAMBLE_LENGTH:]
        + recipients_section
    )


def encode_record(final: bool, ciphertext: bytes) -> bytes:
    return (
        RECORD_HEADER.pack(RECORD_FINAL if final else RECORD_NONFINAL, len(ciphertext))
        + ciphertext
    )


# --------------------------------------------------------------------------
# Parsing


def read_prefix(
    source: ByteSource | StreamSource, limits: ParseLimits
) -> EnvelopePrefix:
    raw_preamble = source.read_exact(PREAMBLE.size)
    magic, major, minor, profile, flags, header_length, recipients_length = (
        PREAMBLE.unpack(raw_preamble)
    )
    if magic != MAGIC:
        raise _invalid()
    if major != MAJOR_VERSION or flags != 0 or profile not in PROFILE_NAMES:
        raise _unsupported()
    if header_length == 0 or recipients_length == 0:
        raise _invalid()
    if header_length > min(limits.max_header_bytes, hard.MAX_HEADER_BYTES):
        raise _limit()
    if recipients_length > limits.recipients_section_bound():
        raise _limit()

    header_bytes = source.read_exact(header_length)
    header = _parse_header(header_bytes, profile, minor, limits)
    protected = raw_preamble[:PROTECTED_PREAMBLE_LENGTH] + header_bytes
    recipients_bytes = source.read_exact(recipients_length)
    recipients, mac = _parse_recipients(recipients_bytes, limits)
    return EnvelopePrefix(
        header=header,
        protected_bytes=protected,
        header_digest=header_digest(protected),
        recipients=recipients,
        recipients_mac=mac,
        prefix_length=PREAMBLE.size + header_length + recipients_length,
    )


def _decode_map(data: bytes) -> dict[cbor.CBORKey, cbor.CBORValue]:
    try:
        value = cbor.decode(
            data,
            max_depth=hard.MAX_NESTING_DEPTH,
            max_items=4 * hard.MAX_MAP_ENTRIES * (hard.MAX_RECIPIENTS + 1),
        )
    except cbor.CBORError:
        raise _invalid() from None
    if not isinstance(value, dict):
        raise _invalid()
    if len(value) > hard.MAX_MAP_ENTRIES:
        raise _limit()
    return value


def _uint(value: object) -> int:
    if type(value) is not int:
        raise _invalid()
    return value


def _fixed_bytes(value: object, length: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != length:
        raise _invalid()
    return value


def _text(value: object, *, maximum: int = _MAX_TEXT_FIELD) -> str:
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise _invalid()
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise _invalid()
    return value


def _parse_header(
    data: bytes,
    profile: int,
    minor: int,
    limits: ParseLimits,
) -> ProtectedHeader:
    value = _decode_map(data)
    if any(type(key) is not int for key in value):
        raise _invalid()
    labels = {key for key in value if type(key) is int}
    if not _REQUIRED_HEADER_LABELS.issubset(labels):
        raise _invalid()

    raw_critical = value[HeaderLabel.CRITICAL]
    if not isinstance(raw_critical, list):
        raise _invalid()
    critical = tuple(_uint(item) for item in raw_critical)
    if list(critical) != sorted(set(critical)):
        raise _invalid()
    for label in critical:
        if label in _KNOWN_HEADER_LABELS or label not in labels:
            raise _invalid()
    # Every label above the v4.0 set is unknown to this reader; listing one as
    # critical means the reader cannot safely interpret the envelope.
    if critical:
        raise EnvelopeError(ErrorCode.CRITICAL_FIELD_UNSUPPORTED)

    suite_id = _uint(value[HeaderLabel.SUITE])
    if suite_id != SUITE_1_ID:
        raise _unsupported()
    chunk_size = _uint(value[HeaderLabel.CHUNK_SIZE])
    if not hard.MIN_CHUNK_SIZE <= chunk_size <= hard.MAX_CHUNK_SIZE:
        raise _invalid()
    if chunk_size > limits.max_chunk_size:
        raise _limit()

    created_at: int | None = None
    if HeaderLabel.CREATED_AT in labels:
        created_at = _uint(value[HeaderLabel.CREATED_AT])
        if created_at > _MAX_CREATED_AT:
            raise _invalid()

    plaintext_length: int | None = None
    if profile == PROFILE_ONE_SHOT:
        if HeaderLabel.PLAINTEXT_LENGTH not in labels:
            raise _invalid()
        plaintext_length = _uint(value[HeaderLabel.PLAINTEXT_LENGTH])
        if plaintext_length > hard.MAX_ONE_SHOT_PLAINTEXT:
            raise _invalid()
        if plaintext_length > limits.max_plaintext_bytes:
            raise _limit()
    elif HeaderLabel.PLAINTEXT_LENGTH in labels:
        raise _invalid()

    return ProtectedHeader(
        profile=profile,
        minor_version=minor,
        suite_id=suite_id,
        message_id=_fixed_bytes(value[HeaderLabel.MESSAGE_ID], MESSAGE_ID_LENGTH),
        chunk_size=chunk_size,
        key_commitment=_fixed_bytes(
            value[HeaderLabel.KEY_COMMITMENT], COMMITMENT_LENGTH
        ),
        context_commitment=_fixed_bytes(
            value[HeaderLabel.CONTEXT_COMMITMENT], COMMITMENT_LENGTH
        ),
        policy_id=_text(
            value[HeaderLabel.POLICY_ID], maximum=hard.MAX_POLICY_ID_LENGTH
        ),
        critical=critical,
        created_at=created_at,
        plaintext_length=plaintext_length,
    )


def _parse_recipients(
    data: bytes,
    limits: ParseLimits,
) -> tuple[tuple[Recipient, ...], bytes]:
    value = _decode_map(data)
    if set(value) != {RECIPIENTS_LIST, RECIPIENTS_MAC}:
        raise _invalid()
    entries = value[RECIPIENTS_LIST]
    if not isinstance(entries, list) or not entries:
        raise _invalid()
    if len(entries) > min(limits.max_recipients, hard.MAX_RECIPIENTS):
        raise _limit()
    recipients = tuple(_parse_recipient(entry, limits) for entry in entries)
    mac = _fixed_bytes(value[RECIPIENTS_MAC], COMMITMENT_LENGTH)
    return recipients, mac


def _parse_recipient(entry: object, limits: ParseLimits) -> Recipient:
    if not isinstance(entry, dict):
        raise _invalid()
    labels = set(entry)
    if not _REQUIRED_RECIPIENT_LABELS.issubset(labels) or not labels.issubset(
        {int(label) for label in RecipientLabel}
    ):
        raise _invalid()
    try:
        provider_id = validate_provider_id(entry[RecipientLabel.PROVIDER_ID])
    except (TypeError, ValueError):
        raise _invalid() from None
    wrapped = entry[RecipientLabel.WRAPPED_DEK]
    if not isinstance(wrapped, bytes) or not wrapped:
        raise _invalid()
    metadata: dict[str, str] = {}
    if RecipientLabel.METADATA in labels:
        raw_metadata = entry[RecipientLabel.METADATA]
        if (
            not isinstance(raw_metadata, dict)
            or not raw_metadata
            or len(raw_metadata) > _MAX_METADATA_ENTRIES
        ):
            raise _invalid()
        for key, item in raw_metadata.items():
            if type(item) is not str or len(item) > _MAX_METADATA_TEXT:
                raise _invalid()
            if any(ord(character) < 0x20 for character in item):
                raise _invalid()
            metadata[_text(key, maximum=_MAX_METADATA_TEXT)] = item
    recipient = Recipient(
        provider_id=provider_id,
        key_id=_text(entry[RecipientLabel.KEY_ID]),
        key_version=_text(entry[RecipientLabel.KEY_VERSION]),
        wrapping_algorithm=_text(entry[RecipientLabel.WRAPPING_ALGORITHM]),
        wrapped_dek=wrapped,
        metadata=MappingProxyType(metadata),
    )
    if len(cbor.encode(recipient.to_cbor_map())) > min(
        limits.max_recipient_entry_bytes, hard.MAX_RECIPIENT_ENTRY_BYTES
    ):
        raise _limit()
    return recipient


class RangeSource(Protocol):
    """Positioned reads for random access; ``size`` is the envelope length."""

    size: int

    def prefix_source(self) -> ByteSource | StreamSource: ...

    def read_at(self, position: int, count: int) -> bytes: ...


class BytesRangeSource:
    __slots__ = ("_data", "size")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.size = len(data)

    def prefix_source(self) -> ByteSource:
        return ByteSource(self._data)

    def read_at(self, position: int, count: int) -> bytes:
        return self._data[position : position + count]


def _seek(stream: BinaryIO, position: int, whence: int = io.SEEK_SET) -> int:
    try:
        return stream.seek(position, whence)
    except OSError:
        raise OperationalError(ErrorCode.IO_FAILED) from None


class StreamRangeSource:
    __slots__ = ("_stream", "size")

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self.size = _seek(stream, 0, io.SEEK_END)

    def prefix_source(self) -> StreamSource:
        _seek(self._stream, 0)
        return StreamSource(self._stream)

    def read_at(self, position: int, count: int) -> bytes:
        _seek(self._stream, position)
        return StreamSource(self._stream).read_exact(count)


@dataclass(frozen=True)
class RecordLayout:
    """Record positions implied by the envelope size and chunk size.

    Every non-final record has the same size, so record ``i`` starts at
    ``first_record + i * stride`` and the final record is the remainder. The
    layout is a claim until the records it describes are authenticated.
    """

    first_record: int
    stride: int
    chunk_size: int
    final_index: int
    final_plaintext: int

    @property
    def plaintext_size(self) -> int:
        return self.final_index * self.chunk_size + self.final_plaintext


def record_layout(prefix: EnvelopePrefix, envelope_size: int) -> RecordLayout:
    """Derive the record layout for random access, validating its shape."""
    chunk_size = prefix.header.chunk_size
    stride = RECORD_HEADER.size + chunk_size + TAG_LENGTH
    # A reported size that leaves no room for a record (a stale size, or one
    # smaller than the prefix) is refused before any key is used (RFC-0035
    # CORE-4).
    if envelope_size < prefix.prefix_length + RECORD_HEADER.size + TAG_LENGTH:
        raise _invalid()
    full, remainder = divmod(envelope_size - prefix.prefix_length, stride)
    if remainder == 0:
        # The size check above leaves at least one whole record here.
        final_index, final_plaintext = full - 1, chunk_size
    else:
        final_index = full
        final_plaintext = remainder - RECORD_HEADER.size - TAG_LENGTH
        # An empty final record is allowed only as the sole record.
        if final_plaintext < 0 or (final_plaintext == 0 and final_index > 0):
            raise _invalid()
    if final_index >= hard.MAX_CHUNK_COUNT:
        raise _limit()
    layout = RecordLayout(
        first_record=prefix.prefix_length,
        stride=stride,
        chunk_size=chunk_size,
        final_index=final_index,
        final_plaintext=final_plaintext,
    )
    expected = prefix.header.plaintext_length
    if expected is not None and expected != layout.plaintext_size:
        raise _invalid()
    return layout


def read_record_at(
    source: RangeSource,
    layout: RecordLayout,
    index: int,
) -> tuple[bool, bytes]:
    """Return ``(final, ciphertext)`` of record ``index`` per ``layout``."""
    final = index == layout.final_index
    position = layout.first_record + index * layout.stride
    expected_type = RECORD_FINAL if final else RECORD_NONFINAL
    expected_length = (
        layout.final_plaintext if final else layout.chunk_size
    ) + TAG_LENGTH
    record_type, length = RECORD_HEADER.unpack(
        source.read_at(position, RECORD_HEADER.size)
    )
    if record_type != expected_type or length != expected_length:
        raise _invalid()
    return final, source.read_at(position + RECORD_HEADER.size, length)


def validate_record_header(
    record_type: int,
    length: int,
    chunk_size: int,
) -> tuple[bool, int]:
    """Return ``(final, ciphertext_length)`` for a valid record header."""
    if record_type not in (RECORD_NONFINAL, RECORD_FINAL):
        raise _invalid()
    if length < TAG_LENGTH:
        raise _invalid()
    plaintext_length = length - TAG_LENGTH
    final = record_type == RECORD_FINAL
    if final:
        if plaintext_length > chunk_size:
            raise _invalid()
    elif plaintext_length != chunk_size:
        raise _invalid()
    return final, length


__all__: list[str] = []
