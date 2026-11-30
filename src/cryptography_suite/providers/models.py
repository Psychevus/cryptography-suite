"""Immutable provider-neutral value models."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from .._internal.validation import validate_provider_id

_MAX_KEY_IDENTIFIER_LENGTH: Final = 2048
_MAX_WRAPPED_KEY_BYTES: Final = 64 * 1024
_MAX_WRAPPED_METADATA_ENTRIES: Final = 32
_MAX_WRAPPED_METADATA_TEXT: Final = 1024


def _validate_identifier(value: object, field_name: str) -> None:
    if type(value) is not str:
        raise TypeError(f"{field_name} must be a string")
    if not 1 <= len(value) <= _MAX_KEY_IDENTIFIER_LENGTH:
        raise ValueError(f"{field_name} must be non-empty and bounded")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ValueError(f"{field_name} must not contain control characters")


def _validate_provider_id(provider_id: str) -> None:
    validate_provider_id(provider_id)


def _normalize_utc_datetime(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime")
    if value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(UTC)


@dataclass(frozen=True)
class KeyRef:
    """A reference to a key of one provider, optionally to one version.

    ``key_id`` is the provider's name for the key, such as an AWS key ARN or
    alias, a Cloud KMS CryptoKey resource name, or a Vault Transit key name.
    Without a ``version``, the provider's current version is used for
    sealing; envelopes always record the exact version that wrapped them.
    """

    provider_id: str
    key_id: str
    version: str | None = None

    def __post_init__(self) -> None:
        _validate_provider_id(self.provider_id)
        _validate_identifier(self.key_id, "key_id")
        if self.version is not None:
            _validate_identifier(self.version, "version")


@dataclass(frozen=True)
class ProviderRequest:
    """Per-call controls a ``Protector`` passes to its providers.

    ``deadline`` is when the whole operation must finish; providers should
    give their own calls no more than the time left. ``cancel`` returns
    ``True`` once the caller has cancelled.
    """

    deadline: datetime | None
    cancel: Callable[[], bool] | None
    operation_id: str
    idempotency_key: str | None = None

    def __post_init__(self) -> None:
        if self.deadline is not None:
            object.__setattr__(
                self,
                "deadline",
                _normalize_utc_datetime(self.deadline, "deadline"),
            )
        if not self.operation_id:
            raise ValueError("operation_id must be non-empty")


@dataclass(frozen=True)
class WrappedKey:
    """A data key wrapped by one provider, as recorded in an envelope.

    ``opaque_bytes`` is meaningful only to the provider that produced it.
    """

    provider_id: str
    key_id: str
    version: str
    wrapping_algorithm: str
    opaque_bytes: bytes = field(repr=False)
    metadata: Mapping[str, str] = field(repr=False)

    def __post_init__(self) -> None:
        _validate_provider_id(self.provider_id)
        _validate_identifier(self.key_id, "key_id")
        _validate_identifier(self.version, "version")
        _validate_identifier(self.wrapping_algorithm, "wrapping_algorithm")
        if not isinstance(self.opaque_bytes, bytes | bytearray | memoryview):
            raise TypeError("opaque_bytes must be bytes")
        opaque_bytes = bytes(self.opaque_bytes)
        if not 1 <= len(opaque_bytes) <= _MAX_WRAPPED_KEY_BYTES:
            raise ValueError("opaque_bytes must be non-empty and bounded")
        object.__setattr__(self, "opaque_bytes", opaque_bytes)
        if not isinstance(self.metadata, Mapping):
            raise TypeError("metadata must be a mapping")
        if len(self.metadata) > _MAX_WRAPPED_METADATA_ENTRIES:
            raise ValueError("metadata exceeds the entry bound")
        metadata = dict(self.metadata)
        for key, value in metadata.items():
            if (
                type(key) is not str
                or type(value) is not str
                or not key
                or len(key) > _MAX_WRAPPED_METADATA_TEXT
                or len(value) > _MAX_WRAPPED_METADATA_TEXT
            ):
                raise ValueError("metadata must map bounded strings to strings")
        object.__setattr__(self, "metadata", MappingProxyType(metadata))

    def __hash__(self) -> int:
        return hash(
            (
                self.provider_id,
                self.key_id,
                self.version,
                self.wrapping_algorithm,
                self.opaque_bytes,
                frozenset(self.metadata.items()),
            )
        )


class KeyCapability(StrEnum):
    """What a key version can do for this caller."""

    WRAP = "wrap"
    UNWRAP = "unwrap"


class ProviderKeyState(StrEnum):
    """The lifecycle state of a key version at its provider."""

    ENABLED = "enabled"
    DISABLED = "disabled"
    DESTROYED = "destroyed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class KeyDescription:
    """A key resolved to an immutable version, with its state and capabilities."""

    key: KeyRef
    capabilities: frozenset[KeyCapability]
    state: ProviderKeyState
    observed_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "capabilities", frozenset(self.capabilities))
        object.__setattr__(
            self,
            "observed_at",
            _normalize_utc_datetime(self.observed_at, "observed_at"),
        )
        if self.key.version is None:
            raise ValueError("described keys require an immutable version")


class ProviderHealthStatus(StrEnum):
    """The result of a provider health check."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    MISCONFIGURED = "misconfigured"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ProviderHealth:
    """A provider's health, as observed at ``observed_at``."""

    provider_id: str
    status: ProviderHealthStatus
    observed_at: datetime

    def __post_init__(self) -> None:
        _validate_provider_id(self.provider_id)
        object.__setattr__(
            self,
            "observed_at",
            _normalize_utc_datetime(self.observed_at, "observed_at"),
        )


__all__ = [
    "KeyCapability",
    "KeyDescription",
    "KeyRef",
    "ProviderHealth",
    "ProviderHealthStatus",
    "ProviderKeyState",
    "ProviderRequest",
    "WrappedKey",
]
