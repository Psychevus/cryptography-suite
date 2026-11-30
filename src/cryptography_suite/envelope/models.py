"""Immutable, non-authenticating envelope value models."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from ..providers.models import KeyRef, _normalize_utc_datetime

_MAX_ENVELOPE_BYTES = 1024**4


class AuthenticationStatus(StrEnum):
    """How much of an envelope a result vouches for.

    ``not_verified``: nothing was authenticated (``inspect``, and the result
    of sealing). ``verified``: every byte was (``open_stream``).
    ``preserved_not_reverified``: only the recipient section changed, and the
    content was copied without being decrypted again (``rewrap_stream``).
    """

    NOT_VERIFIED = "not_verified"
    VERIFIED = "verified"
    PRESERVED_NOT_REVERIFIED = "preserved_not_reverified"


@dataclass(frozen=True, init=False, repr=False)
class Envelope:
    """An immutable byte container that makes no authentication claim."""

    data: bytes

    def __init__(self, data: bytes) -> None:
        if not isinstance(data, bytes):
            raise TypeError("envelope data must be bytes")
        if len(data) > _MAX_ENVELOPE_BYTES:
            raise ValueError("envelope exceeds the hard size limit")
        object.__setattr__(self, "data", bytes(data))

    def __bytes__(self) -> bytes:
        return self.data

    def __repr__(self) -> str:
        return f"Envelope(<{len(self.data)} bytes>)"


@dataclass(frozen=True)
class EnvelopeMetadata:
    """A redacted structural view; authentication is explicit."""

    format_name: str
    profile: str
    major_version: int
    minor_version: int
    algorithm_suite: str
    recipients: tuple[KeyRef, ...]
    plaintext_size: int | None
    ciphertext_size: int
    chunk_count: int
    context_commitment_id: str | None
    created_at: datetime | None
    critical_features: tuple[str, ...]
    policy_id: str
    authentication_status: AuthenticationStatus = AuthenticationStatus.NOT_VERIFIED

    def __post_init__(self) -> None:
        for field_name in ("format_name", "profile", "algorithm_suite", "policy_id"):
            value = getattr(self, field_name)
            if type(value) is not str or not value:
                raise TypeError(f"{field_name} must be a non-empty string")
        if self.context_commitment_id is not None and (
            type(self.context_commitment_id) is not str
            or not self.context_commitment_id
        ):
            raise TypeError("context_commitment_id must be a non-empty string")
        if isinstance(self.recipients, str | bytes) or isinstance(
            self.critical_features, str | bytes
        ):
            raise TypeError("recipients and critical_features must be sequences")
        recipients = tuple(self.recipients)
        critical_features = tuple(self.critical_features)
        object.__setattr__(self, "recipients", recipients)
        object.__setattr__(self, "critical_features", critical_features)
        for recipient in recipients:
            if not isinstance(recipient, KeyRef):
                raise TypeError("metadata recipients must be KeyRef values")
            if recipient.version is None:
                raise ValueError("metadata recipients require immutable key versions")
        if not all(type(feature) is str and feature for feature in critical_features):
            raise TypeError("critical_features must contain non-empty strings")
        if self.created_at is not None:
            object.__setattr__(
                self,
                "created_at",
                _normalize_utc_datetime(self.created_at, "created_at"),
            )
        for value in (
            self.major_version,
            self.minor_version,
            self.ciphertext_size,
            self.chunk_count,
        ):
            if type(value) is not int:
                raise TypeError("metadata counts and versions must be integers")
            if value < 0:
                raise ValueError("metadata counts and versions must be non-negative")
        if self.plaintext_size is not None:
            if type(self.plaintext_size) is not int:
                raise TypeError("plaintext_size must be an integer when present")
            if self.plaintext_size < 0:
                raise ValueError("plaintext_size must be non-negative when present")
        if not isinstance(self.authentication_status, AuthenticationStatus):
            raise TypeError("authentication_status must be AuthenticationStatus")


__all__ = ["AuthenticationStatus", "Envelope", "EnvelopeMetadata"]
