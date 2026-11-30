"""Explicit, non-operational legacy migration namespace."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol, runtime_checkable


class LegacyFormat(StrEnum):
    """Legacy formats RFC-0008 plans migration adapters for; none ships yet."""

    CSF_V2 = "csf-v2"
    CSF_V1 = "csf-v1"
    RAW_AES = "raw-aes"
    PORTABLE_AES_V3 = "password-aes-v3"
    LOCAL_KEYSTORE = "local-keystore"
    PEM_DER = "pem-der"


@runtime_checkable
class LegacyAdapter(Protocol):
    """A migration adapter for one legacy format (RFC-0008)."""

    @property
    def format(self) -> LegacyFormat:
        """The format this adapter reads."""
        ...


__all__ = ["LegacyAdapter", "LegacyFormat"]
