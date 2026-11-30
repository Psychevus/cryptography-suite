"""The legacy formats RFC-0008 names, and the adapter protocol."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol, runtime_checkable


class LegacyFormat(StrEnum):
    """Legacy formats named by RFC-0008.

    ``csf-v2``, ``csf-v1``, ``raw-aes``, and ``password-aes-v3`` have
    adapters; ``local-keystore`` and ``pem-der`` are key-material formats
    whose migration is not implemented, and are refused.
    """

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
