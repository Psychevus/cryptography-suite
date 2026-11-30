"""The legacy formats RFC-0008 names, and the adapter protocol."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol, runtime_checkable


class LegacyFormat(StrEnum):
    """Legacy formats named by RFC-0008.

    ``csf-v2``, ``csf-v1``, ``raw-aes``, and ``password-aes-v3`` are
    encrypted content, read by :func:`open_legacy`. ``local-keystore`` and
    ``pem-der`` are key material, which :func:`open_legacy` refuses; they are
    handled by :func:`cryptography_suite.migration.inventory_keystore` and
    :func:`cryptography_suite.migration.import_legacy_key` (RFC-0034).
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
