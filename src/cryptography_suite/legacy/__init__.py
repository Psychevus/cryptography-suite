"""Explicit readers for the retired v3 file formats (RFC-0008).

Nothing here is imported by the package root, and nothing is detected: each
reader parses only the format the caller names. Use
:func:`cryptography_suite.migration.migrate_legacy` to move a file into a
v4 envelope; it verifies the result before publishing it. v3 key material
has no public reader here: :mod:`cryptography_suite.migration` inventories
keystores and imports key files under a policy (RFC-0034).
"""

from ._adapters import (
    MAX_ONE_SHOT_PLAINTEXT,
    MAX_STREAM_PLAINTEXT,
    SUPPORTED_FORMATS,
    LegacyKdf,
    LegacyReader,
    open_legacy,
)
from .formats import LegacyAdapter, LegacyFormat

__all__ = [
    "MAX_ONE_SHOT_PLAINTEXT",
    "MAX_STREAM_PLAINTEXT",
    "SUPPORTED_FORMATS",
    "LegacyAdapter",
    "LegacyFormat",
    "LegacyKdf",
    "LegacyReader",
    "open_legacy",
]
