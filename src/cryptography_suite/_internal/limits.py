"""Absolute implementation ceilings from RFC-0005.

Policy may only lower these values. Every parser length is checked against a
ceiling before any allocation that depends on it.
"""

from __future__ import annotations

from typing import Final

KIB: Final = 1024
MIB: Final = 1024 * KIB
GIB: Final = 1024 * MIB
TIB: Final = 1024 * GIB

MAX_HEADER_BYTES: Final = 1 * MIB
MAX_CONTEXT_BYTES: Final = 1 * MIB
MAX_CONTEXT_ENTRIES: Final = 128
MAX_RECIPIENTS: Final = 32
MAX_RECIPIENT_ENTRY_BYTES: Final = 64 * KIB
MAX_ONE_SHOT_PLAINTEXT: Final = 64 * MIB
MAX_STREAM_PLAINTEXT: Final = 1 * TIB
MAX_CHUNK_SIZE: Final = 4 * MIB
MIN_CHUNK_SIZE: Final = 1
MAX_CHUNK_COUNT: Final = (1 << 32) - 1
MAX_NESTING_DEPTH: Final = 8
MAX_MAP_ENTRIES: Final = 128
MAX_POLICY_ID_LENGTH: Final = 128
MAX_PROVIDER_ATTEMPTS: Final = 5
MAX_PROVIDER_TIMEOUT_MS: Final = 10 * 60 * 1000

__all__: list[str] = []
