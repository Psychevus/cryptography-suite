"""Shared identifier grammars that several layers must agree on."""

from __future__ import annotations

import re
from typing import Final

_MAX_PROVIDER_ID_LENGTH: Final = 253
_MAX_PROVIDER_LABEL_LENGTH: Final = 63
_PROVIDER_LABEL_RE: Final = re.compile(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")


def validate_provider_id(provider_id: object) -> str:
    """Return ``provider_id`` if it is a bounded lowercase reverse-DNS name."""
    if not isinstance(provider_id, str):
        raise TypeError("provider_id must be a string")
    if not 1 <= len(provider_id) <= _MAX_PROVIDER_ID_LENGTH:
        raise ValueError("provider_id exceeds the bounded reverse-DNS length")
    labels = provider_id.split(".")
    if len(labels) < 2 or any(
        not 1 <= len(label) <= _MAX_PROVIDER_LABEL_LENGTH
        or _PROVIDER_LABEL_RE.fullmatch(label) is None
        for label in labels
    ):
        raise ValueError("provider_id must use bounded lowercase reverse-DNS syntax")
    return provider_id


__all__: list[str] = []
