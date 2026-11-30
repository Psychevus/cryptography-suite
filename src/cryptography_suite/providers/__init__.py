"""Public provider-neutral protocols and models.

``SecretBytes`` is the closable, non-serializable secret buffer that provider
implementations (including separately distributed ones) return from
``unwrap_data_key``.
"""

from .._internal.secrets import SecretBytes
from .base import KeyProvider, ReadOnlySecret, SecretBuffer
from .models import (
    KeyCapability,
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)

__all__ = [
    "KeyCapability",
    "KeyDescription",
    "KeyProvider",
    "KeyRef",
    "ProviderHealth",
    "ProviderHealthStatus",
    "ProviderKeyState",
    "ProviderRequest",
    "ReadOnlySecret",
    "SecretBuffer",
    "SecretBytes",
    "WrappedKey",
]
