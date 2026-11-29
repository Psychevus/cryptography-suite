"""Policy-driven envelope encryption and key lifecycle (v4 pre-release).

The package root exports exactly the RFC-0004 facade: ``Protector`` and its
value models, protocols, and typed errors. Supporting declarations live in
named submodules. Importing the package performs no I/O, reads no
environment, and discovers no plugins.
"""

from .context import EncryptionContext
from .envelope import Envelope, EnvelopeMetadata
from .errors import (
    AuthenticationError,
    ContextMismatchError,
    CryptographySuiteError,
    EnvelopeError,
    ErrorCode,
    MigrationError,
    PolicyError,
    ProviderError,
)
from .policy import Policy
from .protector import Protector
from .providers import KeyProvider, KeyRef

__version__ = "4.0.0.dev0"

__all__ = [
    "AuthenticationError",
    "ContextMismatchError",
    "CryptographySuiteError",
    "EncryptionContext",
    "Envelope",
    "EnvelopeError",
    "EnvelopeMetadata",
    "ErrorCode",
    "KeyProvider",
    "KeyRef",
    "MigrationError",
    "Policy",
    "PolicyError",
    "Protector",
    "ProviderError",
]
