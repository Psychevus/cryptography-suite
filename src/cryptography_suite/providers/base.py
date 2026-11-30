"""The four-method provider protocol, without implementations."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .models import (
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderRequest,
    WrappedKey,
)


@runtime_checkable
class ReadOnlySecret(Protocol):
    """Borrowed secret access valid only for the owning buffer's lifetime."""

    def __len__(self) -> int: ...

    def readonly_view(self) -> memoryview:
        """Return a borrowed read-only view that must not outlive the buffer."""
        ...


@runtime_checkable
class SecretBuffer(ReadOnlySecret, Protocol):
    """Closable secret storage without serialization or raw export methods."""

    def close(self) -> None: ...


@runtime_checkable
class KeyProvider(Protocol):
    """A key service that wraps and unwraps data keys (RFC-0006).

    A provider never sees plaintext, the encryption context, or any key
    derived from the data key. It must bind every wrap to the ``binding``
    bytes it is given, the envelope's protected header, so that a wrapped key
    cannot be moved to another envelope.
    :func:`cryptography_suite.providers.conformance.verify_provider` checks an
    implementation against this contract.
    """

    @property
    def provider_id(self) -> str:
        """A stable reverse-DNS identifier, recorded in every envelope."""
        ...

    def wrap_data_key(
        self,
        data_key: ReadOnlySecret,
        *,
        key: KeyRef,
        binding: bytes,
        request: ProviderRequest,
    ) -> WrappedKey:
        """Wrap ``data_key`` under the exact version ``key`` names.

        Every call must produce a fresh wrap, bound to ``binding``.
        """
        ...

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        """Unwrap with the key and version ``wrapped_key`` names.

        Raise :class:`~cryptography_suite.errors.AuthenticationError` when the
        wrap is not bound to ``binding`` or was changed.
        """
        ...

    def describe_key(
        self,
        key: KeyRef,
        *,
        request: ProviderRequest,
    ) -> KeyDescription:
        """Resolve ``key`` to an immutable version, its state and capabilities."""
        ...

    def health_check(
        self,
        *,
        request: ProviderRequest,
    ) -> ProviderHealth:
        """Report whether the key service is reachable and configured."""
        ...


__all__ = ["KeyProvider", "ReadOnlySecret", "SecretBuffer"]
