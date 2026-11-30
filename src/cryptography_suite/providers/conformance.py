"""Executable RFC-0006 conformance checks for ``KeyProvider`` implementations.

Provider authors run :func:`verify_provider` against a test key (a real
service in an integration environment, or a recorded or emulated one) to
check the behaviour the envelope format relies on:

1. ``describe_key`` resolves to an immutable, enabled version with the wrap
   and unwrap capabilities, under the provider's own identifier;
2. a wrapped data key names that exact key and version, and its opaque bytes
   do not contain the data key;
3. unwrap with the same binding returns exactly the data key;
4. unwrap with a different binding fails authentication (the binding is
   enforced, not just recorded);
5. unwrap of altered opaque bytes fails authentication;
6. two wraps of the same data key differ (no deterministic wrapping);
7. an unknown key is reported as ``KEY_NOT_FOUND``;
8. ``health_check`` reports this provider.

The checks use random data keys only; they never see application data.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Final

from .._internal.secrets import SecretBytes
from ..errors import AuthenticationError, ErrorCode, ProviderError
from .base import KeyProvider, SecretBuffer
from .models import (
    KeyCapability,
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)

_DEK_LENGTH: Final = 32
_BINDING: Final = b"cryptography-suite/v4 conformance binding"
_OTHER_BINDING: Final = b"cryptography-suite/v4 conformance binding (other)"

CHECKS: Final = (
    "describe_resolves_immutable_enabled_version",
    "wrap_names_the_resolved_version",
    "wrap_hides_the_data_key",
    "unwrap_returns_the_data_key",
    "unwrap_enforces_the_binding",
    "unwrap_rejects_altered_ciphertext",
    "wrap_is_randomized",
    "unknown_key_is_not_found",
    "health_check_names_the_provider",
)


class ProviderConformanceError(AssertionError):
    """A provider failed the named check."""

    def __init__(self, check: str, reason: str) -> None:
        self.check = check
        self.reason = reason
        super().__init__(f"{check}: {reason}")


def _require(condition: bool, check: str, reason: str) -> None:
    if not condition:
        raise ProviderConformanceError(check, reason)


def _expect_failure(
    action: Callable[[], object],
    check: str,
    accepted: tuple[type[BaseException], ...],
    code: ErrorCode | None = None,
) -> None:
    try:
        action()
    except accepted as error:
        if code is not None and getattr(error, "code", None) is not code:
            raise ProviderConformanceError(check, "wrong error code") from None
        return
    except Exception as error:
        raise ProviderConformanceError(
            check, f"unexpected {type(error).__name__}"
        ) from None
    raise ProviderConformanceError(check, "no error was raised")


def _secret_bytes(secret: object, check: str) -> bytes:
    if not isinstance(secret, SecretBuffer):
        raise ProviderConformanceError(check, "unwrap must return a SecretBuffer")
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


def verify_provider(
    provider: KeyProvider,
    key: KeyRef,
    *,
    missing_key: KeyRef | None = None,
    request: ProviderRequest | None = None,
) -> tuple[str, ...]:
    """Run every conformance check and return their names in order.

    ``key`` must name a test key that can wrap and unwrap. ``missing_key``
    names a key that does not exist (default: ``key`` with an unlikely
    identifier). Raises :class:`ProviderConformanceError` naming the first
    check that fails.
    """
    if not isinstance(provider, KeyProvider):
        raise TypeError("provider must implement KeyProvider")
    if not isinstance(key, KeyRef):
        raise TypeError("key must be a KeyRef")
    request = request or ProviderRequest(
        deadline=None, cancel=None, operation_id="op_conformance"
    )
    provider_id = provider.provider_id

    check = CHECKS[0]
    description = provider.describe_key(key, request=request)
    _require(isinstance(description, KeyDescription), check, "not a KeyDescription")
    # KeyDescription itself guarantees an immutable version.
    resolved = description.key
    _require(resolved.provider_id == provider_id, check, "foreign provider id")
    _require(description.state is ProviderKeyState.ENABLED, check, "key not enabled")
    _require(
        {KeyCapability.WRAP, KeyCapability.UNWRAP} <= description.capabilities,
        check,
        "wrap and unwrap capabilities are required",
    )

    data_key = secrets.token_bytes(_DEK_LENGTH)
    with SecretBytes(data_key) as secret:
        wrapped = provider.wrap_data_key(
            secret, key=resolved, binding=_BINDING, request=request
        )
        again = provider.wrap_data_key(
            secret, key=resolved, binding=_BINDING, request=request
        )

    check = CHECKS[1]
    _require(isinstance(wrapped, WrappedKey), check, "not a WrappedKey")
    _require(
        (wrapped.provider_id, wrapped.key_id, wrapped.version)
        == (provider_id, resolved.key_id, resolved.version),
        check,
        "wrapped key does not name the resolved version",
    )
    _require(data_key not in wrapped.opaque_bytes, CHECKS[2], "data key is visible")

    check = CHECKS[3]
    unwrapped = provider.unwrap_data_key(wrapped, binding=_BINDING, request=request)
    _require(_secret_bytes(unwrapped, check) == data_key, check, "wrong data key")

    _expect_failure(
        lambda: provider.unwrap_data_key(
            wrapped, binding=_OTHER_BINDING, request=request
        ),
        CHECKS[4],
        (AuthenticationError,),
    )
    altered = bytearray(wrapped.opaque_bytes)
    altered[len(altered) // 2] ^= 0x01
    tampered = WrappedKey(
        provider_id=wrapped.provider_id,
        key_id=wrapped.key_id,
        version=wrapped.version,
        wrapping_algorithm=wrapped.wrapping_algorithm,
        opaque_bytes=bytes(altered),
        metadata=wrapped.metadata,
    )
    _expect_failure(
        lambda: provider.unwrap_data_key(tampered, binding=_BINDING, request=request),
        CHECKS[5],
        (AuthenticationError,),
    )
    _require(
        isinstance(again, WrappedKey) and again.opaque_bytes != wrapped.opaque_bytes,
        CHECKS[6],
        "wrapping is deterministic",
    )

    unknown = missing_key or KeyRef(
        provider_id, "cryptography-suite-conformance-missing-key"
    )
    _expect_failure(
        lambda: provider.describe_key(unknown, request=request),
        CHECKS[7],
        (ProviderError,),
        ErrorCode.KEY_NOT_FOUND,
    )

    check = CHECKS[8]
    health = provider.health_check(request=request)
    _require(
        isinstance(health, ProviderHealth) and health.provider_id == provider_id,
        check,
        "health does not name this provider",
    )
    return CHECKS


__all__ = ["CHECKS", "ProviderConformanceError", "verify_provider"]
