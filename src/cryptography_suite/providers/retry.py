"""Bounded, classified provider retries (RFC-0006).

Only transient, explicitly retryable provider failures are retried, within
both an attempt budget and the caller's deadline. Every other failure is
permanent. Exceptions that are not typed SDK errors are normalized to a
redacted ``ProviderError`` so raw SDK messages, endpoints, and payloads never
reach the caller.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Final, TypeVar

from ..errors import CryptographySuiteError, ErrorCode, OperationalError, ProviderError

T = TypeVar("T")

_TRANSIENT_CODES: Final = frozenset(
    {
        ErrorCode.PROVIDER_TIMEOUT,
        ErrorCode.PROVIDER_UNAVAILABLE,
        ErrorCode.PROVIDER_RATE_LIMITED,
    }
)
_BASE_DELAY_SECONDS: Final = 0.05
_MAX_DELAY_SECONDS: Final = 2.0
_RANDOM: Final = secrets.SystemRandom()

# Patchable seams for deterministic tests; production uses the real clock.
_sleep: Callable[[float], None] = time.sleep


def _now() -> datetime:
    return datetime.now(timezone.utc)


def call_with_retry(
    operation: Callable[[], T],
    *,
    attempts: int,
    deadline: datetime | None,
    cancel: Callable[[], bool] | None = None,
) -> T:
    """Run ``operation`` with bounded retries for transient provider errors."""
    if type(attempts) is not int or attempts < 1:
        raise ValueError("attempts must be a positive integer")
    for attempt in range(1, attempts + 1):
        if cancel is not None and cancel():
            raise OperationalError(ErrorCode.CANCELLED)
        if deadline is not None and _now() >= deadline:
            raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)
        try:
            return operation()
        except ProviderError as error:
            transient = error.retryable and error.code in _TRANSIENT_CODES
            if not transient or attempt == attempts:
                raise
        except CryptographySuiteError:
            raise
        except Exception:
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE) from None
        delay = min(_MAX_DELAY_SECONDS, _BASE_DELAY_SECONDS * 2 ** (attempt - 1))
        delay *= _RANDOM.uniform(0.5, 1.0)
        if deadline is not None:
            remaining = (deadline - _now()).total_seconds()
            if remaining <= 0:
                raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)
            delay = min(delay, remaining)
        _sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


__all__: list[str] = []
