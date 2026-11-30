"""RFC-0035 CORE-1 and CORE-5: escrow works in the outage it exists for.

An escrow recipient is useful exactly when the primary key service is down.
A primary that hangs until the operation's deadline must still leave time
for the escrow recipient, and a rewrap performed while the primary is down
must not drop the escrow recipient that did the unwrapping.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import ProviderRequest, WrappedKey

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="escrow")


class HangingProvider(FakeKeyProvider):
    """A key service that answers nothing until the request's deadline."""

    def __init__(self, provider_id: str) -> None:
        super().__init__(provider_id)
        self.hanging = False
        # Extra seconds past the deadline, as a client without one would take.
        self.overrun = 0.0
        self.deadlines: list[float] = []

    def unwrap_data_key(
        self, wrapped_key: WrappedKey, *, binding: bytes, request: ProviderRequest
    ) -> Any:
        if not self.hanging:
            return super().unwrap_data_key(
                wrapped_key, binding=binding, request=request
            )
        assert request.deadline is not None
        remaining = (request.deadline - datetime.now(UTC)).total_seconds()
        self.deadlines.append(remaining)
        time.sleep(max(0.0, remaining) + self.overrun)
        raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)


def _keys(
    primary: FakeKeyProvider, escrow: FakeKeyProvider, policy: Policy
) -> dict[str, Any]:
    return {
        "providers": [primary, escrow],
        "policy": policy,
        "primary_key": primary.add_key("orders"),
        "additional_keys": [escrow.add_key("escrow")],
    }


def test_a_hanging_primary_leaves_time_for_escrow() -> None:
    primary = HangingProvider("test.primary")
    escrow = FakeKeyProvider("test.escrow")
    keys = _keys(
        primary, escrow, Policy(provider_timeout_ms=600, provider_max_attempts=1)
    )
    envelope = Protector(**keys).seal(b"payroll", context=CONTEXT)
    primary.hanging = True
    started = time.monotonic()
    assert Protector(**keys).open(envelope, context=CONTEXT) == b"payroll"
    # The primary was given about half of the time, the escrow the rest, and
    # the operation stayed within its own deadline.
    (given,) = primary.deadlines
    assert given < 0.45
    assert time.monotonic() - started < 1.0
    assert escrow.calls.count("unwrap_data_key") == 1


def test_one_candidate_keeps_the_whole_deadline() -> None:
    primary = HangingProvider("test.primary")
    protector = Protector(
        provider=primary,
        policy=Policy(provider_timeout_ms=400, provider_max_attempts=1),
        primary_key=primary.add_key("orders"),
    )
    envelope = protector.seal(b"payroll", context=CONTEXT)
    primary.hanging = True
    with pytest.raises(ProviderError) as raised:
        protector.open(envelope, context=CONTEXT)
    assert raised.value.code is ErrorCode.PROVIDER_TIMEOUT
    (given,) = primary.deadlines
    assert given > 0.3


def test_an_expired_deadline_is_not_shared() -> None:
    """A candidate reached after the deadline is refused, not given time."""
    primary = HangingProvider("test.primary")
    escrow = FakeKeyProvider("test.escrow")
    keys = _keys(
        primary, escrow, Policy(provider_timeout_ms=200, provider_max_attempts=1)
    )
    envelope = Protector(**keys).seal(b"x", context=CONTEXT)
    # A client that ignores the deadline overruns the whole operation.
    primary.hanging = True
    primary.overrun = 0.3
    with pytest.raises(ProviderError) as raised:
        Protector(**keys).open(envelope, context=CONTEXT)
    assert raised.value.code is ErrorCode.PROVIDER_TIMEOUT
    assert escrow.calls.count("unwrap_data_key") == 0


def test_a_migration_during_an_outage_keeps_the_escrow_recipient() -> None:
    primary = FakeKeyProvider("test.primary")
    escrow = FakeKeyProvider("test.escrow")
    policy = Policy(provider_max_attempts=1)
    keys = _keys(primary, escrow, policy)
    successor = primary.add_key("orders-2027")
    envelope = Protector(**keys).seal(b"payroll", context=CONTEXT)
    # The primary key service is down, so the escrow key unwraps.
    primary.inject("unwrap_data_key", ProviderError(ErrorCode.PROVIDER_UNAVAILABLE))
    moved = Protector(**keys).rewrap(
        envelope, destination_key=KeyRef(successor.provider_id, successor.key_id)
    )
    reader = Protector(**keys)
    after = [(key.provider_id, key.key_id) for key in reader.inspect(moved).recipients]
    assert after == [("test.primary", "orders-2027"), ("test.escrow", "escrow")]
    assert escrow.calls.count("unwrap_data_key") == 1
    # The same rewrap with the primary available gives the same envelope
    # recipients: the outcome does not depend on availability.
    healthy = Protector(**keys).rewrap(
        envelope, destination_key=KeyRef(successor.provider_id, successor.key_id)
    )
    assert [
        (key.provider_id, key.key_id) for key in reader.inspect(healthy).recipients
    ] == after
