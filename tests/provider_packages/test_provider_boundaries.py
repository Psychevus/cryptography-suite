"""Exact boundaries in the provider distributions, found by mutation testing.

Mutation testing of the five provider distributions (RFC-0031) moved each
comparison by one and deleted each guard; these are the mutants no other
test detected. Each test pins a check at its exact boundary.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import cryptography_suite_azure_keyvault as azure
import cryptography_suite_gcp_kms as gcp
import pytest
from cryptography_suite_opentelemetry import OpenTelemetryAuditSink
from test_gcp_kms_post_quantum import KEY, FakeKemKms

from cryptography_suite import AuthenticationError, ErrorCode, ProviderError
from cryptography_suite.providers import ProviderKeyState, ProviderRequest, WrappedKey
from cryptography_suite.providers.hpke import post_quantum_available

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


class _Frozen(datetime):
    """A clock stopped at NOW, standing in for each module's ``datetime``."""

    @classmethod
    def now(cls, tz: Any = None) -> _Frozen:
        del tz
        return cls.fromtimestamp(NOW.timestamp(), UTC)


def _request(deadline: datetime) -> ProviderRequest:
    return ProviderRequest(deadline=deadline, cancel=None, operation_id="op_bound")


def test_gcp_refuses_a_deadline_reached_exactly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no time left, the call is refused before the SDK is asked."""
    monkeypatch.setattr(gcp, "datetime", _Frozen)
    with pytest.raises(ProviderError) as raised:
        gcp._timeout(_request(NOW))
    assert (raised.value.code, raised.value.retryable) == (
        ErrorCode.PROVIDER_TIMEOUT,
        True,
    )
    assert gcp._timeout(_request(NOW + timedelta(seconds=2))) == 2.0


def test_azure_refuses_a_deadline_reached_exactly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(azure, "datetime", _Frozen)
    with pytest.raises(ProviderError) as raised:
        azure._options(_request(NOW))
    assert (raised.value.code, raised.value.retryable) == (
        ErrorCode.PROVIDER_TIMEOUT,
        True,
    )
    assert azure._options(_request(NOW + timedelta(seconds=2)))["read_timeout"] == 2.0


@pytest.mark.skipif(not post_quantum_available(), reason="backend has no ML-KEM")
@pytest.mark.parametrize("shortfall", [0, 1], ids=["encapsulation-only", "shorter"])
def test_a_kem_ciphertext_without_a_payload_never_reaches_kms(shortfall: int) -> None:
    """A wrapped key no longer than its encapsulation is refused locally."""
    kms = FakeKemKms()
    version = kms.create("ML_KEM_768")
    kms.calls.clear()
    provider = gcp.GcpKmsProvider(kms)
    wrapped = WrappedKey(
        provider_id=gcp.PROVIDER_ID,
        key_id=KEY,
        version=version,
        wrapping_algorithm="gcp-kms-ml-kem-768-hpke-sha256-aes-256-gcm",
        opaque_bytes=b"\x01" * (1088 - shortfall),
        metadata={},
    )
    with pytest.raises(AuthenticationError):
        provider.unwrap_data_key(
            wrapped, binding=b"h", request=_request(NOW + timedelta(minutes=1))
        )
    assert kms.calls == []


@pytest.mark.parametrize(
    ("expires_on", "not_before", "state"),
    [
        (NOW, None, ProviderKeyState.DISABLED),  # expires exactly now
        (NOW + timedelta(seconds=1), None, ProviderKeyState.ENABLED),
        (None, NOW, ProviderKeyState.ENABLED),  # becomes valid exactly now
        (None, NOW + timedelta(seconds=1), ProviderKeyState.DISABLED),
    ],
)
def test_azure_key_validity_at_its_exact_instants(
    monkeypatch: pytest.MonkeyPatch,
    expires_on: datetime | None,
    not_before: datetime | None,
    state: ProviderKeyState,
) -> None:
    monkeypatch.setattr(azure, "datetime", _Frozen)

    def frozen(moment: datetime | None) -> _Frozen | None:
        return (
            None if moment is None else _Frozen.fromtimestamp(moment.timestamp(), UTC)
        )

    properties = SimpleNamespace(
        enabled=True, expires_on=frozen(expires_on), not_before=frozen(not_before)
    )
    assert azure._state(properties) is state


class _Meter:
    def create_counter(self, *args: object, **kwargs: object) -> object:
        return SimpleNamespace(add=lambda *a, **k: None)

    def create_histogram(self, *args: object, **kwargs: object) -> object:
        return SimpleNamespace(record=lambda *a, **k: None)


@pytest.mark.parametrize("max_pending", [1, 1_000_000])
def test_the_telemetry_queue_bound_accepts_both_limits(max_pending: int) -> None:
    OpenTelemetryAuditSink(_Meter(), max_pending=max_pending)


@pytest.mark.parametrize("max_pending", [0, 1_000_001])
def test_the_telemetry_queue_bound_refuses_beyond_both_limits(max_pending: int) -> None:
    with pytest.raises(ValueError):
        OpenTelemetryAuditSink(_Meter(), max_pending=max_pending)
