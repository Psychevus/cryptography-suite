"""Suite key-schedule guards and bounded provider retries."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from cryptography_suite import ErrorCode, ProviderError
from cryptography_suite.envelope.suites import RecordAuthenticationError, SuiteKeys
from cryptography_suite.errors import OperationalError
from cryptography_suite.providers import retry

DEK = bytes(range(32))
MESSAGE_ID = bytes(range(32, 64))


def test_suite_keys_reject_wrong_material_lengths() -> None:
    with pytest.raises(RecordAuthenticationError):
        SuiteKeys(b"short", MESSAGE_ID)
    with pytest.raises(ValueError):
        SuiteKeys(DEK, b"short")


def test_suite_keys_verify_commitment_and_refuse_use_after_close() -> None:
    keys = SuiteKeys(DEK, MESSAGE_ID)
    assert repr(keys) == "SuiteKeys(<redacted>)"
    keys.verify_key_commitment(keys.key_commitment)
    with pytest.raises(RecordAuthenticationError):
        keys.verify_key_commitment(bytes(32))
    digest = bytes(64)
    sealed = keys.seal_record(digest, 0, True, b"x")
    keys.close()
    with pytest.raises(ValueError):
        _ = keys.key_commitment
    with pytest.raises(ValueError):
        keys.seal_record(digest, 0, True, b"x")
    with pytest.raises(ValueError):
        keys.open_record(digest, 0, True, sealed)


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    delays: list[float] = []
    monkeypatch.setattr(retry, "_sleep", delays.append)
    return delays


def test_retry_rejects_invalid_attempt_budget() -> None:
    for attempts in (0, True, 1.5):
        with pytest.raises(ValueError):
            retry.call_with_retry(lambda: 1, attempts=attempts, deadline=None)  # type: ignore[arg-type]


def test_retry_stops_at_a_passed_deadline_before_calling() -> None:
    calls: list[int] = []
    past = datetime.now(UTC) - timedelta(seconds=1)
    with pytest.raises(ProviderError) as captured:
        retry.call_with_retry(lambda: calls.append(1), attempts=3, deadline=past)
    assert captured.value.code is ErrorCode.PROVIDER_TIMEOUT
    assert calls == []


def test_retry_without_deadline_retries_transient_errors(no_sleep: list[float]) -> None:
    outcomes: list[object] = [
        ProviderError(ErrorCode.PROVIDER_RATE_LIMITED, retryable=True),
        "ok",
    ]

    def operation() -> object:
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    assert retry.call_with_retry(operation, attempts=2, deadline=None) == "ok"
    assert len(no_sleep) == 1


def test_retry_stops_when_deadline_passes_during_backoff(
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    deadline = start + timedelta(seconds=1)
    clock = iter([start, deadline + timedelta(seconds=1)])
    monkeypatch.setattr(retry, "_now", lambda: next(clock))

    def operation() -> None:
        raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)

    with pytest.raises(ProviderError) as captured:
        retry.call_with_retry(operation, attempts=3, deadline=deadline)
    assert captured.value.code is ErrorCode.PROVIDER_TIMEOUT
    assert no_sleep == []


def test_retry_honours_cancellation() -> None:
    with pytest.raises(OperationalError) as captured:
        retry.call_with_retry(lambda: 1, attempts=1, deadline=None, cancel=lambda: True)
    assert captured.value.code is ErrorCode.CANCELLED


def test_retry_delay_never_exceeds_remaining_time(no_sleep: list[float]) -> None:
    deadline = datetime.now(UTC) + timedelta(seconds=30)
    failures = [ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)] * 2

    def operation() -> str:
        if failures:
            raise failures.pop()
        return "done"

    assert retry.call_with_retry(operation, attempts=3, deadline=deadline) == "done"
    assert len(no_sleep) == 2
    assert all(0 < delay <= 30 for delay in no_sleep)
