"""Regression tests for the Phase 4A audit findings."""

from __future__ import annotations

import copy
import os
import pickle
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest

from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    Envelope,
    EnvelopeMetadata,
    ErrorCode,
    KeyRef,
    ProviderError,
)
from cryptography_suite._internal.filesystem import StandardFilesystemOS
from cryptography_suite.providers import WrappedKey
from cryptography_suite.streaming.atomic import (
    AtomicFileSink,
    AtomicSinkError,
    AtomicSinkLimitError,
    AtomicSinkState,
    CommitOutcome,
)


class RaisingFilesystem:
    """Wrap the real facade and raise an arbitrary exception once."""

    def __init__(self, method: str, exception: BaseException) -> None:
        self.base = StandardFilesystemOS()
        self.method = method
        self.exception = exception
        self.calls: defaultdict[str, int] = defaultdict(int)

    def __getattr__(self, name: str) -> Any:
        target = getattr(self.base, name)

        def intercepted(*args: Any, **kwargs: Any) -> Any:
            self.calls[name] += 1
            if name == self.method and self.calls[name] == 1:
                raise self.exception
            return target(*args, **kwargs)

        return intercepted


def _sink(tmp_path: Path, filesystem: Any) -> AtomicFileSink:
    return AtomicFileSink(
        output_root=tmp_path.absolute(),
        relative_destination="result.bin",
        _filesystem=filesystem,
    )


def test_unexpected_write_exception_makes_sink_uncommittable(tmp_path: Path) -> None:
    sink = _sink(tmp_path, RaisingFilesystem("write", RuntimeError("disk on fire")))

    with pytest.raises(AtomicSinkError) as captured:
        sink.write(b"payload")

    assert captured.value.code is ErrorCode.IO_FAILED
    assert "disk on fire" not in str(captured.value)
    assert sink.state is AtomicSinkState.FAILED
    with pytest.raises(AtomicSinkError):
        sink.commit()
    sink.abort()
    assert list(tmp_path.iterdir()) == []


def test_interrupt_during_write_makes_sink_uncommittable(tmp_path: Path) -> None:
    sink = _sink(tmp_path, RaisingFilesystem("write", KeyboardInterrupt()))

    with pytest.raises(KeyboardInterrupt):
        sink.write(b"payload")

    assert sink.state is AtomicSinkState.FAILED
    with pytest.raises(AtomicSinkError):
        sink.commit()
    sink.abort()
    assert list(tmp_path.iterdir()) == []


def test_unexpected_prepublication_commit_exception_is_typed(tmp_path: Path) -> None:
    sink = _sink(tmp_path, RaisingFilesystem("fsync_file", RuntimeError("boom")))
    sink.write(b"payload")

    with pytest.raises(AtomicSinkError) as captured:
        sink.commit()

    assert captured.value.state is AtomicSinkState.FAILED
    assert captured.value.outcome is CommitOutcome.NOT_PUBLISHED
    sink.abort()
    assert list(tmp_path.iterdir()) == []


def test_unexpected_postpublication_exception_reports_uncertainty(
    tmp_path: Path,
) -> None:
    sink = _sink(tmp_path, RaisingFilesystem("fsync_directory", RuntimeError("x")))
    sink.write(b"payload")

    with pytest.raises(AtomicSinkError) as captured:
        sink.commit()

    assert captured.value.state is AtomicSinkState.PUBLICATION_UNCERTAIN
    assert captured.value.outcome is CommitOutcome.PUBLISHED_DURABILITY_UNCERTAIN
    assert (tmp_path / "result.bin").read_bytes() == b"payload"


def test_interrupt_during_commit_never_leaves_publishing_state(tmp_path: Path) -> None:
    sink = _sink(tmp_path, RaisingFilesystem("fsync_file", KeyboardInterrupt()))
    sink.write(b"payload")

    with pytest.raises(KeyboardInterrupt):
        sink.commit()

    interrupted_state: AtomicSinkState = sink.state
    assert interrupted_state is AtomicSinkState.FAILED
    assert sink.outcome is CommitOutcome.NOT_PUBLISHED
    sink.abort()
    aborted_state: AtomicSinkState = sink.state
    assert aborted_state is AtomicSinkState.ABORTED
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "error",
    [
        CryptographySuiteError(ErrorCode.INTERNAL_ERROR, details={"retry_attempt": 3}),
        AuthenticationError(),
        ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True),
        CryptographySuiteError(ErrorCode("FUTURE_OPERATIONAL_CODE")),
        AtomicSinkError(
            ErrorCode.OUTPUT_EXISTS,
            state=AtomicSinkState.FAILED,
            outcome=CommitOutcome.NOT_PUBLISHED,
        ),
        AtomicSinkLimitError(
            state=AtomicSinkState.OPEN,
            outcome=CommitOutcome.NOT_PUBLISHED,
        ),
    ],
)
def test_errors_survive_pickle_and_copy(error: CryptographySuiteError) -> None:
    for clone in (pickle.loads(pickle.dumps(error)), copy.copy(error)):
        assert type(clone) is type(error)
        assert clone.code == error.code
        assert clone.retryable == error.retryable
        assert dict(clone.details) == dict(error.details)
        assert str(clone) == str(error)
    if isinstance(error, AtomicSinkError | AtomicSinkLimitError):
        clone = pickle.loads(pickle.dumps(error))
        assert isinstance(clone, AtomicSinkError | AtomicSinkLimitError)
        assert clone.state is error.state
        assert clone.outcome is error.outcome


def test_error_detail_names_are_bounded_and_never_rendered_verbatim() -> None:
    details: dict[str, str | int] = {
        "password=hunter2": 1,
        "k" * 65: "v",
        "Upper": "v",
        "redacted_fields": 99,
        "retry_attempt": 2,
    }
    details.update({f"field_{index}": "v" for index in range(40)})
    error = CryptographySuiteError(details=details)

    rendered = f"{error!r} {error.details!r}"
    assert "hunter2" not in rendered
    assert "Upper" not in rendered
    assert error.details["retry_attempt"] == 2
    assert len(error.details) == 33
    assert error.details["redacted_fields"] == 4 + 9
    assert pickle.loads(pickle.dumps(error)).details == error.details


def test_encryption_context_is_hashable_mapping_with_redacted_repr() -> None:
    context = EncryptionContext({"tenant": "acme-secret-tenant"}, purpose="billing")
    same = EncryptionContext({"purpose": "billing", "tenant": "acme-secret-tenant"})

    assert context == same
    assert hash(context) == hash(same)
    assert context == {"tenant": "acme-secret-tenant", "purpose": "billing"}
    assert context != EncryptionContext({"tenant": "other"})
    assert len({context, same}) == 1
    assert "acme-secret-tenant" not in repr(context)
    assert "tenant" not in repr(context)


def test_envelope_repr_does_not_render_bytes() -> None:
    envelope = Envelope(b"\x00" * 4096)
    assert repr(envelope) == "Envelope(<4096 bytes>)"


def _metadata(**overrides: object) -> EnvelopeMetadata:
    fields: dict[str, Any] = {
        "format_name": "cs4",
        "profile": "one-shot",
        "major_version": 4,
        "minor_version": 0,
        "algorithm_suite": "suite",
        "recipients": (KeyRef("example.provider", "key", "1"),),
        "plaintext_size": None,
        "ciphertext_size": 0,
        "chunk_count": 0,
        "context_commitment_id": None,
        "created_at": None,
        "critical_features": (),
        "policy_id": "policy",
    }
    fields.update(overrides)
    return EnvelopeMetadata(**fields)


@pytest.mark.parametrize(
    "overrides",
    [
        {"major_version": True},
        {"chunk_count": 1.0},
        {"plaintext_size": "10"},
        {"critical_features": "feature"},
        {"critical_features": ("",)},
        {"recipients": "example.provider"},
        {"format_name": ""},
        {"policy_id": 7},
        {"authentication_status": "verified"},
    ],
)
def test_metadata_rejects_wrong_types(overrides: dict[str, object]) -> None:
    with pytest.raises((TypeError, ValueError)):
        _metadata(**overrides)


def test_wrapped_key_repr_hides_wrapped_material_and_bounds_fields() -> None:
    wrapped = WrappedKey(
        provider_id="example.provider",
        key_id="key",
        version="1",
        wrapping_algorithm="test-wrap",
        opaque_bytes=b"wrapped-secret-bytes",
        metadata={"region": "eu-west-1"},
    )
    assert "wrapped-secret-bytes" not in repr(wrapped)
    assert hash(wrapped) == hash(copy.copy(wrapped))
    for invalid in (
        {"opaque_bytes": b""},
        {"opaque_bytes": b"x" * (64 * 1024 + 1)},
        {"metadata": {"k": 1}},
        {"key_id": "bad\nid"},
        {"version": ""},
    ):
        arguments: dict[str, Any] = {
            "provider_id": "example.provider",
            "key_id": "key",
            "version": "1",
            "wrapping_algorithm": "test-wrap",
            "opaque_bytes": b"wrapped",
            "metadata": {},
        }
        arguments.update(invalid)
        with pytest.raises((TypeError, ValueError)):
            WrappedKey(**arguments)


@pytest.mark.parametrize("key_id", [7, None, "", "line\nbreak", "x" * 2049])
def test_key_ref_rejects_malformed_identifiers(key_id: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        KeyRef("example.provider", key_id)


@pytest.mark.skipif(os.name != "posix", reason="POSIX OS-error wrapping")
@pytest.mark.parametrize("failing", ["fsync", "fchmod"])
def test_posix_construction_os_errors_are_typed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failing: str,
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, failing, fail)
    with pytest.raises(AtomicSinkError) as captured:
        AtomicFileSink(
            output_root=tmp_path.absolute(),
            relative_destination="result.bin",
        )
    assert captured.value.code is ErrorCode.IO_FAILED
    monkeypatch.undo()
    assert list(tmp_path.iterdir()) == []
