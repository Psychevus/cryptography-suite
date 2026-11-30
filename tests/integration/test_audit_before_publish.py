"""RFC-0035 CORE-2 and MIG-6: nothing is published before it is audited.

Under ``audit_required`` an operation whose success cannot be recorded fails
with ``IO_FAILED``. A streaming operation publishes through its sink, so the
success event must be recorded before the sink commits; otherwise the caller
is told the operation failed while its output already exists.
"""

from __future__ import annotations

import io
from collections.abc import Callable
from typing import Any

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import EncryptionContext, ErrorCode, KeyRef, Policy, Protector
from cryptography_suite.errors import OperationalError

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="audit")


class Audit:
    def __init__(self, *, fail_on: str | None = None) -> None:
        self.fail_on = fail_on
        self.events: list[str] = []

    def emit(self, event: Any) -> None:
        if self.fail_on is not None and event.event_type.endswith(self.fail_on):
            raise OSError("the audit volume is full")
        self.events.append(event.event_type)


class Sink:
    """Records what was audited at the moment it was asked to publish."""

    max_write_size = 1 << 20

    def __init__(self, audit: Audit) -> None:
        self.audit = audit
        self.data = bytearray()
        self.committed: bytes | None = None
        self.audited_at_commit: list[str] | None = None
        self.aborted = False

    def write(self, chunk: bytes) -> None:
        self.data += chunk

    def commit(self) -> None:
        self.audited_at_commit = list(self.audit.events)
        self.committed = bytes(self.data)

    def abort(self) -> None:
        self.aborted = True


def _setup(audit: Audit) -> tuple[Protector, bytes]:
    provider = FakeKeyProvider("test.kms")
    old = provider.add_key("old")
    new = provider.add_key("new")
    plain = Protector(provider=provider, policy=Policy(), primary_key=old)
    collected = Sink(Audit())
    plain.seal_stream(io.BytesIO(b"payroll" * 100), collected, context=CONTEXT)
    assert collected.committed is not None
    audited = Protector(
        provider=provider,
        policy=Policy(audit_required=True),
        primary_key=old,
        additional_keys=[KeyRef(new.provider_id, new.key_id)],
        audit_sink=audit,
    )
    return audited, collected.committed


Operation = Callable[[Protector, bytes, Sink], Any]
OPERATIONS: dict[str, Operation] = {
    "seal_stream": lambda protector, _, sink: protector.seal_stream(
        io.BytesIO(b"new data"), sink, context=CONTEXT
    ),
    "open_stream": lambda protector, envelope, sink: protector.open_stream(
        io.BytesIO(envelope), sink, context=CONTEXT
    ),
    "rewrap_stream": lambda protector, envelope, sink: protector.rewrap_stream(
        io.BytesIO(envelope), sink, destination_key=KeyRef("test.kms", "new")
    ),
}


@pytest.mark.parametrize("name", sorted(OPERATIONS))
def test_an_unrecordable_success_publishes_nothing(name: str) -> None:
    audit = Audit(fail_on=".succeeded")
    protector, envelope = _setup(audit)
    sink = Sink(audit)
    with pytest.raises(OperationalError) as raised:
        OPERATIONS[name](protector, envelope, sink)
    assert raised.value.code is ErrorCode.IO_FAILED
    assert sink.committed is None and sink.aborted
    assert audit.events == [f"{name}.started", f"{name}.failed"]


@pytest.mark.parametrize("name", sorted(OPERATIONS))
def test_success_is_recorded_once_and_before_publication(name: str) -> None:
    audit = Audit()
    protector, envelope = _setup(audit)
    sink = Sink(audit)
    OPERATIONS[name](protector, envelope, sink)
    assert sink.audited_at_commit == [f"{name}.started", f"{name}.succeeded"]
    assert audit.events == [f"{name}.started", f"{name}.succeeded"]


def test_a_publication_failure_after_the_event_is_recorded_as_failed() -> None:
    audit = Audit()
    protector, envelope = _setup(audit)

    class Refusing(Sink):
        def commit(self) -> None:
            raise OperationalError(ErrorCode.OUTPUT_EXISTS)

    sink = Refusing(audit)
    with pytest.raises(OperationalError):
        protector.open_stream(io.BytesIO(envelope), sink, context=CONTEXT)
    assert audit.events == [
        "open_stream.started",
        "open_stream.succeeded",
        "open_stream.failed",
    ]
