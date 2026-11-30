"""Transactional output protocol declaration."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol, runtime_checkable


class SinkState(StrEnum):
    """The state of a transactional sink."""

    OPEN = "open"
    COMMITTED = "committed"
    ABORTED = "aborted"


@runtime_checkable
class TransactionalSink(Protocol):
    """Output that becomes visible only when it is committed.

    Streaming operations write plaintext or ciphertext to a sink and commit
    it only after the last record has been processed; on any failure they
    abort it. :func:`cryptography_suite.streaming.file_sink` is the
    filesystem implementation.
    """

    @property
    def max_write_size(self) -> int:
        """The largest chunk one ``write`` accepts."""
        ...

    def write(self, chunk: bytes) -> None:
        """Append ``chunk`` to the uncommitted output."""
        ...

    def commit(self) -> None:
        """Publish everything written, atomically."""
        ...

    def abort(self) -> None:
        """Discard everything written; safe to call more than once."""
        ...


__all__ = ["SinkState", "TransactionalSink"]
