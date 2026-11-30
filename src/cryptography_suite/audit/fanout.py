"""Deliver every audit event to several sinks (RFC-0028).

A service usually wants the tamper-evident audit chain *and* metrics. A
``Protector`` takes one ``audit_sink``; ``FanOutAuditSink`` passes each event
to every configured sink in order. Every sink is attempted even when an
earlier one fails, so a metrics outage never costs an audit record; the
first failure is then re-raised, and the protector's audit policy decides
what it means (with ``audit_required``, the operation fails).
"""

from __future__ import annotations

from typing import Final

from .events import AuditEvent, AuditSink

_MAX_SINKS: Final = 16


class FanOutAuditSink:
    """An ``AuditSink`` that forwards each event to every given sink."""

    def __init__(self, *sinks: AuditSink) -> None:
        if not 1 <= len(sinks) <= _MAX_SINKS:
            raise ValueError("FanOutAuditSink needs 1 to 16 sinks")
        if not all(isinstance(sink, AuditSink) for sink in sinks):
            raise TypeError("every sink must implement AuditSink")
        self._sinks = sinks

    def __repr__(self) -> str:
        return f"FanOutAuditSink(sinks={len(self._sinks)})"

    def emit(self, event: AuditEvent) -> None:
        first: Exception | None = None
        for sink in self._sinks:
            try:
                sink.emit(event)
            except Exception as error:
                if first is None:
                    first = error
        if first is not None:
            raise first


__all__ = ["FanOutAuditSink"]
