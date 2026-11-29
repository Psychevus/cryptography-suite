"""OpenTelemetry metrics and span events for cryptography-suite v4 (RFC-0028).

``OpenTelemetryAuditSink`` is an ``AuditSink`` that turns the ``cs-audit/1``
events a ``Protector`` emits into OpenTelemetry signals:

* ``cryptosuite.operations`` (counter): completed operations, by operation,
  outcome, provider, and error type;
* ``cryptosuite.operation.duration`` (histogram, seconds): time from each
  operation's ``started`` event to its ``succeeded`` or ``failed`` event;
* optionally, a span event on the current span for every audit event.

The application passes its own ``Meter`` (and, for span events, a function
such as ``opentelemetry.trace.get_current_span``); this package does not
import OpenTelemetry. Metric attributes are low-cardinality by construction:
operation and event identifiers, key hashes, and policy identifiers go only
into span events, never into metric attributes.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime
from typing import Any, Final

from cryptography_suite.audit import AuditEvent

__version__ = "4.0.0.dev0"

OPERATIONS_METRIC: Final = "cryptosuite.operations"
DURATION_METRIC: Final = "cryptosuite.operation.duration"
_DEFAULT_MAX_PENDING: Final = 10_000
_MAX_PENDING_LIMIT: Final = 1_000_000


class OpenTelemetryAuditSink:
    """An ``AuditSink`` that records operations as OpenTelemetry metrics."""

    def __init__(
        self,
        meter: Any,
        *,
        span_source: Callable[[], Any] | None = None,
        max_pending: int = _DEFAULT_MAX_PENDING,
    ) -> None:
        for method in ("create_counter", "create_histogram"):
            if not callable(getattr(meter, method, None)):
                raise TypeError("meter must be an OpenTelemetry Meter")
        if span_source is not None and not callable(span_source):
            raise TypeError("span_source must be callable")
        if type(max_pending) is not int or not 1 <= max_pending <= _MAX_PENDING_LIMIT:
            raise ValueError("max_pending must be 1..1000000")
        self._operations = meter.create_counter(
            OPERATIONS_METRIC,
            unit="{operation}",
            description="Completed cryptography-suite operations.",
        )
        self._duration = meter.create_histogram(
            DURATION_METRIC,
            unit="s",
            description="Duration of cryptography-suite operations.",
        )
        self._span_source = span_source
        self._max_pending = max_pending
        self._lock = threading.Lock()
        # operation_id -> started_at; bounded so abandoned operations
        # cannot grow it without limit.
        self._pending: OrderedDict[str, datetime] = OrderedDict()

    def __repr__(self) -> str:
        with self._lock:
            pending = len(self._pending)
        return f"OpenTelemetryAuditSink(pending_operations={pending})"

    @staticmethod
    def _attributes(event: AuditEvent) -> dict[str, str]:
        attributes = {
            "cryptosuite.operation": event.event_type.split(".", 1)[0],
            "cryptosuite.outcome": event.outcome,
        }
        if event.provider_id is not None:
            attributes["cryptosuite.provider_id"] = event.provider_id
        if event.error_code is not None:
            attributes["error.type"] = event.error_code.value
        return attributes

    def emit(self, event: AuditEvent) -> None:
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")
        attributes = self._attributes(event)
        if event.outcome == "started":
            with self._lock:
                self._pending[event.operation_id] = event.occurred_at
                while len(self._pending) > self._max_pending:
                    self._pending.popitem(last=False)
        else:
            with self._lock:
                started = self._pending.pop(event.operation_id, None)
            self._operations.add(1, attributes)
            if started is not None:
                elapsed = (event.occurred_at - started).total_seconds()
                self._duration.record(max(0.0, elapsed), attributes)
        if self._span_source is not None:
            span = self._span_source()
            recording = getattr(span, "is_recording", None)
            if callable(recording) and recording():
                span.add_event(
                    f"cryptosuite.{event.event_type}",
                    {
                        **attributes,
                        "cryptosuite.operation_id": event.operation_id,
                        "cryptosuite.policy_id": event.policy_id,
                    },
                )


__all__ = ["DURATION_METRIC", "OPERATIONS_METRIC", "OpenTelemetryAuditSink"]
