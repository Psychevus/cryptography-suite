"""OpenTelemetry metrics and span events (RFC-0028), and audit fan-out."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography_suite_opentelemetry import (
    DURATION_METRIC,
    OPERATIONS_METRIC,
    OpenTelemetryAuditSink,
)
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    ContextMismatchError,
    EncryptionContext,
    ErrorCode,
    Policy,
    Protector,
)
from cryptography_suite.audit import AuditEvent
from cryptography_suite.audit.chain import AuditChain, verify_audit_chain
from cryptography_suite.audit.fanout import FanOutAuditSink

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="telemetry")


class Instrument:
    def __init__(self) -> None:
        self.points: list[tuple[float, dict[str, str]]] = []

    def add(self, value: float, attributes: dict[str, str]) -> None:
        self.points.append((value, attributes))

    def record(self, value: float, attributes: dict[str, str]) -> None:
        self.points.append((value, attributes))


class Meter:
    def __init__(self) -> None:
        self.instruments: dict[str, Instrument] = {}

    def create_counter(self, name: str, **_: Any) -> Instrument:
        return self.instruments.setdefault(name, Instrument())

    def create_histogram(self, name: str, **_: Any) -> Instrument:
        return self.instruments.setdefault(name, Instrument())


class Span:
    def __init__(self, recording: bool = True) -> None:
        self.recording = recording
        self.events: list[tuple[str, dict[str, str]]] = []

    def is_recording(self) -> bool:
        return self.recording

    def add_event(self, name: str, attributes: dict[str, str]) -> None:
        self.events.append((name, attributes))


def _event(outcome: str, operation_id: str = "op_1", **changes: Any) -> AuditEvent:
    event = AuditEvent(
        schema_version="cs-audit/1",
        event_id=f"evt_{outcome}",
        occurred_at=datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC),
        operation_id=operation_id,
        event_type=f"seal.{outcome}",
        outcome=outcome,
        policy_id="cs-policy-v1:abc",
        provider_id="test.kms",
    )
    return replace(event, **changes)


def test_operations_durations_and_span_events() -> None:
    meter, span = Meter(), Span()
    sink = OpenTelemetryAuditSink(meter, span_source=lambda: span)
    started = _event("started")
    sink.emit(started)
    assert repr(sink) == "OpenTelemetryAuditSink(pending_operations=1)"
    sink.emit(
        _event(
            "failed",
            occurred_at=started.occurred_at + timedelta(milliseconds=250),
            error_code=ErrorCode.PROVIDER_TIMEOUT,
        )
    )
    counter = meter.instruments[OPERATIONS_METRIC]
    duration = meter.instruments[DURATION_METRIC]
    assert counter.points == [
        (
            1,
            {
                "cryptosuite.operation": "seal",
                "cryptosuite.outcome": "failed",
                "cryptosuite.provider_id": "test.kms",
                "error.type": "PROVIDER_TIMEOUT",
            },
        )
    ]
    assert duration.points[0][0] == pytest.approx(0.25)
    assert [name for name, _ in span.events] == [
        "cryptosuite.seal.started",
        "cryptosuite.seal.failed",
    ]
    assert span.events[1][1]["cryptosuite.operation_id"] == "op_1"
    # Metric attributes never carry identifiers.
    for _, attributes in counter.points + duration.points:
        assert not {"cryptosuite.operation_id", "cryptosuite.policy_id"} & set(
            attributes
        )

    # A completion without a recorded start is counted but not timed; a
    # clock that went backwards records zero; no provider means no label.
    sink.emit(_event("succeeded", operation_id="op_unknown", provider_id=None))
    assert "cryptosuite.provider_id" not in counter.points[-1][1]
    assert len(duration.points) == 1
    sink.emit(_event("started", operation_id="op_2"))
    sink.emit(
        _event(
            "succeeded",
            operation_id="op_2",
            occurred_at=started.occurred_at - timedelta(seconds=1),
        )
    )
    assert duration.points[-1][0] == 0.0


def test_pending_operations_are_bounded_and_spans_optional() -> None:
    meter = Meter()
    sink = OpenTelemetryAuditSink(meter, max_pending=2)
    for number in range(3):
        sink.emit(_event("started", operation_id=f"op_{number}"))
    assert repr(sink) == "OpenTelemetryAuditSink(pending_operations=2)"
    sink.emit(_event("succeeded", operation_id="op_0"))  # evicted: untimed
    assert (
        DURATION_METRIC not in meter.instruments
        or not meter.instruments[DURATION_METRIC].points
    )
    quiet = OpenTelemetryAuditSink(Meter(), span_source=lambda: Span(recording=False))
    quiet.emit(_event("started"))
    no_span = OpenTelemetryAuditSink(Meter(), span_source=lambda: None)
    no_span.emit(_event("started"))
    with pytest.raises(TypeError):
        sink.emit("not an event")  # type: ignore[arg-type]


def test_construction_is_validated() -> None:
    with pytest.raises(TypeError):
        OpenTelemetryAuditSink(object())
    with pytest.raises(TypeError):
        OpenTelemetryAuditSink(Meter(), span_source=5)  # type: ignore[arg-type]
    for value in (0, 1_000_001, True):
        with pytest.raises(ValueError):
            OpenTelemetryAuditSink(Meter(), max_pending=value)


class Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write_record(self, line: str) -> None:
        self.lines.append(line)


class Broken:
    def __init__(self) -> None:
        self.calls = 0

    def emit(self, event: AuditEvent) -> None:
        self.calls += 1
        raise RuntimeError("metrics backend unavailable")


def test_fan_out_delivers_to_every_sink_even_when_one_fails() -> None:
    broken, lines = Broken(), Lines()
    key = ed25519.Ed25519PrivateKey.generate()
    chain = AuditChain(lines, key, chain_id="prod.fanout")
    fan = FanOutAuditSink(broken, chain)
    assert repr(fan) == "FanOutAuditSink(sinks=2)"
    with pytest.raises(RuntimeError):
        fan.emit(_event("started"))
    assert broken.calls == 1 and len(lines.lines) == 1  # the chain still recorded
    # With several failures, every sink is still tried and the first error wins.
    second = Broken()
    second_error = RuntimeError("second")

    def fail_differently(event: AuditEvent) -> None:
        second.calls += 1
        raise second_error

    second.emit = fail_differently  # type: ignore[method-assign]
    with pytest.raises(RuntimeError) as first_error:
        FanOutAuditSink(broken, second).emit(_event("started", operation_id="op_x"))
    assert str(first_error.value) == "metrics backend unavailable"
    assert (broken.calls, second.calls) == (2, 1)
    FanOutAuditSink(chain).emit(_event("succeeded"))
    verify_audit_chain(lines.lines, key.public_key(), chain_id="prod.fanout")
    with pytest.raises(ValueError):
        FanOutAuditSink()
    with pytest.raises(ValueError):
        FanOutAuditSink(*([chain] * 17))
    with pytest.raises(TypeError):
        FanOutAuditSink(object())  # type: ignore[arg-type]


def test_with_the_real_opentelemetry_sdk() -> None:
    """Metrics and span events through the OpenTelemetry SDK itself."""
    sdk_metrics = pytest.importorskip("opentelemetry.sdk.metrics")
    metric_export = pytest.importorskip("opentelemetry.sdk.metrics.export")
    sdk_trace = pytest.importorskip("opentelemetry.sdk.trace")
    span_export = pytest.importorskip("opentelemetry.sdk.trace.export")
    in_memory = pytest.importorskip(
        "opentelemetry.sdk.trace.export.in_memory_span_exporter"
    )

    reader = metric_export.InMemoryMetricReader()
    meter_provider = sdk_metrics.MeterProvider(metric_readers=[reader])
    exporter = in_memory.InMemorySpanExporter()
    tracer_provider = sdk_trace.TracerProvider()
    tracer_provider.add_span_processor(span_export.SimpleSpanProcessor(exporter))
    tracer = tracer_provider.get_tracer("test")
    from opentelemetry import trace

    lines = Lines()
    key = ed25519.Ed25519PrivateKey.generate()
    telemetry = OpenTelemetryAuditSink(
        meter_provider.get_meter("test"), span_source=trace.get_current_span
    )
    kms = FakeKeyProvider("test.kms")
    protector = Protector(
        provider=kms,
        policy=Policy.enterprise(approved_providers=["test.kms"]),
        primary_key=kms.add_key("data"),
        audit_sink=FanOutAuditSink(
            AuditChain(lines, key, chain_id="prod.otel"), telemetry
        ),
    )
    with tracer.start_as_current_span("request"):
        envelope = protector.seal(b"observed", context=CONTEXT)
        assert protector.open(envelope, context=CONTEXT) == b"observed"
        with pytest.raises(ContextMismatchError):
            protector.open(envelope, context=EncryptionContext({"tenant": "other"}))

    data = reader.get_metrics_data()
    points: dict[str, list[Any]] = {}
    for resource in data.resource_metrics:
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                points[metric.name] = list(metric.data.data_points)
    outcomes = sorted(
        (
            point.attributes["cryptosuite.operation"],
            point.attributes["cryptosuite.outcome"],
            point.attributes.get("error.type"),
            point.value,
        )
        for point in points[OPERATIONS_METRIC]
    )
    assert outcomes == [
        ("open", "failed", "CONTEXT_MISMATCH", 1),
        ("open", "succeeded", None, 1),
        ("seal", "succeeded", None, 1),
    ]
    assert sum(point.count for point in points[DURATION_METRIC]) == 3
    (span,) = exporter.get_finished_spans()
    assert [event.name for event in span.events] == [
        "cryptosuite.seal.started",
        "cryptosuite.seal.succeeded",
        "cryptosuite.open.started",
        "cryptosuite.open.succeeded",
        "cryptosuite.open.started",
        "cryptosuite.open.failed",
    ]
    # The signed chain received every event too.
    verify_audit_chain(lines.lines, key.public_key(), chain_id="prod.otel")
    assert len(lines.lines) == 6
