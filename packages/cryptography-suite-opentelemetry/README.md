# cryptography-suite-opentelemetry

OpenTelemetry metrics and span events for
[cryptography-suite](https://github.com/Psychevus/cryptography-suite), the
policy-driven envelope encryption SDK.
Pre-release; not independently audited.

## Install

```console
python -m pip install "cryptography-suite-opentelemetry[otel]"
```

## Use

```python
from opentelemetry import metrics, trace

from cryptography_suite import Protector
from cryptography_suite.audit.chain import AuditChain
from cryptography_suite.audit.fanout import FanOutAuditSink
from cryptography_suite_opentelemetry import OpenTelemetryAuditSink

telemetry = OpenTelemetryAuditSink(
    metrics.get_meter("payments"),
    span_source=trace.get_current_span,  # optional span events
)
protector = Protector(
    ...,
    audit_sink=FanOutAuditSink(
        AuditChain(writer, signing_key, chain_id="prod.payments"), telemetry
    ),
)
```

You pass your `Meter`; the package does not import OpenTelemetry itself.

## Signals

| Signal | Kind | Attributes |
| --- | --- | --- |
| `cryptosuite.operations` | Counter of completed operations | `cryptosuite.operation`, `cryptosuite.outcome`, `cryptosuite.provider_id`, `error.type` |
| `cryptosuite.operation.duration` | Histogram, seconds | the same |
| `cryptosuite.<operation>.<outcome>` | Span event on the current span | the same, plus `cryptosuite.operation_id` and `cryptosuite.policy_id` |

- Metric attributes are low-cardinality: no operation, event, key, or
  envelope identifiers.
- Nothing secret is recorded: the sink sees only the allowlisted, redacted
  `cs-audit/1` event fields.
- `FanOutAuditSink` delivers each event to every sink even if one fails, so
  a metrics outage never costs a signed audit record.

## Documentation

- [Audit and observability](https://github.com/Psychevus/cryptography-suite/blob/main/docs/guide/audit-and-observability.md)
- [Security policy](https://github.com/Psychevus/cryptography-suite/blob/main/SECURITY.md)
