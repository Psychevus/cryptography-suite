# cryptography-suite-opentelemetry

OpenTelemetry metrics and span events for
[cryptography-suite](https://github.com/Psychevus/cryptography-suite) v4.
Pre-release; not independently audited.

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
        AuditChain(writer, signing_key, chain_id="prod"), telemetry
    ),
)
```

| Signal | Kind | Attributes |
| --- | --- | --- |
| `cryptosuite.operations` | Counter of completed operations | `cryptosuite.operation`, `cryptosuite.outcome`, `cryptosuite.provider_id`, `error.type` |
| `cryptosuite.operation.duration` | Histogram, seconds | same |
| `cryptosuite.<operation>.<outcome>` | Span event on the current span | same, plus `cryptosuite.operation_id` and `cryptosuite.policy_id` |

- Metric attributes are low-cardinality: no operation, event, key, or
  envelope identifiers.
- Nothing secret is ever recorded: the sink sees only the allowlisted,
  redacted `cs-audit/1` event fields.
- You pass your `Meter`; the package does not import OpenTelemetry (install
  the `otel` extra for the API).
- `FanOutAuditSink` delivers each event to every sink even if one fails, so
  a metrics outage never costs a signed audit record.
