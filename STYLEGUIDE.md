# Style guide

The rules below keep the stable surface small, typed, and predictable. The
module layering is normative in
[docs/v4/architecture/dependency-rules.md](docs/v4/architecture/dependency-rules.md)
and enforced by `tests/contract/test_import_boundaries.py`.

## Layout

| Module | Role |
| --- | --- |
| `cryptography_suite` | The exact 15-name facade from RFC-0004; no logic |
| `protector` | Orchestration of seal, open, inspect, rewrap, and streams |
| `policy`, `context`, `errors` | Immutable value types and the typed error taxonomy |
| `envelope.codec`, `envelope.suites` | Wire format and cryptographic suite (internal) |
| `providers` | The provider protocol, its value models, bounded retries, the HPKE, quorum, and hierarchical providers, and the conformance kit |
| `cose` | COSE-HPKE messages and keys (draft-ietf-cose-hpke); imports only `_internal` and `errors` |
| `streaming` | `TransactionalSink`, `file_sink`, and the internal atomic filesystem sink |
| `audit` | Allowlisted `cs-audit/1` events, the sink protocol, fan-out, and the signed (classical or post-quantum hybrid) audit chain |
| `cli` | The `cryptosuite` command; calls public services only and is never imported by the root |
| `_internal` | Private helpers; never imported by users |
| `packages/*` | Separate distributions: providers import only `errors` and `providers`; the OpenTelemetry sink may also import `audit` |

## Code

- Python 3.11+, `ruff` formatting and linting, `mypy --strict` for the
  package, tests, and tools.
- Value types are frozen dataclasses that validate in `__post_init__` and
  copy their inputs. Collections become tuples, frozensets, or read-only
  mappings.
- Public functions take keyword-only options and never accept algorithm,
  nonce, key-size, or KDF choices.
- Validate types exactly (`type(x) is int` rejects `bool`). Bound every size
  and count before allocating.
- No import-time side effects: no environment reads, I/O, network, plugin
  discovery, or registry mutation.

## Errors and redaction

- Raise the typed errors from `cryptography_suite.errors` with a stable
  `ErrorCode`. Never put paths, key material, plaintext, context values,
  provider responses, or exception text into messages, `details`, or reprs.
- Convert third-party exceptions at the boundary with `raise ... from None`
  so their text is not chained into tracebacks.
- Authentication and context failures must stay indistinguishable in their
  messages.

## Secrets

- Keep SDK-owned secret bytes in `_internal.secrets.SecretBytes` or a
  `bytearray` that is wiped after use; release them in `finally` blocks.
- Reprs of anything that can hold secrets render only sizes or counts.

## Tests

- Every behavior has a test that fails without it; security properties have
  negative tests (tampering, truncation, wrong context, misuse).
- Parsers and policy algebra have Hypothesis properties; scale them with
  `property_examples()` so the scheduled deep run can raise the budget.
- Platform-specific behavior is tested on Linux, Windows, and macOS in CI.
- Line and branch coverage is 100% on the combined platform data; failure
  paths are tested by fault injection, dead code is deleted, and
  `pragma: no cover` is not used.
