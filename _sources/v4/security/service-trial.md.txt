# Synthetic key-service trial

The release candidate is unaudited. Only run this exercise with permission
in a dedicated sandbox. A service may bill for requests. The operator owns
the client, audit sink, access approvals and cleanup. The helper accepts an
existing Protector and cannot discover credentials or choose endpoints.
It can invoke a real service only through the caller's configured client.

## Local rehearsal

Use the test environment from the reviewed checkout. The client tests run
the vendor SDKs against local test doubles. They never qualify as an
external service trial.

```console
python -m pytest -q tests/provider_packages -k synthetic_trial_report
python -m pytest -q tests/integration/test_runbooks.py
```

## External operator procedure

1. Choose a published RC and record the full tag revision, package
   versions, platform and UTC interval. Install the matching core and
   provider in a new environment. Review the helper source separately
   if it is newer than that tag. Confirm the imports resolve to installed
   wheels. Do not mix development and release distributions.
2. Select **one** authorized provider and a dedicated existing test key.
   Configure bounded calls, TLS, a test-only identity and an audit sink
   following the [key services guide](../../guide/key-services.md) and
   [audit instructions](../../guide/audit-and-observability.md). Avoid
   multi-provider fallback. Never grant key administration for this test.
3. In the reviewed checkout, pass the configured `protector` into the
   helper below. It generates 64 random bytes, seals once, then checks
   readback, a different tenant and a changed ciphertext. The number of
   network requests depends on the provider. Stop on any unexpected
   acceptance, mismatch, missing check or error.
4. Privately check both the SDK events and the service's own audit
   records for the expected identity, key version and calls. Some
   wrapping or rejection steps can happen locally. Record actual service
   use without assuming that each SDK call creates a network event.
5. For a separate incident exercise, walk through the
   [runbooks](../../guide/runbooks.md) with an operator and observer.
   Rehearse escalation with synthetic evidence. Keep real keys intact.
   Record the scope, timestamps, decisions, recovery outcome and follow-up
   owner. Do not label a discussion as a live incident drill.

<!-- not-run: requires the external operator's authorized sandbox -->
```python
import json

from tools.service_trial import exercise

report = exercise(protector)
print(json.dumps(report, sort_keys=True))
```

Expect `passed` for the round trip, `rejected` for each negative control
and `operator-required` for service evidence. The helper cannot prove
who ran it or whether a real service answered. Treat missing logs or an
unexpected result as a reason to investigate privately.

## What to report

A non-maintainer can use the [trial form](https://github.com/Psychevus/cryptography-suite/issues/new?template=trial.yml)
to publish the release, platform, service type, synthetic-only declaration,
method, outcomes including failures, and what the operator confirmed in
the service logs. Withhold credentials, account names, endpoints, key IDs,
billing data, record contents, full exception messages and raw logs.
Use [private disclosure](https://github.com/Psychevus/cryptography-suite/security/advisories/new)
for exploitable issues. One service trial only supports the tested scope.
