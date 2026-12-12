"""An operator-invoked synthetic readback trial with no client discovery.

The caller supplies one authorized test Protector. This helper cannot
distinguish a live service from a fake. The operator must verify the service
audit log independently. See docs/v4/security/service-trial.md.
"""

from __future__ import annotations

import secrets

from cryptography_suite import (
    AuthenticationError,
    ContextMismatchError,
    EncryptionContext,
    Protector,
    __version__,
)


def exercise(protector: Protector) -> dict[str, str]:
    """Seal once and attempt three opens. Never return service or payload data."""
    context = EncryptionContext({"tenant": "trial-a"}, purpose="synthetic")
    other = EncryptionContext({"tenant": "trial-b"}, purpose="synthetic")
    payload = secrets.token_bytes(64)
    result = {
        "sdk": __version__,
        "service_evidence": "operator-required",
        "round_trip": "not-run",
        "other_tenant": "not-run",
        "modified_data": "not-run",
    }
    stage = "round_trip"
    try:
        envelope = bytes(protector.seal(payload, context=context))
        if not secrets.compare_digest(
            payload, protector.open(envelope, context=context)
        ):
            result[stage] = "mismatch"
            return result
        result[stage] = "passed"
        stage = "other_tenant"
        try:
            protector.open(envelope, context=other)
        except ContextMismatchError:
            result[stage] = "rejected"
        else:
            result[stage] = "unexpected-accept"
            return result
        stage = "modified_data"
        changed = envelope[:-1] + bytes([envelope[-1] ^ 1])
        try:
            protector.open(changed, context=context)
        except AuthenticationError:
            result[stage] = "rejected"
        else:
            result[stage] = "unexpected-accept"
    except Exception:
        # Keep unexpected SDK exceptions and endpoint details out of public JSON.
        result[stage] = "error"
    return result
