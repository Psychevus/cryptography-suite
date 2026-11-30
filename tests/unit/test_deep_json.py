"""RFC-0035 AUDIT-1 and SYS-4: deeply nested JSON is a documented error.

Python's ``json`` raises ``RecursionError``, which is not a ``ValueError``,
on deep nesting. Every parser of untrusted JSON reports it as its own
malformed-input error instead.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from cryptography_suite import Policy
from cryptography_suite.audit import AuditEvent
from cryptography_suite.audit.chain import (
    AuditChain,
    AuditChainError,
    AuditChainFailure,
    verify_audit_chain,
)
from cryptography_suite.cli.config import UsageError, parse_json
from cryptography_suite.providers.hierarchical import BranchKeyRecord
from cryptography_suite.providers.quorum import RecoveryCeremony, ShareRequest

DEEP = ["[" * 5000, '{"a":' * 5000, "[" * 5000 + "]" * 5000]


class _Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write_record(self, line: str) -> None:
        self.lines.append(line)


@pytest.mark.parametrize("payload", DEEP)
def test_the_audit_verifier_reports_malformed(payload: str) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    sink = _Lines()
    AuditChain(sink, key, chain_id="prod.payments").emit(
        AuditEvent(
            schema_version="cs-audit/1",
            event_id="evt_1",
            occurred_at=datetime(2026, 11, 30, tzinfo=UTC),
            operation_id="op_1",
            event_type="seal.succeeded",
            outcome="succeeded",
            policy_id="cs-policy-v1:abc",
        )
    )
    with pytest.raises(AuditChainError) as raised:
        verify_audit_chain(
            [sink.lines[0], payload], key.public_key(), chain_id="prod.payments"
        )
    assert raised.value.reason is AuditChainFailure.MALFORMED


@pytest.mark.parametrize("payload", DEEP)
def test_every_other_parser_reports_its_own_error(payload: str) -> None:
    with pytest.raises(ValueError):
        Policy.from_json(payload)
    with pytest.raises(ValueError):
        BranchKeyRecord.from_json(payload)
    with pytest.raises(ValueError):
        ShareRequest.from_json(payload)
    with pytest.raises(ValueError):
        RecoveryCeremony().accept(payload)
    with pytest.raises(UsageError):
        parse_json(payload.encode(), "provider config")
