"""An unavailable service or an unexpected open cannot pass the worksheet."""

from __future__ import annotations

import json
from unittest.mock import Mock

from cryptography_suite import Protector
from tools.service_trial import exercise


def test_client_error_is_redacted_and_blocks_readback() -> None:
    service = Mock(spec=Protector)
    service.seal.side_effect = RuntimeError("confidential.example/customer")
    report = exercise(service)
    assert report["round_trip"] == "error"
    assert report["other_tenant"] == report["modified_data"] == "not-run"
    assert "confidential" not in json.dumps(report)
    service.open.assert_not_called()


def test_unexpected_acceptance_is_explicit() -> None:
    service = Mock(spec=Protector)
    service.seal.return_value = b"synthetic"
    service.open.side_effect = lambda *a, **k: service.seal.call_args.args[0]
    report = exercise(service)
    assert report["other_tenant"] == "unexpected-accept"
    assert report["modified_data"] == "not-run"
    assert report["service_evidence"] == "operator-required"


def test_corrupt_readback_fails_before_negative_controls() -> None:
    service = Mock(spec=Protector)
    service.seal.return_value = b"synthetic"
    service.open.return_value = b"other"
    report = exercise(service)
    assert report["round_trip"] == "mismatch"
    assert service.open.call_count == 1
