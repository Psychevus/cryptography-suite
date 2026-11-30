"""Every validation guard in the value models rejects what it claims to."""

from __future__ import annotations

import pickle
from datetime import UTC, datetime
from typing import Any

import pytest

from cryptography_suite import EncryptionContext, Envelope, KeyRef, Policy
from cryptography_suite._internal.secrets import SecretBytes
from cryptography_suite._internal.validation import validate_provider_id
from cryptography_suite.audit import AuditEvent
from cryptography_suite.envelope import EnvelopeMetadata
from cryptography_suite.envelope import models as envelope_models
from cryptography_suite.lifecycle import KeyRecord, KeyState
from cryptography_suite.providers import (
    KeyDescription,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_secret_bytes_lifecycle_and_refusals() -> None:
    secret = SecretBytes(b"abc")
    assert len(secret) == 3
    assert secret.closed is False
    assert repr(secret) == "SecretBytes(<redacted>)"
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    secret.close()
    secret.close()
    assert secret.closed is True
    with pytest.raises(ValueError):
        secret.readonly_view()


def test_provider_id_validation_rejects_non_strings() -> None:
    with pytest.raises(TypeError):
        validate_provider_id(7)


def _audit(**overrides: Any) -> AuditEvent:
    fields: dict[str, Any] = {
        "schema_version": "cs-audit/1",
        "event_id": "evt_1",
        "occurred_at": NOW,
        "operation_id": "op_1",
        "event_type": "seal.started",
        "outcome": "started",
        "policy_id": "policy",
    }
    fields.update(overrides)
    return AuditEvent(**fields)


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"schema_version": "cs-audit/2"}, ValueError),
        ({"occurred_at": "2026-01-01"}, TypeError),
        ({"event_id": 7}, TypeError),
        ({"transition": 7}, TypeError),
        ({"provider_id": 7}, TypeError),
        ({"provider_id": "a." + "b" * 253}, ValueError),
    ],
)
def test_audit_event_guards(overrides: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        _audit(**overrides)


@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ({"values": {7: "x"}}, TypeError),
        ({"values": {"": "x"}}, ValueError),
        ({"values": {"k": 7}}, TypeError),
    ],
)
def test_context_guards(arguments: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        EncryptionContext(**arguments)


def test_context_convenience_fields() -> None:
    context = EncryptionContext({"x": b"\x00"}, purpose="p", tenant_id="t")
    assert context.purpose == "p"
    assert context.tenant_id == "t"
    assert len(context) == 3
    assert EncryptionContext({"tenant_id": b"raw"}).tenant_id is None
    with pytest.raises(ValueError, match="tenant_id"):
        EncryptionContext({"tenant_id": "t"}, tenant_id="t")


def test_envelope_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(TypeError):
        Envelope("text")  # type: ignore[arg-type]
    monkeypatch.setattr(envelope_models, "_MAX_ENVELOPE_BYTES", 4)
    with pytest.raises(ValueError):
        Envelope(b"12345")


def _metadata(**overrides: Any) -> EnvelopeMetadata:
    fields: dict[str, Any] = {
        "format_name": "f",
        "profile": "one-shot",
        "major_version": 4,
        "minor_version": 0,
        "algorithm_suite": "s",
        "recipients": (KeyRef("example.provider", "k", "1"),),
        "plaintext_size": 0,
        "ciphertext_size": 0,
        "chunk_count": 0,
        "context_commitment_id": None,
        "created_at": None,
        "critical_features": (),
        "policy_id": "p",
    }
    fields.update(overrides)
    return EnvelopeMetadata(**fields)


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"context_commitment_id": ""}, TypeError),
        ({"recipients": ("not-a-keyref",)}, TypeError),
        ({"chunk_count": -1}, ValueError),
        ({"plaintext_size": -1}, ValueError),
    ],
)
def test_metadata_guards(overrides: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        _metadata(**overrides)


def test_lifecycle_record_requires_logical_id() -> None:
    with pytest.raises(ValueError):
        KeyRecord(
            logical_key_id="",
            key=KeyRef("example.provider", "k", "1"),
            state=KeyState.PRIMARY,
            generation=0,
        )


def _wrapped(**overrides: Any) -> WrappedKey:
    fields: dict[str, Any] = {
        "provider_id": "example.provider",
        "key_id": "k",
        "version": "1",
        "wrapping_algorithm": "w",
        "opaque_bytes": b"x",
        "metadata": {},
    }
    fields.update(overrides)
    return WrappedKey(**fields)


@pytest.mark.parametrize(
    ("build", "error"),
    [
        (
            lambda: ProviderRequest(deadline="soon", cancel=None, operation_id="o"),  # type: ignore[arg-type]
            TypeError,
        ),
        (
            lambda: ProviderRequest(deadline=None, cancel=None, operation_id=""),
            ValueError,
        ),
        (lambda: _wrapped(opaque_bytes="text"), TypeError),
        (lambda: _wrapped(metadata=["k"]), TypeError),
        (lambda: _wrapped(metadata={str(i): "v" for i in range(33)}), ValueError),
        (
            lambda: KeyDescription(
                key=KeyRef("example.provider", "k"),
                capabilities=frozenset(),
                state=ProviderKeyState.ENABLED,
                observed_at=NOW,
            ),
            ValueError,
        ),
    ],
)
def test_provider_model_guards(build: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        build()


def test_wrapped_key_accepts_bytes_like_material() -> None:
    assert _wrapped(opaque_bytes=bytearray(b"ab")).opaque_bytes == b"ab"


@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ({"required_context_keys": frozenset({""})}, ValueError),
    ],
)
def test_policy_guards(arguments: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        Policy(**arguments)


def test_policy_restrict_into_enterprise_and_json_edges() -> None:
    enterprise = Policy().restrict(Policy.enterprise(approved_providers=["k.example"]))
    assert enterprise.profile == "enterprise"
    assert enterprise.allowed_provider_ids == frozenset({"k.example"})
    assert Policy.from_json(Policy().to_json().decode("utf-8")) == Policy()
    with pytest.raises(ValueError):
        Policy.from_json(b"{" + b" " * (64 * 1024) + b"}")
    with pytest.raises(ValueError):
        Policy.from_json(7)  # type: ignore[arg-type]
    document = (
        Policy()
        .to_json()
        .replace(b'"required_context_keys":[]', b'"required_context_keys":null')
    )
    with pytest.raises(TypeError):
        Policy.from_json(document)
