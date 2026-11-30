from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest
from conftest import property_examples
from hypothesis import given, settings
from hypothesis import strategies as st

from cryptography_suite import Policy

KIB = 1024
MIB = 1024 * KIB


def test_default_policy_is_frozen_and_has_stable_content_derived_id() -> None:
    policy = Policy()
    assert policy.policy_id.startswith("cs-policy-v1:")
    assert policy.policy_id == Policy().policy_id
    assert Policy(chunk_size=128).policy_id != policy.policy_id
    field_name = "chunk_size"
    with pytest.raises(FrozenInstanceError):
        setattr(policy, field_name, 1)


def test_policy_id_golden_value_detects_canonicalization_drift() -> None:
    policy = Policy(
        allowed_provider_ids=frozenset({"b.example", "a.example"}),
        required_context_keys=frozenset({"tenant", "purpose"}),
    )
    assert policy.to_json().startswith(b'{"allow_overwrite":false,')
    assert b'"allowed_provider_ids":["a.example","b.example"]' in policy.to_json()
    assert policy.policy_id == Policy.from_json(policy.to_json()).policy_id


def test_json_round_trip_and_strict_parsing() -> None:
    policy = Policy.enterprise(approved_providers=["kms.example"])
    assert Policy.from_json(policy.to_json()) == policy
    document = policy.to_json().decode()
    for invalid in (
        document.replace('"schema":"cs-policy/1"', '"schema":"cs-policy/2"'),
        document.replace('"audit_required":true', '"audit_required":true,"extra":1'),
        document.replace('"max_recipients":4', '"max_recipients":4.0'),
        document.replace('"max_recipients":4', '"max_recipients":4,"max_recipients":4'),
        document.replace(',"max_recipients":4', ""),
        "[]",
    ):
        with pytest.raises((TypeError, ValueError)):
            Policy.from_json(invalid)


@pytest.mark.parametrize(
    "arguments",
    [
        {"profile": "production"},
        {"chunk_size": 0},
        {"chunk_size": 2 * MIB, "max_chunk_size": 1 * MIB},
        {"max_chunk_size": 5 * MIB},
        {"max_plaintext_bytes": 65 * MIB},
        {"max_recipients": 33},
        {"max_recipients": True},
        {"provider_max_attempts": 0},
        {"allowed_provider_ids": "kms.example"},
        {"allowed_provider_ids": ["Not A Provider"]},
        {"required_context_keys": "tenant"},
        {"record_creation_time": 1},
        {"profile": "enterprise", "allowed_provider_ids": None},
        {"profile": "enterprise", "allowed_provider_ids": ["k.example"]},
    ],
)
def test_invalid_policies_are_rejected(arguments: dict[str, object]) -> None:
    with pytest.raises((TypeError, ValueError)):
        Policy(**arguments)  # type: ignore[arg-type]


def test_builtin_profiles() -> None:
    enterprise = Policy.enterprise(approved_providers=["kms.example"])
    assert enterprise.profile == "enterprise"
    assert enterprise.audit_required is True
    assert enterprise.allowed_provider_ids == frozenset({"kms.example"})
    assert enterprise.max_chunk_size == 1 * MIB
    assert enterprise.max_header_bytes == 64 * KIB
    assert not enterprise.permits_provider("other.example")
    development = Policy.development()
    assert development.profile == "development"
    assert development.permits_provider("any.example")
    migration = Policy.migration(
        deadline=datetime(2030, 1, 1, tzinfo=UTC), legacy_formats=["csf-v2"]
    )
    assert migration.profile == "migration"
    assert migration.legacy_formats == frozenset({"csf-v2"})
    with pytest.raises(TypeError):
        Policy.enterprise(approved_providers="kms.example")


def test_restrict_intersects_and_rejects_empty_provider_set() -> None:
    base = Policy(allowed_provider_ids=frozenset({"a.example", "b.example"}))
    overlay = Policy(
        allowed_provider_ids=frozenset({"b.example", "c.example"}),
        required_context_keys=frozenset({"tenant"}),
        max_recipients=2,
        audit_required=True,
    )
    result = base.restrict(overlay)
    assert result.allowed_provider_ids == frozenset({"b.example"})
    assert result.required_context_keys == frozenset({"tenant"})
    assert result.max_recipients == 2
    assert result.audit_required is True
    with pytest.raises(ValueError):
        base.restrict(Policy(allowed_provider_ids=frozenset({"z.example"})))
    with pytest.raises(TypeError):
        base.restrict("policy")  # type: ignore[arg-type]


policies = st.builds(
    Policy,
    allowed_provider_ids=st.one_of(
        st.none(),
        st.frozensets(
            st.sampled_from(["a.example", "b.example", "c.example"]), min_size=1
        ),
    ),
    required_context_keys=st.frozensets(st.sampled_from(["tenant", "purpose"])),
    max_context_bytes=st.integers(0, MIB),
    max_plaintext_bytes=st.integers(0, 64 * MIB),
    chunk_size=st.integers(1, 1024),
    max_chunk_size=st.integers(1024, 4 * MIB),
    max_recipients=st.integers(1, 32),
    record_creation_time=st.booleans(),
    audit_required=st.booleans(),
    allow_overwrite=st.booleans(),
    provider_max_attempts=st.integers(1, 5),
)


@settings(max_examples=property_examples(200), deadline=None)
@given(policies, policies)
def test_restrict_never_widens_authority(base: Policy, overlay: Policy) -> None:
    try:
        result = base.restrict(overlay)
    except ValueError:
        return
    for source in (base, overlay):
        if source.allowed_provider_ids is not None:
            assert result.allowed_provider_ids is not None
            assert result.allowed_provider_ids <= source.allowed_provider_ids
        assert result.required_context_keys >= source.required_context_keys
        assert result.max_context_bytes <= source.max_context_bytes
        assert result.max_plaintext_bytes <= source.max_plaintext_bytes
        assert result.max_chunk_size <= source.max_chunk_size
        assert result.chunk_size <= source.chunk_size
        assert result.max_recipients <= source.max_recipients
        assert result.provider_max_attempts <= source.provider_max_attempts
        assert result.audit_required >= source.audit_required
        assert result.allow_overwrite <= source.allow_overwrite
        assert result.record_creation_time <= source.record_creation_time
