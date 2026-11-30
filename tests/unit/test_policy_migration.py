"""RFC-0008: legacy migration is an explicit, deadline-bound policy grant."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest

from cryptography_suite import Policy

DEADLINE = datetime(2027, 6, 30, tzinfo=UTC)


def _migration(*formats: str, deadline: datetime = DEADLINE, **base: object) -> Policy:
    return Policy.migration(
        deadline=deadline,
        legacy_formats=formats or ("csf-v2",),
        base=Policy(**base) if base else None,  # type: ignore[arg-type]
    )


def test_the_default_policy_permits_no_legacy_format() -> None:
    policy = Policy()
    assert policy.legacy_formats == frozenset()
    assert policy.migration_deadline is None
    assert not policy.permits_legacy_format("csf-v2", now=DEADLINE - timedelta(days=1))
    # The new fields are not written at their defaults, so earlier
    # identifiers are unchanged.
    assert "legacy_formats" not in json.loads(policy.to_json())
    assert (
        policy.policy_id == "cs-policy-v1:rYoorsHEPr6CMQWgcIBaLNfmmp3wUldtyVrG7rh_pnY"
    )


def test_a_migration_policy_permits_named_formats_until_its_deadline() -> None:
    policy = _migration("csf-v2", "raw-aes")
    assert policy.profile == "migration"
    before, after = DEADLINE - timedelta(seconds=1), DEADLINE
    assert policy.permits_legacy_format("raw-aes", now=before)
    assert not policy.permits_legacy_format("raw-aes", now=after)
    assert not policy.permits_legacy_format("csf-v1", now=before)


def test_a_migration_grant_is_added_to_a_base_policy() -> None:
    enterprise = Policy.enterprise(approved_providers=["com.amazonaws.kms"])
    granted = Policy.migration(
        deadline=DEADLINE, legacy_formats=["csf-v2"], base=enterprise
    )
    assert granted.profile == "enterprise"
    assert granted.allowed_provider_ids == enterprise.allowed_provider_ids
    assert granted.audit_required
    assert granted.legacy_formats == frozenset({"csf-v2"})
    with pytest.raises(TypeError):
        Policy.migration(deadline=DEADLINE, legacy_formats=["csf-v2"], base="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Policy.migration(deadline=DEADLINE, legacy_formats="csf-v2")


def test_the_deadline_is_normalized_to_utc() -> None:
    tehran = timezone(timedelta(hours=3, minutes=30))
    policy = _migration(deadline=datetime(2027, 6, 30, 3, 30, tzinfo=tehran))
    assert policy.migration_deadline == DEADLINE
    assert policy.migration_deadline.tzinfo is UTC


@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ({"legacy_formats": frozenset({"csf-v2"})}, ValueError),  # no deadline
        ({"migration_deadline": DEADLINE}, ValueError),  # no formats
        (
            {
                "legacy_formats": frozenset({"csf-v2"}),
                "migration_deadline": datetime(2027, 1, 1),
            },
            TypeError,
        ),
        ({"legacy_formats": "csf-v2", "migration_deadline": DEADLINE}, TypeError),
        (
            {"legacy_formats": frozenset({"CSF V2"}), "migration_deadline": DEADLINE},
            ValueError,
        ),
        (
            {"legacy_formats": frozenset({7}), "migration_deadline": DEADLINE},
            ValueError,
        ),
        ({"profile": "migration"}, ValueError),
    ],
)
def test_legacy_fields_are_validated(
    arguments: dict[str, object], error: type[Exception]
) -> None:
    with pytest.raises(error):
        Policy(**arguments)  # type: ignore[arg-type]


def test_migration_policies_round_trip_through_json() -> None:
    policy = _migration("csf-v2", "raw-aes")
    document = json.loads(policy.to_json())
    assert document["legacy_formats"] == ["csf-v2", "raw-aes"]
    assert document["migration_deadline"] == "2027-06-30T00:00:00+00:00"
    restored = Policy.from_json(policy.to_json())
    assert restored == policy and restored.policy_id == policy.policy_id
    document["migration_deadline"] = 1
    with pytest.raises(TypeError):
        Policy.from_json(json.dumps(document))


def test_restrict_never_adds_legacy_permission() -> None:
    first = _migration("csf-v2", "raw-aes", deadline=DEADLINE)
    second = _migration("raw-aes", "csf-v1", deadline=DEADLINE - timedelta(days=10))
    both = first.restrict(second)
    assert both.legacy_formats == frozenset({"raw-aes"})
    assert both.migration_deadline == DEADLINE - timedelta(days=10)
    assert both.profile == "migration"
    # A policy without the grant removes it.
    plain = first.restrict(Policy())
    assert plain.legacy_formats == frozenset() and plain.migration_deadline is None
    assert plain.profile == "custom"
    assert Policy().restrict(first).legacy_formats == frozenset()
    enterprise = first.restrict(Policy.enterprise(approved_providers=["a.example"]))
    assert enterprise.profile == "enterprise" and not enterprise.legacy_formats
