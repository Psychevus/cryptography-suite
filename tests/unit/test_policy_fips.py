"""FIPS mode (RFC-0027): approved wrapping algorithms on a FIPS backend."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import cryptography_suite_aws_kms as aws
import cryptography_suite_azure_keyvault as azure
import cryptography_suite_gcp_kms as gcp
import cryptography_suite_hashicorp_vault as vault
import pytest

from cryptography_suite import (
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    PolicyError,
    Protector,
    ProviderError,
)
from cryptography_suite import policy as policy_module
from cryptography_suite.providers import hierarchical, quorum
from cryptography_suite.providers.hpke import (
    _SPECS,
    HpkeKem,
    HpkeRecipientProvider,
    generate_private_key,
)

FIPS_WRAPPING_ALGORITHMS = policy_module.FIPS_WRAPPING_ALGORITHMS
CONTEXT = EncryptionContext({"tenant": "agency"}, purpose="records")


class Sink:
    def __init__(self) -> None:
        self.events: list[object] = []

    def emit(self, event: object) -> None:
        self.events.append(event)


@pytest.fixture
def fips_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "cryptography_suite.protector.fips_backend_active", lambda: True
    )


def _provider() -> tuple[HpkeRecipientProvider, KeyRef, KeyRef]:
    provider = HpkeRecipientProvider()
    p384 = provider.add_identity("p384", generate_private_key(HpkeKem.P384))
    x25519 = provider.add_identity("x25519", generate_private_key(HpkeKem.X25519))
    return provider, p384, x25519


def test_the_fips_profile() -> None:
    policy = Policy.fips(approved_providers=["cryptography-suite.hpke"])
    assert policy.profile == "fips"
    assert policy.audit_required and policy.require_fips_backend
    assert policy.approved_wrapping_algorithms == FIPS_WRAPPING_ALGORITHMS
    assert policy.permits_wrapping_algorithm("cs4-hpke-p384-hkdf-sha384-aes-256-gcm")
    assert not policy.permits_wrapping_algorithm(
        "cs4-hpke-x25519-hkdf-sha256-aes-256-gcm"
    )
    assert Policy.from_json(policy.to_json()) == policy
    assert Policy.from_json(policy.to_json()).policy_id == policy.policy_id
    narrow = Policy.fips(
        approved_providers=["cryptography-suite.hpke"],
        approved_wrapping_algorithms=["cs4-hpke-p384-hkdf-sha384-aes-256-gcm"],
    )
    assert narrow.policy_id != policy.policy_id
    with pytest.raises(TypeError):
        Policy.fips(approved_providers="cryptography-suite.hpke")


def test_earlier_policy_documents_and_identifiers_are_unchanged() -> None:
    for policy in (
        Policy(),
        Policy.development(),
        Policy.enterprise(approved_providers=["com.amazonaws.kms"]),
    ):
        document = json.loads(policy.to_json())
        assert "approved_wrapping_algorithms" not in document
        assert "require_fips_backend" not in document
        assert Policy.from_json(policy.to_json()).policy_id == policy.policy_id
    # A document that predates the new fields still parses to the same id.
    assert Policy.from_json(Policy().to_json()) == Policy()
    explicit = json.loads(Policy().to_json())
    explicit["approved_wrapping_algorithms"] = None
    explicit["require_fips_backend"] = False
    assert Policy.from_json(json.dumps(explicit)) == Policy()


def test_algorithm_lists_are_validated() -> None:
    for value, error in (
        (frozenset(), ValueError),
        ("cs4-hpke-p384-hkdf-sha384-aes-256-gcm", TypeError),
        (7, TypeError),
        ({""}, ValueError),
        ({"x" * 257}, ValueError),
        ({"bad\nalgorithm"}, ValueError),
        ({7}, ValueError),
    ):
        with pytest.raises(error):
            Policy(approved_wrapping_algorithms=value)  # type: ignore[arg-type]
    base: dict[str, Any] = {
        "profile": "fips",
        "allowed_provider_ids": frozenset({"cryptography-suite.hpke"}),
        "audit_required": True,
        "require_fips_backend": True,
        "approved_wrapping_algorithms": FIPS_WRAPPING_ALGORITHMS,
    }
    assert Policy(**base).profile == "fips"
    changes: tuple[dict[str, Any], ...] = (
        {"allowed_provider_ids": None},
        {"audit_required": False},
        {"require_fips_backend": False},
        {"approved_wrapping_algorithms": None},
        {"approved_wrapping_algorithms": {"cs4-hpke-x25519-hkdf-sha256-aes-256-gcm"}},
    )
    for change in changes:
        with pytest.raises(ValueError):
            Policy(**{**base, **change})
    with pytest.raises(ValueError):
        Policy(profile="secret")
    document = json.loads(Policy().to_json())
    document["approved_wrapping_algorithms"] = "not a list"
    with pytest.raises(TypeError):
        Policy.from_json(json.dumps(document))


def test_restriction_never_widens_algorithms() -> None:
    fips = Policy.fips(approved_providers=["cryptography-suite.hpke"])
    p384_only = frozenset({"cs4-hpke-p384-hkdf-sha384-aes-256-gcm"})
    custom = Policy(approved_wrapping_algorithms=p384_only)
    assert Policy().restrict(fips).profile == "fips"
    assert fips.restrict(Policy()).profile == "fips"
    assert fips.restrict(Policy()).require_fips_backend
    assert Policy().restrict(custom).approved_wrapping_algorithms == p384_only
    assert custom.restrict(Policy()).approved_wrapping_algorithms == p384_only
    assert fips.restrict(custom).approved_wrapping_algorithms == p384_only
    assert Policy().restrict(Policy()).approved_wrapping_algorithms is None
    enterprise = Policy.enterprise(approved_providers=["cryptography-suite.hpke"])
    assert Policy().restrict(enterprise).profile == "enterprise"
    disjoint = Policy(
        approved_wrapping_algorithms=frozenset({"aws-kms-symmetric-default"})
    )
    with pytest.raises(ValueError):
        custom.restrict(disjoint)


def test_protectors_refuse_to_run_without_a_fips_backend() -> None:
    provider, p384, _ = _provider()
    policy = Policy.fips(approved_providers=[provider.provider_id])
    assert policy_module.fips_backend_active() is False  # this test machine
    with pytest.raises(PolicyError) as captured:
        Protector(provider=provider, policy=policy, primary_key=p384, audit_sink=Sink())
    assert captured.value.code is ErrorCode.POLICY_DENIED


def test_fips_backend_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    class Backend:
        _fips_enabled = True

    monkeypatch.setattr(policy_module, "_backend", Backend())
    assert policy_module.fips_backend_active() is True
    monkeypatch.setattr(policy_module, "_backend", object())
    assert policy_module.fips_backend_active() is False


def test_only_approved_recipients_are_sealed_or_opened(fips_backend: None) -> None:
    provider, p384, x25519 = _provider()
    policy = Policy.fips(approved_providers=[provider.provider_id])
    # The X25519 key is trusted for opening, so the refusals below are the
    # FIPS policy's, not the trusted-key rule's (RFC-0031).
    approved = Protector(
        provider=provider,
        policy=policy,
        primary_key=p384,
        decryption_keys=[x25519],
        audit_sink=Sink(),
    )
    envelope = approved.seal(b"classified", context=CONTEXT)
    assert approved.open(envelope, context=CONTEXT) == b"classified"

    # Sealing to a non-approved recipient emits nothing.
    mixed = Protector(
        provider=provider,
        policy=policy,
        primary_key=p384,
        additional_keys=[x25519],
        audit_sink=Sink(),
    )
    with pytest.raises(PolicyError) as sealing:
        mixed.seal(b"x", context=CONTEXT)
    assert sealing.value.code is ErrorCode.POLICY_DENIED

    # Opening skips non-approved recipients and refuses when none is left.
    permissive = Protector(
        provider=provider, policy=Policy(), primary_key=x25519, additional_keys=[p384]
    )
    both = permissive.seal(b"both", context=CONTEXT)
    assert approved.open(both, context=CONTEXT) == b"both"
    x25519_only = Protector(
        provider=provider, policy=Policy(), primary_key=x25519
    ).seal(b"x", context=CONTEXT)
    with pytest.raises(PolicyError) as opening:
        approved.open(x25519_only, context=CONTEXT)
    assert opening.value.code is ErrorCode.POLICY_DENIED
    with pytest.raises(PolicyError):
        approved.rewrap(both, destination_key=x25519)
    other = HpkeRecipientProvider(provider_id="example.other")
    other_key = other.add_identity("p384", generate_private_key(HpkeKem.P384))
    foreign = Protector(provider=other, policy=Policy(), primary_key=other_key).seal(
        b"x", context=CONTEXT
    )
    with pytest.raises(ProviderError) as unknown:
        approved.open(foreign, context=CONTEXT)
    assert unknown.value.code is ErrorCode.KEY_NOT_FOUND
    assert replace(policy, profile="custom").permits_wrapping_algorithm(
        "cs4-hpke-p384-hkdf-sha384-aes-256-gcm"
    )


def test_the_approved_list_names_real_algorithms_and_excludes_the_rest() -> None:
    known = {spec.algorithm for spec in _SPECS.values()}
    known |= {hierarchical.WRAPPING_ALGORITHM, quorum.WRAPPING_ALGORITHM}
    known |= {
        aws.WRAPPING_ALGORITHM,
        azure.WRAPPING_ALGORITHM,
        vault.WRAPPING_ALGORITHM,
    }
    known |= set(gcp.WRAPPING_ALGORITHMS)
    assert FIPS_WRAPPING_ALGORITHMS <= known
    excluded = known - FIPS_WRAPPING_ALGORITHMS
    assert excluded == {
        _SPECS[HpkeKem.X25519].algorithm,
        _SPECS[HpkeKem.MLKEM768_X25519].algorithm,
        "gcp-kms-xwing-hpke-sha256-aes-256-gcm",
        quorum.WRAPPING_ALGORITHM,
        vault.WRAPPING_ALGORITHM,
    }
