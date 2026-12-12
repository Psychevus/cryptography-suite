"""Synthetic migration contracts. No live service or published artifact needed."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from unittest.mock import patch

import pytest
from conftest import REPO_ROOT
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend

from cryptography_suite import (
    AuthenticationError,
    ContextMismatchError,
    EncryptionContext,
    KeyRef,
    Policy,
    Protector,
)
from cryptography_suite.audit.chain import HybridSigningKey
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    post_quantum_available,
)
from tools import pq_migration as lab
from tools.verify_pq_evidence import verify

pytestmark = pytest.mark.skipif(
    not post_quantum_available() or not backend.mldsa_supported(),
    reason="experiment requires both ML-KEM and ML-DSA",
)


@pytest.mark.parametrize("size", [0, 1, 65535, 65536, 65537, 1024 * 1024])
def test_full_reopen_and_detached_verification(size: int) -> None:
    plan, keys, ctx, source = lab.fixture(size)
    signer = HybridSigningKey.generate()
    target, signature = lab.migrate(plan, keys, ctx, source, signer)
    assert hashlib.sha256(source).hexdigest() == plan.source_sha256
    assert inspect_envelope(target).recipients == (plan.primary, plan.recovery)
    assert inspect_envelope(target).plaintext_size == size
    lab.verify_migration(plan, keys, ctx, source, target)
    lab.verify_receipt(plan, target, signature, signer.public_key())


def _flip(data: bytes, index: int = -1) -> bytes:
    buf = bytearray(data)
    buf[index] ^= 1
    return bytes(buf)


def test_refuse_before_unwrap_or_wrap() -> None:
    plan, keys, ctx, source = lab.fixture(16)
    signer = HybridSigningKey.generate()
    with (
        patch.object(HpkeRecipientProvider, "unwrap_data_key") as unwrap,
        patch.object(HpkeRecipientProvider, "wrap_data_key") as wrap,
    ):
        for invalid in (
            replace(keys, recovery=keys.old),
            replace(keys, recovery=keys.primary),
            replace(keys, primary=keys.recovery),
            replace(keys, primary=lab.Identities.generate().primary),
        ):
            with pytest.raises(lab.Refused):
                lab.migrate(plan, invalid, ctx, source, signer)
        alias = KeyRef(lab.PROVIDER, "primary")
        with pytest.raises(lab.Refused):
            lab.migrate(replace(plan, primary=alias), keys, ctx, source, signer)
        with pytest.raises(lab.Refused, match="generation"):
            lab.migrate(plan, keys, ctx, _flip(source), signer)
        unwrap.assert_not_called()
        wrap.assert_not_called()


def test_source_and_context_must_authenticate_before_any_write() -> None:
    plan, keys, ctx, source = lab.fixture(42)
    signer = HybridSigningKey.generate()
    bad = _flip(source)
    wrong = EncryptionContext({"tenant": "other", "object": "42"}, purpose="archive")
    with patch.object(HpkeRecipientProvider, "wrap_data_key") as wrap:
        with pytest.raises(AuthenticationError):
            lab.migrate(keys.authorize(bad), keys, ctx, bad, signer)
        with pytest.raises(ContextMismatchError):
            lab.migrate(plan, keys, wrong, source, signer)
        wrap.assert_not_called()


def test_receipt_pins_signer_job_source_policy_and_target() -> None:
    plan, keys, ctx, source = lab.fixture(1)
    signer = HybridSigningKey.generate()
    target, signature = lab.migrate(plan, keys, ctx, source, signer)
    public = signer.public_key()
    for changed in (
        replace(plan, job_id="replayed"),
        replace(plan, source_sha256="0" * 64),
        replace(plan, recovery=plan.primary),
    ):
        with pytest.raises(InvalidSignature):
            lab.verify_receipt(changed, target, signature, public)
    for altered in (_flip(signature, 0), _flip(signature), signature[:64]):
        with pytest.raises(InvalidSignature):
            lab.verify_receipt(plan, target, altered, public)
    with pytest.raises(InvalidSignature):
        lab.verify_receipt(
            plan, target, signature, HybridSigningKey.generate().public_key()
        )
    with pytest.raises(InvalidSignature):
        lab.verify_receipt(plan, _flip(target), signature, public)
    with pytest.raises(AuthenticationError):
        lab.verify_migration(plan, keys, ctx, source, _flip(target))
    with patch.object(lab, "STRICT", replace(lab.STRICT, max_recipients=3)):
        with pytest.raises(InvalidSignature):
            lab.verify_receipt(plan, target, signature, public)


def test_reject_valid_alternatives_and_wrong_content() -> None:
    plan, keys, ctx, source = lab.fixture(1)
    provider = HpkeRecipientProvider(provider_id=lab.PROVIDER)
    provider.add_identity("primary", keys.primary)
    provider.add_identity("recovery", keys.recovery)
    provider.add_identity("legacy", keys.old)

    def seal(extra: KeyRef, policy: Policy, content: bytes) -> bytes:
        writer = Protector(
            provider=provider,
            policy=policy,
            primary_key=plan.primary,
            additional_keys=[extra],
        )
        return bytes(writer.seal(content, context=ctx))

    mixed = seal(plan.old, Policy(), b"\x00")
    # An algorithm allowlist on a reader can still select the hybrid path.
    reader = Protector(provider=provider, policy=lab.STRICT, primary_key=plan.primary)
    assert reader.open(mixed, context=ctx) == b"\x00"
    for other in (mixed, seal(plan.recovery, Policy(), b"\x00")):
        with pytest.raises(lab.Refused, match="manifest"):
            lab.verify_migration(plan, keys, ctx, source, other)
    with pytest.raises(lab.Refused, match="content"):
        lab.verify_migration(
            plan, keys, ctx, source, seal(plan.recovery, lab.STRICT, b"x")
        )


def test_a_failed_readback_cannot_produce_a_receipt() -> None:
    plan, keys, ctx, source = lab.fixture(1)
    signer = HybridSigningKey.generate()
    with (
        patch.object(lab, "verify_migration", side_effect=lab.Refused("readback")),
        patch.object(HybridSigningKey, "sign") as sign,
    ):
        with pytest.raises(lab.Refused, match="readback"):
            lab.migrate(plan, keys, ctx, source, signer)
        sign.assert_not_called()


def test_equal_key_observations_cannot_be_approved() -> None:
    plan, keys, ctx, source = lab.fixture(1)
    signer = HybridSigningKey.generate()
    target, _ = lab.migrate(plan, keys, ctx, source, signer)
    # Inject a repeated observation without replacing the random generator.
    same = b"tag-a"
    other = b"tag-b"
    for tags, reason in (
        ((same, same), "retained"),
        ((same, other, same), "retained"),
        ((same, other, b"tag-c"), "disagree"),
    ):
        with (
            patch.object(lab, "_read", side_effect=[(b"\x00", t) for t in tags]),
            pytest.raises(lab.Refused, match=reason),
        ):
            lab.verify_migration(plan, keys, ctx, source, target)


def test_real_controls_and_demo() -> None:
    lines = lab.demonstrate()
    assert "original data key" in lines[1]
    assert "3373 bytes" in lines[3]
    assert "Exposure unchanged" in lines[-1]
    graphic = (REPO_ROOT / "docs/v4/research/migration.svg").read_text("utf-8")
    for line in lines:
        assert line.split("| ", 1)[1] in graphic


def test_published_example_verifies_without_the_sdk() -> None:
    raw = (REPO_ROOT / "docs/v4/research/synthetic-evidence.json").read_bytes()
    fingerprint = "ce88c54585543f68133f2201e991a4c3a6b8cfcd4d2c0217e6b86fa87224cdd2"
    job = "82006eb26e6b6f9904023a4ae4bf2579"
    verify(raw, fingerprint, job)
    with pytest.raises(ValueError, match="generation"):
        verify(raw, fingerprint, "other")
    with pytest.raises(ValueError, match="signer"):
        verify(raw, "0" * 64, job)
    with pytest.raises(ValueError, match="ambiguous"):
        verify(b'{"source":"x",' + raw[1:], fingerprint, job)
    with pytest.raises(ValueError, match="size"):
        verify(bytes(32769), fingerprint, job)
    with (
        patch("tools.verify_pq_evidence.POLICY", "other"),
        pytest.raises(ValueError, match="policy"),
    ):
        verify(raw, fingerprint, job)
    for field in ("source", "target", "signature", "statement"):
        bundle = json.loads(raw)
        changed = _flip(base64.b64decode(bundle[field]))
        bundle[field] = base64.b64encode(changed).decode("ascii")
        with pytest.raises((InvalidSignature, ValueError)):
            verify(json.dumps(bundle).encode(), fingerprint, job)


def test_new_bundles_interoperate() -> None:
    bundle = lab.evidence()
    fingerprint = hashlib.sha256(
        base64.b64decode(bundle["verification_key"])
    ).hexdigest()
    claims = json.loads(base64.b64decode(bundle["statement"])[len(lab.LABEL) :])
    assert claims["policy"] == lab.STRICT.policy_id
    verify(json.dumps(bundle).encode(), fingerprint, claims["job"])
