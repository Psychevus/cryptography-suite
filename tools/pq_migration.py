"""Synthetic, bounded v4 migration experiment. Run python -m tools.pq_migration.

The approved source digest, plan and verification key come from the caller.
No private key, DEK identifier, plaintext digest or context goes in a receipt.
This is source-tree research code, outside the installed SDK and its CLI.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite.audit.chain import HybridSigningKey, HybridVerifyingKey
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers import ProviderRequest, SecretBuffer, WrappedKey
from cryptography_suite.providers.hpke import (
    HpkeKem,
    HpkeRecipientProvider,
    HybridPrivateKey,
    PrivateKey,
    generate_private_key,
    key_version,
)

PROVIDER = "research.local.hpke"
PRIMARY = HpkeKem.MLKEM768_X25519
RECOVERY = HpkeKem.MLKEM1024_P384
STRICT = Policy(
    allowed_provider_ids=frozenset({PROVIDER}),
    required_context_keys=frozenset({"tenant", "object"}),
    approved_wrapping_algorithms=frozenset(
        {
            "cs4-hpke-mlkem768-x25519-hkdf-sha256-aes-256-gcm",
            "cs4-hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm",
        }
    ),
    max_recipients=2,
)
LABEL = b"cryptography-suite research / v4 migration receipt / 1\x00"


class Refused(ValueError):
    """The input, plan, or staged result failed an experiment invariant."""


@dataclass(frozen=True)
class Plan:
    """Trusted, generation-specific authorization. The job ID is opaque and public."""

    job_id: str
    source_sha256: str
    old: KeyRef
    primary: KeyRef
    recovery: KeyRef


@dataclass(frozen=True, repr=False)
class Identities:
    old: PrivateKey
    primary: PrivateKey
    recovery: PrivateKey

    @classmethod
    def generate(cls) -> Identities:
        return cls(
            generate_private_key(HpkeKem.X25519),
            generate_private_key(PRIMARY),
            generate_private_key(RECOVERY),
        )

    def authorize(self, source: bytes) -> Plan:
        """Simulate the trusted catalog at ingestion, before storing the source."""
        return Plan(
            secrets.token_hex(16),
            hashlib.sha256(source).hexdigest(),
            _reference("legacy", self.old),
            _reference("primary", self.primary),
            _reference("recovery", self.recovery),
        )


def _reference(role: str, key: PrivateKey) -> KeyRef:
    return KeyRef(PROVIDER, role, key_version(key.public_key()))


def _preflight(plan: Plan, keys: Identities, source: bytes) -> None:
    if (
        type(source) is not bytes
        or hashlib.sha256(source).hexdigest() != plan.source_sha256
    ):
        raise Refused("source generation mismatch")
    for role, key, kem, expected in (
        ("primary", keys.primary, PRIMARY, plan.primary),
        ("recovery", keys.recovery, RECOVERY, plan.recovery),
    ):
        if not isinstance(key, HybridPrivateKey) or key.kem is not kem:
            raise Refused("unapproved recovery path")
        if _reference(role, key) != expected:
            raise Refused("unapproved key version")
    if _reference("legacy", keys.old) != plan.old:
        raise Refused("wrong source identity")


class _Observer(HpkeRecipientProvider):
    """Observe DEK equality only inside one trusted, synthetic experiment."""

    def __init__(self, challenge: bytes) -> None:
        super().__init__(provider_id=PROVIDER)
        self._challenge = challenge
        self.tag: bytes | None = None

    def unwrap_data_key(
        self, wrapped_key: WrappedKey, *, binding: bytes, request: ProviderRequest
    ) -> SecretBuffer:
        secret = super().unwrap_data_key(wrapped_key, binding=binding, request=request)
        try:
            with secret.readonly_view() as view:
                self.tag = hmac.digest(self._challenge, view, "sha256")
        except BaseException:
            secret.close()
            raise
        return secret


def _read(
    data: bytes,
    context: EncryptionContext,
    key: PrivateKey,
    ref: KeyRef,
    policy: Policy,
    challenge: bytes,
) -> tuple[bytes, bytes]:
    # One identity per reader. No fallback can mask an unusable recovery path.
    provider = _Observer(challenge)
    if provider.add_identity(ref.key_id, key) != ref:
        raise Refused("reader identity mismatch")
    reader = Protector(provider=provider, policy=policy, primary_key=ref)
    plaintext = reader.open(data, context=context)
    if provider.tag is None:
        raise Refused("no data key observed")
    return plaintext, provider.tag


def statement(plan: Plan, target: bytes) -> bytes:
    # Reconstruct the expected statement. Never accept signer, scope, policy
    # or recipient choices supplied by an untrusted receipt.
    def describe(ref: KeyRef) -> list[str | None]:
        return [ref.provider_id, ref.key_id, ref.version]

    fields = {
        "job": plan.job_id,
        "source_sha256": plan.source_sha256,
        "target_sha256": hashlib.sha256(target).hexdigest(),
        "source_reader": describe(plan.old),
        "recipients": [describe(plan.primary), describe(plan.recovery)],
        "policy": STRICT.policy_id,
        "result": "distinct-dek-and-equal-plaintext-via-both-recipients",
    }
    return LABEL + json.dumps(fields, sort_keys=True, separators=(",", ":")).encode(
        "ascii"
    )


def verify_receipt(
    plan: Plan, target: bytes, signature: bytes, trusted_key: HybridVerifyingKey
) -> None:
    """Check the signer's statement about these bytes without decryption keys."""
    trusted_key.verify(signature, statement(plan, target))


def verify_migration(
    plan: Plan,
    keys: Identities,
    context: EncryptionContext,
    source: bytes,
    target: bytes,
) -> None:
    """Recheck the staged bytes from scratch with separately provisioned readers."""
    _preflight(plan, keys, source)
    if type(target) is not bytes:
        raise Refused("immutable staging required")
    # Structural rejection only. Full opens below authenticate this same manifest.
    metadata = inspect_envelope(target, policy=STRICT)
    if (
        metadata.recipients != (plan.primary, plan.recovery)
        or metadata.policy_id != STRICT.policy_id
    ):
        raise Refused("unexpected manifest or policy")
    challenge = secrets.token_bytes(32)
    original, old_tag = _read(source, context, keys.old, plan.old, Policy(), challenge)
    first_tag = None
    for ref, key in ((plan.primary, keys.primary), (plan.recovery, keys.recovery)):
        recovered, tag = _read(target, context, key, ref, STRICT, challenge)
        if not hmac.compare_digest(original, recovered):
            raise Refused("content mismatch")
        if hmac.compare_digest(old_tag, tag):
            raise Refused("source data key retained")
        if first_tag is not None and not hmac.compare_digest(first_tag, tag):
            raise Refused("destination keys disagree")
        first_tag = tag


def migrate(
    plan: Plan,
    keys: Identities,
    context: EncryptionContext,
    source: bytes,
    signer: HybridSigningKey,
) -> tuple[bytes, bytes]:
    """Return a fully checked target and a detached signature. No storage writes."""
    _preflight(plan, keys, source)
    old = HpkeRecipientProvider(provider_id=PROVIDER)
    old.add_identity("legacy", keys.old)
    reader = Protector(provider=old, policy=Policy(), primary_key=plan.old)
    plaintext = reader.open(source, context=context)
    public = HpkeRecipientProvider(provider_id=PROVIDER)
    public.add_recipient("primary", keys.primary.public_key())
    public.add_recipient("recovery", keys.recovery.public_key())
    writer = Protector(
        provider=public,
        policy=STRICT,
        primary_key=plan.primary,
        additional_keys=[plan.recovery],
    )
    staged = bytes(writer.seal(plaintext, context=context))
    verify_migration(plan, keys, context, source, staged)
    signature = signer.sign(statement(plan, staged))
    verify_receipt(plan, staged, signature, signer.public_key())
    return staged, signature


def fixture(size: int) -> tuple[Plan, Identities, EncryptionContext, bytes]:
    """Generate an authorized synthetic source. No data or key files are read."""
    if not 0 <= size <= STRICT.max_plaintext_bytes:
        raise Refused("outside the one-shot experiment")
    context = EncryptionContext({"tenant": "demo", "object": "42"}, purpose="archive")
    keys = Identities.generate()
    provider = HpkeRecipientProvider(provider_id=PROVIDER)
    ref = provider.add_identity("legacy", keys.old)
    original = Protector(provider=provider, policy=Policy(), primary_key=ref)
    source = bytes(original.seal(bytes(size), context=context))
    return keys.authorize(source), keys, context, source


def demonstrate() -> list[str]:
    plan, keys, context, source = fixture(65536)
    signer = HybridSigningKey.generate()
    # Control A. A classical escrow can open the same object as a hybrid primary.
    provider = HpkeRecipientProvider(provider_id=PROVIDER)
    provider.add_identity("legacy", keys.old)
    provider.add_identity("primary", keys.primary)
    mixed = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=plan.primary,
        additional_keys=[plan.old],
    )
    dual = bytes(mixed.seal(bytes(65536), context=context))
    challenge = secrets.token_bytes(32)
    _, a = _read(dual, context, keys.old, plan.old, Policy(), challenge)
    _, b = _read(dual, context, keys.primary, plan.primary, STRICT, challenge)
    if not hmac.compare_digest(a, b):
        raise Refused("mixed control failed")
    # Control B. Removing the classical recipient cannot retire its DEK.
    rotated = bytes(mixed.rewrap(source, destination_key=plan.primary))
    _, before = _read(source, context, keys.old, plan.old, Policy(), challenge)
    _, after = _read(rotated, context, keys.primary, plan.primary, STRICT, challenge)
    if not hmac.compare_digest(before, after):
        raise Refused("rewrap control failed")
    target, signature = migrate(plan, keys, context, source, signer)
    verify_receipt(plan, target, signature, signer.public_key())
    verify_migration(plan, keys, context, source, target)
    return [
        "Mixed recipients   | Classical escrow opens the same data key",
        "Rewrap             | Hybrid recipient, original data key",
        "Full re-encryption | Distinct data key, both hybrid paths verified",
        f"Signed receipt     | Ed25519 + ML-DSA-65 verified ({len(signature)} bytes)",
        "Historical copies  | Exposure unchanged",
    ]


def evidence() -> dict[str, str]:
    """Make a small public example. Only synthetic ciphertexts leave the demo."""
    plan, keys, context, source = fixture(256)
    signer = HybridSigningKey.generate()
    target, signature = migrate(plan, keys, context, source, signer)
    public = signer.public_key()
    fields = {
        "verification_key": (
            public.ed25519_key.public_bytes_raw() + public.mldsa_key.public_bytes_raw()
        ),
        "statement": statement(plan, target),
        "signature": signature,
        "source": source,
        "target": target,
    }
    return {
        name: base64.b64encode(data).decode("ascii") for name, data in fields.items()
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", action="store_true")
    if parser.parse_args().evidence:
        print(json.dumps(evidence(), indent=2))
    else:
        print("\n".join(demonstrate()))
