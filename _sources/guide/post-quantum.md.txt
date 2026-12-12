# Post-quantum protection

Data encrypted today may be recorded and stored until a quantum computer can
break the key exchange that protected it ("harvest now, decrypt later").
For long-lived ciphertext, start by mapping every way to recover the data
key. A *hybrid* recipient combines ML-KEM (FIPS 203) and a classical key
exchange in one wrap. Its security depends on the combiner, implementation
and custody of the private components. A second recipient creates another
route to the same data key.

## Hybrid recipients

| `HpkeKem` | Combination | Notes |
| --- | --- | --- |
| `MLKEM768_X25519` | ML-KEM-768 with X25519 (X-Wing) | The general recommendation: compact and fast. |
| `MLKEM1024_P384` | ML-KEM-1024 with P-384 | The largest ML-KEM parameters and NIST curves only; admitted by `Policy.fips()`. |
| `X25519`, `P384` | Classical only | For compatibility and for systems without ML-KEM. |

Hybrid keys need a pyca/cryptography build with ML-KEM; check with
`post_quantum_available()`.

<!-- requires: post-quantum -->
```python
from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite.providers.hpke import (
    HpkeKem,
    HpkeRecipientProvider,
    generate_private_key,
    post_quantum_available,
)

assert post_quantum_available()
identity = generate_private_key(HpkeKem.MLKEM768_X25519)
provider = HpkeRecipientProvider()
key = provider.add_identity("archive", identity)

protector = Protector(provider=provider, policy=Policy(), primary_key=key)
context = EncryptionContext({"tenant": "acme"}, purpose="archive")
envelope = protector.seal(b"retained for 30 years", context=context)
assert protector.open(envelope, context=context) == b"retained for 30 years"
```

Nothing else changes: the envelope format, the API, and the other recipients
are the same.

## Add post-quantum protection to existing data

Envelopes are confidential while *every* recipient is. An envelope wrapped
for a classical key and a hybrid key is only as strong as the classical one,
so the goal is to end with post-quantum recipients only:

1. Provision and test every intended recovery key. For a hybrid-only
   destination use a writer that knows only the approved hybrid keys.
   Keep legacy read authority separate. A mixed write is a compatibility
   step and still has the classical exposure.
2. Authenticate the source generation and its context. Rewrap for routine
   rotation. Use full re-encryption to retire a potentially exposed data key.
3. Check every recipient and version on the exact output, then reopen the
   entire object through each required recovery path. An algorithm allowlist
   filters which recipients a reader tries. Opening once does not establish
   the strength of the other recipients. Inspection alone authenticates nothing.
4. Promote only verified output. Track residual exposure in old copies,
   backups and exports. A fresh key cannot restore lost confidentiality.

The [synthetic migration experiment](../v4/research/migration.md) exercises
those distinctions with two hybrid recipients and a signed receipt.

<!-- requires: post-quantum -->
```python
classical = provider.add_identity("archive-classic", generate_private_key(HpkeKem.X25519))
old = Protector(provider=provider, policy=Policy(), primary_key=classical)
legacy_envelope = old.seal(b"sealed before the migration", context=context)

pq = Protector(
    provider=provider,
    policy=Policy(),
    primary_key=key,
    decryption_keys=[classical],
)
upgraded = pq.rewrap(legacy_envelope, destination_key=key)
assert [r.key_id for r in pq.inspect(upgraded).recipients] == ["archive"]
```

**Rewrap changes who can unwrap, not the data key.** `rewrap` wraps the
same data key (DEK) for the hybrid recipient. Envelopes stored after the
rewrap are protected by it, but a copy of an envelope captured before the
rewrap is still protected only by the old classical recipient: whoever later
breaks that recipient recovers the data key, which opens that copy and the
rewrapped envelope alike, because both hold the same ciphertext. Where such a
copy may exist, because the envelope was sent or stored where it could have
been recorded, re-encrypt instead of rewrapping: open and seal again, which
creates a new data key.

<!-- requires: post-quantum -->
```python
target_provider = HpkeRecipientProvider()
target_key = target_provider.add_identity("archive", identity)
target = Protector(provider=target_provider, policy=Policy(), primary_key=target_key)
reencrypted = target.seal(old.open(legacy_envelope, context=context), context=context)
assert target.inspect(reencrypted).recipients == (target_key,)
assert target.open(reencrypted, context=context) == b"sealed before the migration"
```

Re-encryption needs the context and decrypts the content, so it runs where
the application runs; `rewrap` needs neither. The same distinction applies
to a compromised key ([Incident runbooks](runbooks.md)).

## Keys in a key service

Google Cloud KMS holds ML-KEM-768, ML-KEM-1024, and X-Wing keys whose private
key never leaves the service. `cryptography-suite-gcp-kms` encapsulates
locally on the public key and calls `Decapsulate` to open; see
[Key services](key-services.md#google-cloud-kms).

## Store hybrid keys

A hybrid private key is two keys. `private_key_pem` writes both as PKCS #8
PEM blocks, encrypted with one password, and `load_private_key_pem` reads
them back. The public key is shared as one line of text:

<!-- requires: post-quantum -->
```python
from cryptography_suite.providers.hpke import (
    load_private_key_pem,
    private_key_pem,
    public_key_text,
)

pem_bundle = private_key_pem(identity, password=b"a long passphrase")
assert pem_bundle.count(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") == 2
restored = load_private_key_pem(pem_bundle, password=b"a long passphrase")

shared = public_key_text(identity.public_key())
print(shared[:25])  # cs4hpke1-mlkem768-x25519:
```

## Signatures that outlast quantum computers

The audit trail can be signed with Ed25519 and ML-DSA-65 (FIPS 204) together,
so records stay unforgeable even if one of the two is broken. See
[Audit and observability](audit-and-observability.md). Quorum custodians can
also hold hybrid keys; see [Quorum recovery](quorum-recovery.md).
