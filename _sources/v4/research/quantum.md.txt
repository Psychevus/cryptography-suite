# Quantum threat model for archived envelopes

**Scope, 12 December 2026.** This is a defensive model of Python v4.0.0rc1 at
`eab9f0c` and the identical runtime on `35444b8`. Paths and lines below refer
to that source. Deployment assumptions require confirmation from the system
owner. The synthetic experiment applies a narrower rule than the SDK.

## Security decision

For a specified object generation and retention period, can an observer
recover its data key by **any** permitted route, now or later? An archive
owner needs three separate answers.

1. **Current object.** List every wrap and its real recovery dependencies.
2. **Key history.** Include any earlier wrap, backup, exported copy, cached
   ancestor or recovery transcript that can still yield this very key.
3. **Information history.** Track all copies of the underlying information,
   even when protected by unrelated keys. A new key changes the first two
   answers for future writes. It cannot change what was already copied.

Consider a collector with read access to ciphertexts, previous versions,
exposed backup media or recorded traffic, and a future ability to defeat
RSA and elliptic-curve key agreement. No date or probability is assumed.
Also consider storage replacement by a writer, an insider with legitimate
recovery authority, compromised custodians, a lost service, a dishonest log
writer, or a compromised software supply chain. These are different actors.
The library assumes a trusted caller, providers and host. A process holding
plaintext or all private keys can already disclose it.

## Follow the key

Each `src/cryptography_suite/` path below is relative to that directory.

| Boundary | What actually happens | Decision for long-lived data |
| --- | --- | --- |
| Caller to SDK | `protector.py:524–545,1491–1548` resolves every target and generates a new 32-byte DEK and message ID per seal. `policy.py:105–124` leaves provider and wrap allowlists optional. | Pin provider implementations, key fingerprints, context and expected policy before sealing. A KMS alias can move. A reader-only key is additional authority, not a recipient written to the object. |
| SDK to provider | `protector.py:1277–1326,1334–1448` checks the resulting algorithm **after** a wrap call. A reader filters trusted candidates, then can succeed through just one. | An untrusted provider would already have seen the DEK. Examine actual key types and custody before the call. Verify the complete authenticated manifest and each recovery path afterward. |
| Key schedule to records | `envelope/suites.py:41–86` uses HKDF-SHA-512 with the message ID as salt and a suite-specific label. Four distinct 32-byte slices serve content encryption, commitment, context and recipients. The nonce is four zero bytes and a 64-bit index. AAD binds the header digest, index and final bit. | Require reliable OS randomness and unique content-key/index pairs. A rewrap preserves ciphertext. Do not edit records in place or restore an in-flight sealer from a cloned RNG snapshot. |
| Stored bytes to application | `envelope/codec.py` and `_internal/cbor.py` bound and parse the structure. `protector.py:616–658,1075–1116,1551–1572` checks commitments, the manifest MAC and records. | The keyed commitment to context does not authenticate a sender. Context needs a tenant, object and purpose tied to an authorized generation. Pin the source digest through a separate authenticated catalog to exclude replay and valid replacement. A range or inspection is insufficient for promotion. |
| Local keys to HPKE | `providers/hpke.py:249–276,361–385,475–515,610–668` defaults to X25519. Hybrid fingerprints cover both keys and the KEM identifier. HPKE binds the key and header through its info input. | Select hybrids explicitly. A password shared by both PEM halves, shared backup or one compromised host can defeat both. The combiner assumption concerns cryptanalytic failure of a component under its model. It gives no protection from shared custody failure. |
| Readers to files | `streaming/files.py:51–59` and `streaming/atomic.py:501–539,707–728` distinguish staging, promotion and durability. | Use a trusted root, pass the open source, and keep overwrite disabled. On a post-promotion fault, reconcile the actual destination, version and digest before retrying. Filesystem publication cannot commit a remote catalog or receipt. |
| Signing service to verifier | `audit/chain.py:92–99,275–292,357–391,417–428` selects verification by key type and requires both components for hybrid signatures. | Pin the verification key and scheme outside the log. Record a recent external end checkpoint. Deletion of a later suffix remains invisible. Preserve verifier software, public keys, time evidence and revocation history. Renew evidence before old signatures lose trust. |

### A recovery calculation

For a given DEK, represent full recipients and earlier versions as **OR**.
For a hybrid management profile require evidence for **both** components and
the specified combiner. A successful mathematical recovery of a correctly
implemented hybrid normally requires defeating both components, conditional
on the construction's security assumptions. Policy compliance and
cryptanalytic break conditions are different predicates.

For a threshold group with threshold *k*, count **distinct share indices**
recoverable within one sharing instance. Combine correlated compromise,
future classical break and recorded releases using a set union. Count each
index once. Never mix shares across instances. A compromised coordinator
that receives the reconstructed secret is a separate full-key path.
For a hierarchy, recurse through root custody, prior wrapped branch records,
active cache entries and export paths. Track unknowns explicitly.

| Example | Outcome under the stated collector model |
| --- | --- |
| X-Wing primary and separate X25519 escrow | A future break of the escrow suffices. The hybrid recipient cannot rescue confidentiality. |
| Two genuine hybrid wraps, both keys backed up under one RSA key | The backup provides a classical path if acquired. Two public fingerprints do not imply independent custody. |
| 2-of-3, one classical share and two hybrid shares | One classical share alone is insufficient. A second distinct recoverable share changes the outcome. An unassessed coordinator channel keeps assurance unknown. |
| 2-of-3, two classical shares and one hybrid share | If both classical wraps are collected, the threshold is attainable under the model. |
| Only a symmetric service wrap | Assess key size, service access, exports, replication and transport. A service name neither proves nor refutes the hybrid-only policy. A strict hybrid-only deployment rejects this category by design. |
| Pure ML-KEM key | Different assurance assumptions. It has no classical hedge and does not satisfy this experiment's two-component rule. |
| Missing custody or history | Mark scope incomplete. Deny a strict approval and request evidence. Do not label the object broken. |

Example decision rule for a future controller, outside the SDK. Deny if
there is an evidenced prohibited path. Otherwise return **unknown** for
unresolved nodes, cycles, stale inventory or ambiguous identities. Approve
only after every path has an admissible proof and the required recovery
tests pass. Keep historical exposure independent of current approval.

### Nested and external trust

- **Quorum.** `providers/quorum.py:16–25,460–503,527–534,761–798,930–989`
  supports local private keys and distributed releases. Custodian separation
  applies to the distributed mode. The coordinator chooses X25519 without
  ML-KEM support. Require an authenticated coordinator fingerprint, approved
  return-channel KEM, unique custodians and recorded tests for each ceremony.
  A hybrid share wrap alone says nothing about a saved release transcript.
- **Hierarchy.** `providers/hierarchical.py:232–258,294–320,335–379,390–426`
  defaults to a 300-second, 1,024-entry cache with no use cap. A branch key
  expands the impact of compromise across all its dependent objects. Pin the
  root and tenant mapping, separate store-write from root-wrap permission,
  cap reuse and invalidate caches during revocation. Test cold-cache recovery.
- **KMS and HSM.** In `packages/`, inspect the provider modules under
  `src/cryptography_suite_<provider>/__init__.py`. AWS KMS (lines 285–349)
  uses a symmetric wrapping service. Its ARN does not distinguish automatic
  backing-key rotations. Azure Key Vault (254–316) uses RSA-OAEP, including
  with HSM custody. Vault Transit (133–209) depends on the mount, AEAD key,
  client permissions and transport. GCP KMS (93–118,537–619) includes pure
  ML-KEM and X-Wing, returns decapsulation material to the client and has a
  separate symmetric path. A recorded service response carrying a DEK or
  shared secret can matter if channel confidentiality later fails. Verify
  both hops at every TLS termination. No cloud account was used here.
- **Interfaces.** `cose/__init__.py:60–121` describes classical COSE-HPKE
  algorithms. JavaScript delegates key operations to callbacks in
  `interop/javascript/src/envelope-reader.mjs:667–710` and
  `envelope-sealer.mjs:176–187,242–248`. Codec agreement gives no automatic
  provider or policy equivalence. Pin language-specific rules and test
  explicit unsupported cases instead of falling back.
- **Build authority.** At the base revision, `.github/workflows/release.yml:74–150,183–252,276–294`
  checks ancestry, builds, checks distributions, attests, then publishes
  through protected environments. Whoever controls source, rules or
  publishing identities can change the trust basis. Separate reviewers and
  verifier trust anchors from the publisher. A consistent build can still
  contain flawed source.

## Incident priorities

1. **Immediate, potentially irreversible** — if a classical path for
   long-retention data is exposed, stop making new weak copies, inventory
   the generations at risk, and escalate through the owner's incident process.
   Re-encrypt under a fresh DEK. Retain the historical risk finding.
2. **High integrity impact** — when the catalog, signer, selection policy or
   storage generation is uncertain, quarantine the result. Restore only an
   independently authorized generation and document any temporary return to a
   weaker path. Rewrapping preserves the old DEK and other recipients
   (`protector.py:846–915`).
3. **Availability and custody** — rehearse loss of each identity, key service
   outages, and rollback before key retirement. Require a second restoration
   test and retention/legal-hold checks before any destructive decision.
4. **Long-term evidence** — if an algorithm weakens, freeze new use, map the
   affected receipts and objects, and establish a new externally witnessed
   checkpoint while prior signatures still carry weight. Re-signing previously
   untrusted history cannot make its origin trustworthy.

The Python runtime cannot guarantee erasure. Secret buffers only cover the
material the SDK controls. Python objects, crash dumps, snapshotting and
runtime timing remain outside the protection of a constant-time comparison.
Quorum arithmetic uses table lookups. Limit access to error codes, operation
durations, key IDs, ciphertext lengths and tenant-correlated metadata.
A hostile provider or verifier host, compromised CSPRNG, broken symmetric
primitives or both hybrid components failing moves beyond this model.

**Evidence still required.** Determine who controls the historical catalog,
backup access, service TLS, receipts and checkpoints, how custody independence
is demonstrated and what archive recovery must survive. No local test
establishes those deployment facts or proves the cryptography.
