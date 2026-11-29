# RFC-0031: Security Audit of the v4 Product Branch

- **Status:** Proposed; amends the open rule of RFC-0011.
- **Owner:** Security owner.
- **Last updated:** 2026-11-30

## Scope and method

The audit covered every runtime module of `src/cryptography_suite`, the five
provider distributions, the JavaScript reader and sealer, the CLI, the CI
workflows, and the dependencies, at commit `18211e6`. It used five methods:

- **Adversarial review.** Every parser of attacker-controlled input, every
  key-selection decision, and every trust boundary, read line by line.
- **Dependency audit.** `pip-audit` over the installed dependency set. It
  found no known vulnerabilities.
- **Supply-chain review.**
  - Every workflow action is pinned to a full commit SHA.
  - Permissions are declared per job, with write scopes and OIDC only for
    the release and documentation jobs.
  - No workflow uses `pull_request_target` or interpolates event text into
    scripts.
- **Secret scan.** The tree and the full history held no credentials, only
  PEM markers and dummy test inputs.
- **Mutation testing.** An AST harness (it lives outside the repository)
  deletes each guard that raises, moves each bound comparison by one, and
  replaces each `compare_digest` with `True` in the security-critical
  modules. It counts the mutants the module's tests fail to detect.

## Findings

| ID | Severity | Finding | Fix |
| --- | --- | --- | --- |
| F-1 | High | Opening tried any recipient of a configured provider, with the key the envelope named. | Trusted keys only, below. |
| F-2 | High | AWS KMS decrypted with the recipient's `version`, not its `key_id`. Google Cloud KMS decapsulated with a `version` it never checked against `key_id`. | Key chosen by `key_id`; a mismatched version is refused. |
| F-3 | Medium | Vault Transit key names reached request paths unescaped. | Vault's own name grammar enforced. |
| F-4 | Medium | One dishonest custodian could block a distributed recovery, unidentified. | Robust reconstruction and blame. |
| F-5 | Low | One envelope could repeat a recipient to multiply key-service calls. | Each key version asked once. |
| F-6 | Low | The CLI printed unauthenticated envelope text raw. | Non-printing characters escaped. |
| F-7 | Info | The JavaScript reader leaves key trust to the `unwrap` callback. | Documented, with an example. |
| F-8 | Medium | Checksummed vectors were checked out with CRLF on Windows (`core.autocrlf`), breaking their checksum. This was a regression from the COSE-HPKE commit. | `.gitattributes`. |

### F-1: an envelope under the attacker's key opened as authentic

Envelope encryption without signatures is authentic because only a holder
of a wrapping key can make a recipient that opens. That holds only if the
reader decides which wrapping keys count.

`Protector` sent every recipient of a configured provider to that provider,
and the cloud providers asked their service for the key the recipient named.
A key service decrypts with any key the caller's credentials can use. This
includes a key in another account whose key policy grants the reader
decrypt, which its owner can grant alone, and another tenant's key in a
shared service or branch store.

So whoever controls such a key could seal any plaintext, under any context
they know, and the reader would return it as verified. The KMS calls would
also land in the attacker's audit log. The same holds for hierarchical
branch keys and HPKE identities held by one provider for several tenants.
This is the problem AWS Encryption SDK's strict mode addresses.

**Decision.** `open`, `open_stream`, `open_range`, `rewrap`, and
`rewrap_stream` unwrap only recipients that name a *trusted key*. The
trusted keys are the recipient keys (`primary_key`, `additional_keys`) and
the new `decryption_keys`, at most 256, distinct, each of a configured
provider.

A recipient matches a trusted key when the provider is the same, its
`key_id` equals the trusted key's `key_id` or that key's canonical
identifier, and a version, if pinned, is equal. The canonical identifier is
the one `describe_key` returns, such as the ARN an AWS alias names. It is
resolved only when some recipient matches nothing literally, and is cached
for five minutes. A resolution failure is reported only if no other trusted
recipient opens. A recipient naming any other key is never sent to a
provider, and opening fails with `KEY_NOT_FOUND` when none is trusted.

The CLI trusts every key its configuration names. The conformance reader
trusts every key its corpus publishes, and all 248 outcomes are unchanged.

### F-2: the key used must be the key the `key_id` names

Trust is checked on `key_id`, so a provider must use the key that `key_id`
names:

- **AWS.** The AWS provider passed `version` (an ARN) as `KeyId`. A recipient
  with the trusted ARN as `key_id` and the attacker's ARN as `version`
  defeated F-1's check. Both fields are the key ARN by construction, so a
  recipient whose fields differ is refused before KMS is called, and
  `Decrypt` uses `key_id`.
- **Google Cloud.** The provider's KEM path decapsulated with `version`. The
  version must now be a numeric version of `key_id`
  (`<key>/cryptoKeyVersions/<n>`); the same rule applies in `describe_key`.
- **Azure and Vault.** Azure selects by `key_id` within the configured
  vault, and Vault by name within the mount. The HPKE, quorum, and
  hierarchical providers hold only registered keys.

### F-3: Vault key names in request paths

hvac formats `/v1/{mount}/decrypt/{name}` with `urllib.parse.quote`. That
call leaves `/` and `..` intact, and urllib3 then removes the dot segments.
A name such as `../../other-mount/decrypt/k` therefore reached another mount
or API with the reader's token. F-1 already keeps such names away from the
provider. As defence in depth, the provider now refuses any name outside
Vault's grammar for Transit names (`\w(?:[\w.@-]*\w)?`, ASCII) with
`KEY_NOT_FOUND`, without calling hvac, in `describe_key`, wrap, unwrap, and
for `health_key`. The Azure SDK rejects such names itself, which was tested.

### F-4: a dishonest custodian blocked recovery

A custodian decrypts their own share and re-encrypts it to the ceremony. A
dishonest one can therefore return anything. The integrity tag caught a
wrong reconstruction, but recovery always combined the first releases it
held. One bad release blocked recovery for good, whatever other releases
arrived, and nobody learned whose it was.

Shares decrypted by local identities are authenticated by their HPKE
binding. So recovery now:

1. combines the local shares with each combination of released shares (at
   most C(16, 8) = 12,870), skipping any release of the wrong length, until
   the tag verifies;
2. evaluates the recovered polynomial at every other released share's point;
3. discards each release that does not lie on that polynomial and lists its
   request (with the custodian's key fingerprint) in
   `RecoveryCeremony.rejected`.

With `threshold` honest releases among those received, recovery succeeds.

### F-5 to F-8

- **F-5.** An envelope may carry 32 recipients that all name one trusted
  key. Each key version (provider, key, version) is now tried at most once.
- **F-6.** `inspect` text output printed the envelope's `policy_id` raw. The
  format rejects C0 controls, but C1 controls such as CSI (U+009B) and
  bidirectional overrides such as U+202E could reach the terminal. They are
  now escaped.
- **F-7.** The JavaScript README now shows `unwrap` skipping untrusted
  `keyId`s and explains why.
- **F-8.** `tests/vectors/**` and `conformance/**` are `-text`, so no
  checkout rewrites their bytes. A contract test pins the rule.

## Components reviewed without findings

- **Suite 1.** An HKDF-SHA-512 schedule, a 256-bit key commitment, STREAM
  nonces, and AAD with the final flag.
- **The envelope parser.** Every length is checked before it is read, and
  the protected preamble is bound.
- **Range-read truncation.** A record boundary moved by truncation fails
  authentication as a final record.
- **The audit chain.**
  - Records must be canonical JSON without duplicate keys.
  - Each signature has one valid base64url spelling.
  - The verifying key's type fixes the schema, and checkpoints detect
    truncation.
- **The canonical context encoding.**
- **Retry classification and deadlines.**
- **The filesystem sink.**
  - Operations are relative to a directory descriptor, with `O_NOFOLLOW` on
    each component.
  - Temporaries are created with `O_EXCL` and mode 0600 from the start.
  - Commits use no-replace links, and Windows reparse points are rejected.
- **The CLI's secret handling.** Secrets come only from a descriptor or
  stdin, never from argv or the environment.
- **The JavaScript reader.** Its comparisons are constant-time.
- **COSE-HPKE.** Covered by RFC-0030's vectors, differential tests, and
  mutation run.

## Mutation testing

The first run reached 95 of the 416 mutants (codec, CBOR, suite, and the
start of the protector) before it was stopped to rerun on the fixed code.
All 27 survivors, and the one that hung, were triaged:

- **Test gaps, now closed by `tests/unit/test_codec_boundaries.py`.**
  - Exact limits: the header and recipient-section lengths, 128 map
    entries, text and metadata lengths, the space character, the chunk-size
    edges, the declared plaintext length, the recipient-entry size, and the
    record count.
  - Structure: a header or recipient section that is not a map, a header
    without label 7, and an envelope with no records.
  - Streams: one that returns text, and early termination on records past
    the declared length.
- **Equivalent mutants.** These checks are redundant: a later check fails
  the same input with the same error type or code. They are kept for clear
  failures and bounded work.
  - The array and map length guards of the strict CBOR decoder.
  - The zero-length check on the header and recipients.
  - Several argument type checks in `Protector`, which also raise
    `TypeError` later.
- **Detected by timeout.** `while count >= 0` in `StreamSource.skip` loops
  forever on `skip(0)`; the run timed it out, so it counts as caught.

The results of the full run over the fixed code are recorded below once it
completes.

## Test and validation requirements

| Test file | Covers |
| --- | --- |
| `tests/integration/test_trusted_keys.py` | F-1 and F-5 on every opening path: an envelope under an untrusted key never reaches the provider; untrusted recipients are skipped; version pinning; alias resolution, caching, expiry, and re-pointing; resolution failures; descriptions for another provider; argument validation; one attempt per key version. |
| `tests/provider_packages/test_aws_kms.py` | F-1 and F-2 for AWS. |
| `tests/provider_packages/test_gcp_kms_post_quantum.py` | F-2 for Google Cloud. |
| `tests/provider_packages/test_hashicorp_vault.py` | F-3. |
| `tests/integration/test_quorum_ceremony.py` | F-4. |
| `tests/cli/test_cli.py` | F-6. |
| `tests/contract/test_trust_claims.py` | F-8. |

These tests fail on `18211e6` and pass after the fix. The suite stays at
100% line and branch coverage.

## Residual risks and recommendations

- **Alias re-pointing.** After an alias is re-pointed, envelopes under its
  old key open through the alias only until the five-minute cache expires.
  List retired keys in `decryption_keys` before re-pointing.
- **No sender authentication.** Base-mode HPKE recipients, including
  COSE-HPKE and escrow, authenticate the recipient, not the sender: anyone
  holding the public key can seal to it. When the origin matters, sign the
  envelope or keep the HPKE recipient as escrow next to a KMS primary.
- **No independent audit yet.** An external audit of the format, the suite,
  and these providers remains the release gate for 4.0.0.
