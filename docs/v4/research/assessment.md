# Engineering assessment and release decision

**12 December 2026 · baseline** [35444b8](https://github.com/Psychevus/cryptography-suite/commit/35444b8c12a4666b3ab4596c7c05fbbce15491a2)
on `main`. **Decision** — continue RC evaluation on synthetic data. Hold
stable release. The evidence supports a local experiment and maintenance
patches. No independent audit, certification, external trial or customer
validation is claimed.

Start with the [experiment](migration.md), then the [threat model](quantum.md),
[standards review](standards.md), [platform design](platform.md) and
[alternatives and adoption](adoption.md). This review combines source tracing,
existing regression and interoperability suites, fresh synthetic controls,
GitHub jobs, upstream documentation and a local reconstruction. No external
service keys, unpublished incident data or customer records were used.

## Baseline and evidence levels

- **Source inspected.** The retired v3 toolkit has a different API. v4 beta
  tags landed on 30 November and 1 December, followed by
  [v4.0.0rc1](https://github.com/Psychevus/cryptography-suite/releases/tag/v4.0.0rc1)
  at `eab9f0c` on 1 December. [PR 220](https://github.com/Psychevus/cryptography-suite/pull/220)
  touched five documentation files only. The baseline has 45 Python modules
  under `src/`, five distribution modules under `packages/` including
  telemetry, 36 design records, seven fuzz entry points and a private
  JavaScript implementation. Source review followed representative paths
  and their test evidence. It was not a line-by-line audit or a fresh
  mutation campaign.
- **Executed locally.** Existing Python tests include independent envelope
  vector decoding, Wycheproof cases, tamper and range properties, rollback,
  provider SDK exercises, filesystem fault injection and incident drills.
  The Python conformance command passed 248/248, the envelope vectors and
  corpus matched their generators, and all 36 JavaScript tests passed under
  Node 26.13.1. The frozen public snapshot matched. See
  [verification details](verification.md) for environments and exclusions.
- **Previously fixed.** RFC-0031 and RFC-0035 are internal reviews. In
  particular the configured root check in `providers/hierarchical.py` and the
  expected coordinator fingerprint check in `providers/quorum.py` have
  named regression tests in `test_hierarchical_keys.py` and
  `test_quorum_ceremony.py`. They ran locally. Other historical entries
  remain attributed to those reviews unless checked here. The original
  findings are not being reopened on their titles alone.
- **Observed on GitHub.** At baseline, the [quality gate](https://github.com/Psychevus/cryptography-suite/actions/runs/46662855893),
  [matrix](https://github.com/Psychevus/cryptography-suite/actions/runs/46662855136)
  and [rebuild](https://github.com/Psychevus/cryptography-suite/actions/runs/46662855900)
  succeeded. These results belong to the baseline. On the first revision of
  [PR 225](https://github.com/Psychevus/cryptography-suite/pull/225) the
  [hosted matrix](https://github.com/Psychevus/cryptography-suite/actions/runs/48973636008)
  and [rebuild](https://github.com/Psychevus/cryptography-suite/actions/runs/48973635975)
  passed. Later revisions and release tags need their own results.
- **Unverified or external.** Real KMS timeout behaviour, IAM configuration,
  hardware custody, recovery from actual service loss, human independence,
  side-channel measurements, production throughput and buyer willingness
  remain open. No new exploitable runtime defect is asserted. An absence of
  reported defects does not bound undiscovered risk.

## The first ten seconds

The following is an engineering walkthrough. No user study or conversion
measurement was conducted.

| Reader | What needs to be visible immediately | Change in this branch |
| --- | --- | --- |
| Python developer | What the library does, which version to install and one observable result | Preserve the exact prerelease pin above a three-row diagram with a runnable command. The source checkout supplies the tool. |
| Security engineer | What a recovery key can actually do, and which claim remains untested | Show a working classical escrow next to a hybrid primary, a retained key after rotation and a fresh-key comparison. The retained sample can be checked without importing the SDK. |
| Archive owner | Whether old copies remain exposed, who can restore a current copy and whether live services have been tested | Link the evidence, open release gates and recovery plan. Keep the warning above the demonstration. |

The [project page](https://psychevus.com/work/cryptography-suite) identifies
the release candidate and its limits. Its Windows result of 1,677 passed
and 14 skipped belongs to the earlier revision shown there. Keep test
counts tied to their exact revisions. On 12 December the
[Envelope Lab](https://psychevus.com/lab/envelope) opened the built-in
invoice, refused the one-bit change with `AUTHENTICATION_FAILED`, refused
the other tenant with `CONTEXT_MISMATCH`, and opened through offline escrow
when the simulated primary was disabled. The last result demonstrates why
every recovery path matters. It also makes an effective point to link to
the [Python experiment](migration.md), which can show key continuity
across generations. The browser exercises JavaScript with simulated key
services. These observations establish no browser isolation, real KMS or
post-quantum result. Neither public site was modified.

## Prioritized register

Priority reflects potential loss, reach and urgency for the proposed use.
It is separate from vulnerability severity. Evidence and next decisions
are explicit so a maintainer can retire entries individually.

| Priority and confidence | Observation and scope | Disposition and decision owner |
| --- | --- | --- |
| P0 · high | A hybrid primary plus independent classical escrow still exposes the same DEK. Reader allowlists filter candidate unwraps. `protector.py:1334–1448` and the mixed control demonstrate this. | Intentional recovery semantics. Experiment enforces an exact destination manifest and key classes. Security owner must require custody evidence for nested paths before any real trial. |
| P0 · high | `rewrap` preserves the old key and other wraps. Compromise of a captured wrap can reach the same DEK. Earlier information exposure persists even after full migration. | Verified by local controls. Data owner must enumerate generations, exports, backups and legal holds. Preserve an explicit historical risk decision. |
| P0 · high | The [RC1 announcement](https://github.com/Psychevus/cryptography-suite/releases/tag/v4.0.0rc1) explicitly starts review. Links for three venue calls, an external review, an independent rebuild and a real-service trial are outstanding. | Hold stable release. Record evidence under RFC-0036 and check the clock again after any freeze change. |
| P1 · high | An authorized sealer can produce a valid replacement and storage can replay an older generation. A ciphertext MAC does not prove sender or freshness. | Baseline limitation RR-2. The lab pins a source digest. Storage owner still needs a signed, monotonic catalog and conditional promotion. |
| P1 · high | Root custody, saved branch records, a quorum's return channel, service transport and backup protection can change the answer for a hybrid-looking object. | See [path analysis](quantum.md). Unsupported evidence is unknown. Block a strict decision until the operator supplies it. |
| P1 · high | File promotion, durable storage and receipt publication are distinct. A late I/O error may follow promotion. `streaming/atomic.py:707–728` and `cli/main.py:398–425`. | Documentation corrected. Storage owner must test crash recovery at every transition. Current proof of concept makes no storage commits. |
| P1 · high | Grouped dependencies can be individually hash-valid and mutually incompatible. The installation failed on all six platform jobs for PR 224. | Reconciled local locks, dedicated major updates, pip checks and a resolver regression. CI owner must rerun the combined hosted matrix. |
| P1 · high | Baseline build rehearsals, an isolated wheel test and SBOM generation could resolve additional dependencies outside workflow shell checks. The SBOM had no separately propagated check-job digest. | Pinned build/runtime inputs, offline wheel resolution, SBOM component checks, digest handoff and a build rehearsal implemented here. Verify on hosted Linux and inspect the next release before publication. |
| P1 · high | The active main ruleset requires PRs, denies deletion and force pushes, requires zero approvals and lists no required status checks. RR-12/13 remain material. | Owner should require stable check names after validating trigger coverage, then appoint a second maintainer and require review of the latest push. No settings changed. |
| P1 · high | RFC-0036 gate 4 says every PR. The path filter excluded some changes. The platform suite uses editable installs with a separate wheel test and gives incomplete coverage of RFC-0010's supported combinations. | Removed the PR filter locally and tested its configuration. Expect extra runner minutes. Confirm a previously excluded PR on GitHub. Release owner to map OS, architecture and interpreter evidence before closing gate 8d. |
| P2 · high | Final flag location, HPKE binding, cache use cap, checkpoint limits, publication outcomes and external-audit status differed between code and prose. | Equations, code and tests retained. Prose corrected in the specification, threat model, guides, README and release report. |
| P2 · medium | DSA is deprecated upstream and remains relevant to v3 key identification. Historical RFC labels and provider protocol drafts can diverge from deployed code. | Maintain an oldest/current compatibility job. Decide legacy classification behaviour before upstream removal. Do not silently drop quarantined key types or change draft encodings. |

## Maintenance evidence and local disposition

All four PRs were open at inspection. No PR was changed, merged or closed.

| PR and head | Last checks and determination |
| --- | --- |
| [221](https://github.com/Psychevus/cryptography-suite/pull/221) · `36c23c6` | All eight workflows succeeded. The [fuzz build](https://github.com/Psychevus/cryptography-suite/actions/runs/47672630004) resolved the exact new image digest `1947f320…1a13`. Applied that digest locally. Pinning identifies the bytes, without independently proving the builder or all transitive images. |
| [222](https://github.com/Psychevus/cryptography-suite/pull/222) · `e869cba` | All eight succeeded, including [fuzzing](https://github.com/Psychevus/cryptography-suite/actions/runs/47672669557). Re-tested 51.0.0 separately. Prefer 51.0.1 for the candidate locks, preserving the 50.0.0 support floor. |
| [223](https://github.com/Psychevus/cryptography-suite/pull/223) · `907cd66` | Seven workflows succeeded. Verified that [v3.0.5](https://github.com/softprops/action-gh-release/releases/tag/v3.0.5) resolves to `88b783939ccdbabad21b9a37510aed7fad5f2e60`. Applied the SHA. Generated notes replace previous notes on rerun, so retain manual edits separately. PR checks do not exercise tag publication. |
| [224](https://github.com/Psychevus/cryptography-suite/pull/224) · `7d78814` | Six workflows succeeded, including [reproducibility](https://github.com/Psychevus/cryptography-suite/actions/runs/47673487047) and [fuzzing](https://github.com/Psychevus/cryptography-suite/actions/runs/47673486624). [Platform installation](https://github.com/Psychevus/cryptography-suite/actions/runs/47673486534/job/146157814044) and [quality installation](https://github.com/Psychevus/cryptography-suite/actions/runs/47673486592/job/146157814355) failed. Botocore 1.44.18 requires python-dateutil >=2.1 and <3. The proposed 4.0.0 cannot resolve. Keep 2.9.0.post0. The proposed 51.0.0 floor also disagreed with the oldest lock and CI assertion. Apply the compatible tooling changes without that floor increase. |

Do not stack the original diffs over this branch. Refresh overlapping PRs
after review. The [Dependabot configuration](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference)
separates major upgrades and the dedicated fuzz directory. Check the first
automated cycle to confirm the intended grouping. No updates are disabled
by package name. Verify any proposed minimum version as a support decision.

The [upstream changelog](https://cryptography.io/en/latest/changelog/)
documents OpenSSL 4.1.1 wheels for 51.0.0, a CFFI 2.1.1 requirement on
Python 3.15, changed overlapping-buffer checks, broader PKCS #8 parsing,
DSA deprecation and two Fernet fixes in 51.0.1. CFFI is pinned to 2.1.1.
The patch choice avoids known upstream regressions. It is not evidence that
this SDK relies on Fernet. No local DSA warnings were suppressed.

### Older notifications

- The [older matrix failure](https://github.com/Psychevus/cryptography-suite/actions/runs/46552854719/job/142320409650)
  compared an SDK-adjusted 59.99886-second timeout with exactly 60.
  `68f3cc9` already accounts for that elapsed time. The deadline regression
  and GCP SDK tests pass locally. No new tolerance was introduced.
- The [November fuzz failure](https://github.com/Psychevus/cryptography-suite/actions/runs/46523325687/job/142217652575)
  involved a raw private key and an OpenSSL error. Commit `821143c` maps it
  to documented errors. Length regressions exist in the HPKE and legacy
  suites. The recent scheduled [main run](https://github.com/Psychevus/cryptography-suite/actions/runs/48846615899)
  and PR fuzz runs succeeded. No local container run or fresh coverage-guided
  campaign is claimed.
- Two historical rebuilds
  ([first](https://github.com/Psychevus/cryptography-suite/actions/runs/46518110372),
  [second](https://github.com/Psychevus/cryptography-suite/actions/runs/46521544658))
  showed cancelled macOS jobs and skipped comparisons. The latter ran
  approximately 15 minutes against a 15-minute limit. A timeout is plausible,
  with no digest mismatch shown. The local change gives two builds 30 minutes
  and retains exact cross-platform comparisons. Separately, a Windows
  CRLF checkout reproduced a real mismatch. See [verification](verification.md).

## Release boundary

The GitHub rules API reported an active main ruleset with no bypass actors.
The classic branch protection endpoint alone missed it. The active tag
ruleset restricts creation, update, deletion and non-fast-forward changes
with a repository-role bypass. Six PyPI environments reported required
reviewers and no administrator bypass. The RC1 release was immutable.
These are point-in-time observations. They do not establish separation of
duties, the identity of a particular approver or every PyPI-side binding.

The workflow checks main ancestry, tag/version and changelog, builds with
hashed tooling, passes distribution hashes across jobs, attests with a
separate identity and uses OIDC in protected publication jobs. Only the
GitHub release job needs contents write. This patch adds a separate SBOM
digest, verifies it before attestation and GitHub upload, and checks that
the SBOM identifies the expected distributions and pinned runtime versions.
A compromised build or check producer can still lie about its own outputs.
The release workflow cannot determine whether a human review was independent.

**Stable remains blocked.** Record the announcement, calls in three venues
and at least 60 days since the qualifying start or most recent freeze change.
Obtain a disinterested review, an external rebuild with digests, and a real
key-service trial with synthetic records. Rehearse incident response with
logs and people. Recheck unresolved alerts, the Best Practices badge, risk
expiry and the full release matrix on the exact candidate. The existing
13 accepted risks expire on 30 June 2027 unless superseded. No formal
approval is inferred from this report. Use the [living gate table](../release-readiness.md).
