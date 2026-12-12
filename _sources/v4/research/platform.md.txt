# Architecture for a verified migration

**Decision for RC1** — keep the small encryption SDK and its contracts frozen.
Prototype archival migration in the source tree. Promote an orchestrator to a
separate package only after an operator can reproduce failure recovery on a
real service using synthetic data. This document proposes future engineering.
The [bounded lab](migration.md) and a [read-only inventory](inventory.md)
run from the source checkout. Durable orchestration remains a proposal.

## Capability boundary

| Need | Current implementation | Appropriate next owner |
| --- | --- | --- |
| Encryption and rotation | `Protector`, immutable policies, local HPKE, multi-recipient envelopes, streaming, range reads and rewrap. | Core. Preserve code and format. Keep migration scheduling and credentials outside. |
| Legacy migration | `migration.py` has explicit v3 readers, bounded KDFs, time-limited permissions, dry runs, keyed equality checks and transactional output. Legacy key inventory is limited to v3 inputs. | Core owns legacy parsing. Adapters supply authenticated object identity, retention policy and recovery testing. |
| Recovery | Escrow, quorum, hierarchical caching and cloud integrations exist. Provider SDK conformance differs from live custody evidence. | Provider packages expose versioned evidence where the service can support it. An operator attests the backing key, roles, export and recovery channels. |
| Strict hybrid migration | Source-tree tool checks one precise pair of local HPKE recipients and distinct DEKs. No generic all-path profile exists. | Separate open policy evaluator. Return reasons, relevant evidence and unknowns. Keep authority to decrypt in the worker. |
| Discovery | No estate-wide source, binary, certificate, network, KMS or storage inventory. The release SBOM describes a Python installation. | Separate read-only importers. Start with customer-provided SBOM/CBOM, certificate metadata, configuration exports and signed object manifests. Reuse existing scanners. |
| Prioritization | No lifecycle or business-impact catalog. | Customer-controlled service joins data owners, retention, recovery dependencies and exposure. Use transparent rule traces and confidence. |
| Bulk execution | No distributed state machine, cloud conditional promotion, resumable plan or job ledger. | Separate customer-hosted worker and storage adapters with short-lived least privilege. |
| Assurance | Hybrid audit chain, optional checkpoints and a detached lab signature. | An open offline verifier, external witness and independently controlled storage. Separate enterprise approvals, reporting, alerting and integrations from the verification format. |

## Inventory and decision contract

Store opaque identifiers, tenant scope, asset location reference, generation,
owner, sensitivity, required secrecy end date, retention/legal hold, expected
reader set, service and termination boundaries, observed algorithms, key
fingerprints or stable references, source of each observation, collection
time and freshness limit. Keep raw values, credentials, private keys, data
samples and context values out of the central inventory. Treat even
pseudonymous relationships as sensitive. Require per-tenant access, retention
limits and export logging.

Connect **object generation → data-key epoch → alternative wraps → nested
dependencies → custody and recovery evidence**. Track rewrap as another edge
to the existing epoch. Start a new epoch only after verified full migration.
An epoch is a controller-assigned opaque ID with recorded provenance. Never
infer DEK identity from filenames or expose a persistent DEK hash. For older
objects with no trustworthy lineage, keep an unknown edge. Link historical
snapshots to the information asset even if the DEK changed.

A discovery agent may summarize authorized local configuration exports for TLS,
SSH, certificate stores, application dependencies, compiled components and
service policies. Keep evidence of capability separate from actual negotiated
or exercised use. An installed library does not show which protocol was used.
A certificate inventory does not enumerate backup recipients. Sign inventory
snapshots and diff them in CI. Fail a protected workflow when a previously
approved generation gains a forbidden recovery path or critical evidence
expires. Do not silently drop unsupported records.

Use a reviewed CycloneDX version for portable algorithm, protocol, certificate
and related-material metadata. Keep application-specific threshold, custody
and retention relationships in a separate versioned sidecar keyed by stable
references. Do not insert secret material. Validate schema, referential
integrity, tenant isolation and missing edges. An SBOM-to-CBOM file rename
cannot supply missing runtime evidence.

### Prioritize without a speculative quantum date

Use a [lifetime comparison](https://www.bundesbank.de/de/aufgaben/finanzaufsicht/analysen-und-perspektiven/quantencomputing-neue-herausforderungen-durch-neue-technologie-1012888).
Let **L** be remaining confidentiality life, **M** the time to inventory,
migrate and retire weak copies, and **H** a planning horizon chosen by the
owner. Flag `L + M >= H` for review of data that may continue to be created
during the migration. For existing fixed-expiry data, compare its actual end
date with each scenario. Never add the migration time twice. Use multiple
horizons, no implied probability, and an immediate escalation for credible
prior exposure. Rank by impact, path evidence, feasibility and dependency
order. Keep the results explainable.

| Synthetic case | Decision and reason |
| --- | --- |
| 20 years of secrecy, 2 years to change, recorded RSA escrow | Prioritize now under 5-, 10- and 15-year scenarios. Stop weak new writes. Full migration limits future loss. Existing copies need a separate incident decision. |
| 90-day data, six-month change, documented short retention and no durable copy | Later under those horizons, subject to the owner's deadlines. Confirm backup deletion before reducing priority. |
| Unknown branch-key backups or missing service transport evidence | Collect evidence first. Explicitly block a strict assurance statement. |
| Short-lived data but a signing root trusted for 15 years | Separate authenticity queue. Schedule verifier deployment, trust-anchor rollover and renewed timestamp evidence. |

## Proposed execution protocol

1. **Authorize.** A separate catalog owner signs a plan binding tenant,
   immutable source generation and digest, policy revision, intended recipient
   versions, destination, job ID, deadline, rollback window and expected
   predecessor. Require explicit access to the named scope. A dry run records
   evidence gaps and size/call estimates without claiming authenticated reads.
2. **Claim.** Use a unique database constraint on tenant, source generation,
   destination and plan revision. A leased worker carries a fencing token.
   An identical completed job returns the recorded receipt after rechecking
   current object identity. Another plan for the same object needs a new
   authorization.
3. **Stage.** Read the immutable source by version. Stream authenticated
   records through a bounded in-memory channel inside the customer's trust
   boundary. Use a fresh DEK for each new attempt. Write only ciphertext to
   a private, uncommitted generation. Abort on source, context, quota, audit
   or cancellation failure. A source may authenticate fully only at EOF.
   Never expose partial output or resume encryption by guessing a nonce index.
4. **Read back.** Reopen the exact staged generation, never a parallel copy
   of outgoing bytes. A separate verifier checks source and target digests,
   policy, exact recipient graph and full plaintext equivalence with a
   job-scoped keyed streaming digest and length. Confirm each promised
   recovery path independently under approved roles. A strict no-key-reuse
   claim needs trusted generation evidence even when a KMS conceals DEKs.
   If a provider cannot attest a required fact, mark it unknown.
5. **Authorize promotion.** Bind the verifier's signed decision to exact
   generations and the fencing token. Recheck policy currency and deadline.
   Store a pending receipt and outbox record before switching the catalog
   pointer with compare-and-swap. Keep the previous source immutable.
6. **Reconcile.** Read the promoted generation and verify its digest.
   Deliver the final signed receipt idempotently and anchor a checkpoint in
   an independently controlled store. Distinguish staged, verified, promoted,
   externally recorded and retired counts. No single database transaction is
   assumed to span the object store, KMS and evidence service.
7. **Retire.** Verify restore readiness, replication and backup schedules.
   Require explicit human authorization and disposition of holds before any
   deletion, revocation or destruction. Never mark historical exposure cleared
   by a storage operation.

| Interruption | Resume rule | Required test |
| --- | --- | --- |
| Worker lost during transfer | Leave the old pointer. Restart this object with a fresh key. Resume the batch at object boundaries. | Kill at each record boundary and verify no partial visibility. |
| Storage changed after readback | Compare version and digest again. Quarantine mismatches. | Concurrent writers and stale fencing token. |
| Commit acknowledged ambiguously | Query the authoritative pointer. If promoted, finish the receipt. If unchanged, retry only the conditional transition. | Timeout on both sides of the commit. |
| Witness unavailable | Preserve the pending outbox, expose incomplete evidence and block retirement. | Repeat delivery without double-counting. |
| Recovery path unavailable | Fail before promotion. Preserve staged evidence under a time limit and keep the source. | Disable each required recipient separately. |
| Rollback requested | Require signed approval, revalidate old-key access and explicitly record any return to weaker protection. | Rehearse restore on synthetic data without deleting either version. |

## Research questions before expansion

- Can independent operators demonstrate the same all-path decision from the
  same redacted catalog? Publish disagreement cases and minimal counterexamples.
- Can a KMS-backed worker establish fresh-key generation without exposing a
  DEK to a separate verification service? Compare trusted generation records
  against a customer-contained reader. State exactly what each establishes.
- How does an additional recovery path change cost and outage tolerance?
  Measure reads, writes, service calls, egress, storage overlap, key quotas,
  peak resident memory and retries. One full recovery test per path scales
  with recipient count. Use synthetic large objects and real rate limits.
- Would a versioned evidence format be useful to another implementation?
  Seek a second verifier written by an unrelated party before freezing it.
  Keep compatibility with RFC-0036 while evidence evolves outside the core.
