# Alternatives, adoption and a first paid pilot

**Strategy proposal, 12 December 2026.** The product hypothesis is that an
archive owner will pay for an answer to a narrow question. After migration,
which copies of the information remain exposed, and can another team
reproduce the recovery and evidence checks? Test that hypothesis before
building a hosted platform. There are no customer interviews, sales,
contracts or commitments evidenced by this work.

## What an adopter can already choose

These observations use vendor documentation and public source. No competitor
was benchmarked. An unmentioned capability is unknown. A buyer should request
a demonstration against the same archive, key custody and rollback criteria.

| Alternative | Documented strength and adoption trade-off | Decision for Cryptography Suite |
| --- | --- | --- |
| [AWS Encryption SDK](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/choose-keyring.html) and [commitment migration](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/migrate-commitment-policy.html) | Multi-keyrings, established commitment policy, staged reader/writer adoption and an existing AWS operating model. Every independently wrapping key matters. | Prefer an incumbent SDK where compatible. Offer a recovery-path assessment that does not require changing the file format. Benchmark policy rollout and keyring ergonomics against AWS. |
| [Tink](https://developers.google.com/tink/hybrid) and [language support](https://developers.google.com/tink/supported-key-types) | Broad language integrations, keysets, KMS envelope AEAD and PQ-capable HPKE choices. Languages differ in supported algorithms. | A list of KEMs is weak differentiation. Publish an exact reader/provider matrix. Demand independent evidence for each target language before claiming portability. |
| [age](https://github.com/FiloSottile/age/releases) and [hybrid labels](https://github.com/FiloSottile/age/blob/main/pq.go) | Version 1.4 defaults to PQ keys for new generation. Recipient labels prevent unsafe mixtures with incompatible recipient types. Simple file UX. Existing files still need migration. | Recommend age for simple file workflows. Its admission rule is a useful benchmark. Preserve legitimate mixed RC1 workflows while enforcing strict destination profiles outside the core. |
| [Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit) | Centralized policy, service-side key versions and rewrap. Running or subscribing to the service brings availability, ACL and operational dependencies. | Use the service where it already owns custody. Determine whether it wraps a DEK or protects the object itself before interpreting a rewrap. |
| [Google Cloud KMS](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms), [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) and [Azure Managed HSM](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details) | Google documents ML-KEM-768/1024 and X-Wing. AWS documents ML-KEM and ML-DSA. Managed HSM documents RSA, elliptic curve and AES keys. Service capabilities vary by algorithm, location, operation and custody tier. | The Google package already has KEM paths. The current AWS adapter uses symmetric wrapping and the Azure adapter RSA. Investigate AWS KEM support behind a separate provider contract after a real trial. Never infer SDK coverage from cloud announcements. |
| [Open Quantum Safe and liboqs](https://github.com/open-quantum-safe/liboqs) | Algorithm experiments and protocol integrations. The maintainers caution against reliance for sensitive deployments. | Useful as an isolated interop research dependency. Keep the existing mature backend and avoid increasing the core's native dependency surface. |
| [IBM Quantum Safe Explorer](https://www.ibm.com/docs/en/quantum-safe/quantum-safe-explorer/2.x?topic=quantum-safe-explorer-overview), [CBOMkit](https://github.com/cbomkit/cbomkit) and [CryptoScan](https://github.com/csnp/cryptoscan) | Source discovery and inventory export are already available, including open-source choices. Static coverage cannot establish all runtime recipients or old backups. | Import existing exports. First test whether asset identifiers survive tool changes and join to an actual key owner. Avoid a general scanner build. |
| [SandboxAQ AQtive Guard](https://aqtiveguard.sandboxaq.com/docs/fundamentals/ss-analysis/) and [QuSecure QuProtect](https://www.qusecure.com/quprotect/cryptographic-discovery-and-inventory/) | Vendor materials describe trace-derived inventory or continuous discovery. Operators must assess data collection, scope, deployment effort and integration. | Gain acceptance by working from customer-controlled exports, minimizing sensitive collection and returning a portable evidence package. Verify any claimed gap in a buyer-led comparison. |
| [PQShield PQCryptoLib-Embedded](https://pqshield.com/wp-content/uploads/2024/06/PQCryptoLib-Embedded.pdf) | Specialized implementation for constrained hardware, with different assurance and resource constraints from a Python worker. | Integrate at a documented service boundary if demanded. Avoid competing on embedded primitives, silicon or hardware certification. |

The most defensible contribution to test is **a verifiable migration decision
per object generation**. Combine the exact source, current and historical
recovery graph, reason for rewrapping or re-encrypting, evidence of fresh
key generation, recovery test and residual exposure. A competitor providing
the same workflow with stronger evidence and lower integration cost should
win that deployment. No market-first claim is necessary.

## Evidence of the problem and buyer hypotheses

The [Bundesbank's October 2026 analysis](https://www.bundesbank.de/de/aufgaben/finanzaufsicht/analysen-und-perspektiven/quantencomputing-neue-herausforderungen-durch-neue-technologie-1012888)
reports comparatively little engagement among smaller banks and discusses
inventory and long-lived confidentiality. [BIS Project Leap phase 2](https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems)
found interoperability and performance work in payment infrastructure.
[USENIX's practical inventory case](https://www.usenix.org/conference/usenixsecurity26/presentation/dev)
illustrates the challenge of joining enterprise evidence. These sources
establish technical needs. They do not measure willingness to buy this service.

| Candidate buyer and owner | First question | Evidence to bring to procurement |
| --- | --- | --- |
| German software vendor or integrator, engineering lead | Which protected exports have undocumented recovery paths, and what can we tell customers this quarter? | Sample inventory, a short German and English explanation, pinned verifier, licensing and retention terms. Start here because a synthetic workflow can be isolated. |
| Bank or insurer, ICT risk and key management leads | Can we map keys, certificate stores, service owners and legacy restore obligations for one critical function? | Versioned key lifecycle and exception register, measured restore test, service dependencies and mapping to the [applicable DORA controls](standards.md). Expect third-party risk review. |
| Health software or archive provider, privacy and security leads | How do old records and backups remain recoverable over the retention period after algorithm retirement? | No live patient data, a customer-run exercise and a review of data flows, deletion restrictions and access logs. The [HHS sector briefing](https://www.hhs.gov/sites/default/files/quantum-cryptography-and-health-sector.pdf) provides problem context only. German requirements must be scoped separately. |
| Smaller infrastructure team, platform owner | Can we identify the highest-impact collection exposure without buying a fleet-wide platform? | One application and one archive, existing KMS exports, a prioritized remediation list and a repeatable restore exercise. |

## Fixed-scope offer for Psychevus

Offer **one archive migration assessment** as a proposed ten-working-day
engagement. A named owner supplies one application flow, sanitized configuration
and inventory exports, retention assumptions and a synthetic dataset. No standing
credentials, production writes, private keys or customer plaintext leave their
boundary. Agree permitted locations, confidentiality, data disposal, escalation
and acceptance criteria before work.

1. **Days 1–2.** Define the in-scope object classes and denominator. Ask who
   can restore each copy and who can approve retirement. Identify unknown
   backups and incompatible readers.
2. **Days 3–5.** Join one existing CBOM/SBOM, key catalog and backup policy.
   Produce a recovery graph and prioritize by impact, lifetime and migration
   effort. Return unresolved mappings to named owners.
3. **Days 6–8.** Run the synthetic controls and a customer-operated restore
   drill. Prefer incumbent encryption tooling where appropriate. Compare
   repeated verification, operational cost, fallback and time to recover.
4. **Days 9–10.** Hand over a redacted inventory, exception register, signed
   lab example, evidence verifier, rollback decision and cost model. Obtain
   an explicit acceptance or rejection of each deliverable.

Measure **mapped paths / declared paths**, number of unknown dependencies,
historical versions classified, recovery attempts passed per required path,
reproducible receipts and time to restore. A missing denominator stays
unknown. Do not promise complete discovery. Estimate total cost as engineering
time plus full reads and verification reads, writes, KMS operations, overlap
storage, transfer, project governance and incident rehearsal. Price a pilot
only after scoping volumes and the buyer's acceptance process.

**Commercial decision.** Retain MIT for the SDK and open the verifier,
example plans and conformance fixtures. Sell time-boxed assessment,
integration and training first. Consider paid self-hosted orchestration,
SSO, approval workflows, evidence retention and connector support once work
repeats. A managed service brings key-adjacent data, residency, incident
response and on-call obligations. Defer it. Any enterprise licensing proposal
must respect rights already granted under MIT. Avoid charging customers to
verify their own evidence.

## Credibility, outreach and decision gates

- Prepare a public review packet with a frozen commit, vectors, specific
  questions, private disclosure path, independent rebuild instructions and a
  form for conflicts. Ask applied cryptography groups to examine composition
  and parameter bounds. Ask release engineers to rebuild, and a separate
  service operator to exercise a synthetic failure and restore. Publish
  outreach in three relevant venues subject to their rules. Record actual
  posts and dates. None were sent in this work.
- [OSTIF](https://ostif.org/get-an-audit/) can help scope an audit and source
  reviewers or sponsors. Prepare a narrow Tier 1 brief with remediation and
  retest funding. [Alpha-Omega](https://alpha-omega.dev/grants/how-to-apply/)
  describes quarterly intake and criticality requirements. Check eligibility
  and the next published submission window. The [Sovereign Tech Fund](https://www.sovereign.tech/programs/fund)
  excludes speculative or recently launched projects. Demonstrate adoption
  and infrastructure relevance before investing in an application.
  [NLnet's NGI Zero Commons Fund](https://nlnet.nl/commonsfund/) reports its
  final call closed in June 2026. Avoid counting it as available funding.
  The [OpenSSF badge](https://openssf.org/projects/best-practices-badge/)
  is a practice-improvement exercise with limited assurance.
- Separate compensated implementation from independent verification. If
  Psychevus does both engineering and an internal check, disclose that
  relationship. A reviewer with a stake in the product cannot satisfy
  RFC-0036's disinterested-review condition.

| Order | Work and success condition | Stop or revise when |
| --- | --- | --- |
| P0, before the next RC | Run the proposed change on hosted CI, resolve any real failures, require passing checks after trigger review, link outreach, retain the frozen surface and assign owners to review exceptions. | A frozen change is required. Document the reason, update conformance, announce and restart the review under RFC-0036. |
| P1, next 30 days | Propose five problem interviews and two customer-run synthetic trials. Seek an outside rebuilder. Publish a machine-readable example and invite a second verifier. | Buyers cannot identify an owner, provide even redacted inputs or use the evidence in a decision. Refine the scope before building connectors. |
| P1, next 30–90 days | Deliver a paid pilot only if requested. Prototype one versioned storage adapter with crash recovery, exact receipt reconciliation and a real KMS drill. Measure verified throughput and operational costs. | Existing tools already supply equivalent evidence or the pilot cannot separate trust and data. Prefer integration or consulting. |
| P2, after repeat use | Generalize to a second store, nested recovery evidence and CI drift detection. Budget for an external audit and second maintainer. | Operations remain bespoke or provider evidence cannot be verified. Keep uncertain cases explicit. |

These windows are planning hypotheses. Release dates are governed by
evidence and the public review clock. No partnership, funding award,
certificate, paying customer or revenue is assumed.
