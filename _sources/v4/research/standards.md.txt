# Standards and migration decisions

**Evidence date 12 December 2026.** These are engineering interpretations
for scoping a pilot. Determine the entity, establishment, activity, applicable
supervisor, contract and national implementation before treating an obligation
as binding. Verify any later amendments and current implementation errata
again at release. The evidence below does not establish a product certification.

## Cryptographic building blocks

| Source and status | Engineering consequence |
| --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [204](https://csrc.nist.gov/pubs/fips/204/final) and [205](https://csrc.nist.gov/pubs/fips/205/final) · final, August 2024 | ML-KEM establishes a shared secret. ML-DSA and stateless hash-based SLH-DSA sign. The Python paths use ML-KEM-768/1024 and ML-DSA-65. SLH-DSA is outside the current product. Check each standard's corrections alongside backend versions. These standards do not validate the enclosing envelope, hybrid suite or deployment. |
| [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) · final KEM guidance | Review encapsulation-key assurance, decapsulation, key derivation, protocol context and use of shared secrets. Preserve the association among recipient identity, KEM, ciphertext and transaction. A KEM alone does not establish a sender. |
| [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) · published GCM recommendation and [revision work](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd) | Separate published GCM requirements from preliminary revision work. Retain the full 128-bit tag and unique nonce per content-key/index pair. A standards citation does not supply an aggregate multi-user forgery bound. File a review of total encrypted blocks, attempted verifications and deployment-wide lifetime budgets before promising scale. |
| [NIST CSWP 39 update 1](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) · final guidance updated June 2026 | Track algorithms, providers, key versions and dependent readers. Test disabling an old writer, restoring a backup and retiring the last reader. Keep choices policy-controlled and changes reviewable. |
| [HQC selection](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption) and [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | NIST selected HQC for standardization. The selection is not a final deployment specification. Track diversification work without adding a v4 wire identifier. |

### Interoperability has layers

- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) is the published
  HPKE base specification. The word hybrid in HPKE describes public-key
  encapsulation and symmetric encryption. A classical HPKE KEM alone offers
  no post-quantum component. Use the vocabulary of
  [RFC 9794](https://www.rfc-editor.org/info/rfc9794/) for PQ/traditional
  combinations.
- The [IANA HPKE registry](https://www.iana.org/assignments/hpke/hpke.xhtml)
  lists X-Wing at `0x647A` and MLKEM1024-P384 at `0x0051`. The current
  [PQ HPKE document](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)
  is revision 05, and the [X-Wing document](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem)
  is individual draft 11. Registry references can name earlier revisions.
  Pin vectors and byte encodings. Review any change in ordering, context,
  failure handling or identifiers as a compatibility event. The
  [X-Wing analysis](https://eprint.iacr.org/2024/039) is construction-specific.
  It cannot be transferred wholesale to a different combiner, another KEM,
  a shared key store or the entire product.
- [COSE-HPKE revision 27](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/)
  is an Internet-Draft in the material checked. The project implements a
  defined classical subset, with separate identifiers for integrated and
  recipient modes. Test against the pinned examples and RFC 9180 vectors.
  Retain negative cross-mode cases. The native envelope is its own format.
- [RFC 9881](https://www.rfc-editor.org/info/rfc9881/) and
  [RFC 9935](https://www.rfc-editor.org/info/rfc9935/) cover X.509 algorithm
  identifiers for ML-DSA and ML-KEM respectively.
  [RFC 10073](https://datatracker.ietf.org/doc/rfc10073/) is a Proposed
  Standard for composite ML-DSA in X.509. The SDK's dual audit signature
  has its own encoding and verification contract. It cannot be presented
  as a composite X.509 certificate. Inventory roots, intermediates, relying
  parties, hardware support, key usage, enrollment, certificate sizes,
  revocation, timestamps and archives before changing PKI.
- [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) is a Proposed
  Standard for hybrid TLS 1.3 key agreement. A KMS may offer a PQ key while
  the client, proxy, failover route or TLS terminator uses a classical
  channel. Require negotiated-connection evidence for each service path
  that conveys a DEK, branch key, recovery share or decapsulation secret.
  Transport key agreement and the certificate signature chain have
  independent transition schedules.
- [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) and the
  [specification releases](https://github.com/CycloneDX/specification/releases)
  provide a portable model of cryptographic assets beginning with 1.6.
  Choose a schema version supported by both ends, test 1.7 exchange and
  preserve unsupported recovery information in a sidecar. RC1's published
  CycloneDX 1.6 inventory describes installed components. It cannot attest
  which encryption paths a customer actually uses.

## Timelines and authority

| Authority | Status and scope | Practical use |
| --- | --- | --- |
| [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) · October 2026 | Final transition report. Under NIST's standards roadmap, affected quantum-vulnerable public-key uses move to deprecated after 2030 and disallowed after 2035. Distinguish applying new protection from processing legacy information and check the relevant row and federal system policy. | Work backwards from the earliest applicable date and data lifetime. These dates are neither a prediction of cryptanalytic capability nor a universal deadline for EU businesses. |
| [UK NCSC](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) | Recommended milestones of 2028 for discovery and planning, 2031 for highest priorities, 2035 for completion. | Use milestones as planning checkpoints, subject to sector obligations. |
| [CISA, NSA and NIST joint guidance](https://www.cisa.gov/sites/default/files/2023-08/Quantum-Readiness%20-%20Migration%20to%20Post-Quantum%20Cryptography_508c.pdf) and [NSA CNSA 2.0](https://www.nsa.gov/Resources/CNSA-Suite/) | Joint readiness guidance emphasizes inventories and vendors. CNSA is a distinct US national security systems profile with a phased transition through 2031. | Map suppliers and upgrade dates. Never infer CNSA eligibility from an algorithm name or generalize an NSS requirement to every customer. |
| [European Commission Recommendation 2024/1101](https://eur-lex.europa.eu/eli/reco/2024/1101/oj/eng) and [coordinated roadmap](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography) | Recommendation and coordinated policy guidance. Member States should start by end-2026 and address high-risk uses no later than end-2030. | Identify high-risk processes and sector-specific implementation. Keep the dates distinct from directly applicable legal duties. |
| [Commission Quantum Act proposal, COM(2026) 965](https://digital-strategy.ec.europa.eu/en/library/proposal-quantum-act) | Commission proposal in November 2026. A proposal alone creates no general customer migration deadline. | Monitor the legislative file before updating obligations. |
| German [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile) and [migration guidance](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Migration_to_Post_Quantum_Cryptography.pdf?__blob=publicationFile&v=2) | The English guideline reviewed was edition 2025-01. It addresses suitable hybrid use and long-lived confidentiality. Confirm the latest German edition and any sector or contract references before procurement. | Record the exact normative edition in each acceptance plan. Prioritize highly sensitive data with collection risk even if migration milestones are later. |
| [ENISA integration study](https://www.enisa.europa.eu/sites/default/files/publications/Post%20Quantum%20Cryptography-%20Integration%20Publication.pdf), [ETSI TR 103 619](https://www.etsi.org/deliver/etsi_tr/103600_103699/103619/01.01.01_60/tr_103619v010101p.pdf) and [ETSI TS 103 744](https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.01.01_60/ts_103744v010101p.pdf) | Integration research, a technical report and a technical specification. These are different from legislation. | Plan dependency order, protocol negotiation, message-size limits and interoperability. Do not combine independent ciphertexts and call that a hybrid KEM. |

### Binding instruments to check with the customer

- [GDPR Article 32](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/)
  imposes risk-appropriate security on covered controllers and processors.
  Encryption is a measure to consider with resilience, recovery and testing.
  This provision does not prescribe a specific PQ algorithm. Redacted
  inventories and key references can themselves need privacy safeguards.
- [NIS2 Article 21(2)(h)](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng)
  addresses policies and procedures for cryptography and, where appropriate,
  encryption. Apply the relevant national law. In Germany,
  [BSIG §30(2) no. 8](https://www.gesetze-im-internet.de/bsig_2025/__30.html)
  covers concepts and processes for cryptographic methods for entities
  within scope. Check sector exceptions and proportionality first.
- Under the applicable financial-sector ICT framework,
  [DORA delegated regulation 2024/1774, Articles 6–7](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj/eng)
  addresses encryption policy, cryptographic key lifecycles and a register
  of certificates and certificate-storing devices for at least assets
  supporting critical or important functions. Check whether the entity is
  subject to that framework or a simplified regime. A pilot can supply
  evidence to the customer's process. It cannot meet every obligation.

**Control evidence to request.** An owner and scope statement, system and
certificate inventories, applicable policy revision, key management and
retention records, tested restore procedure, known exceptions with expiry,
and a documented review decision. Keep claims tied to a specific data flow,
version and observation date.
