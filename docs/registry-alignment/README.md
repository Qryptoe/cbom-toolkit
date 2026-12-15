# Registry alignment — PCDE review proposal

Status: draft source audit, no implementation changes. Motivated by Steve Springett's recommendation to use the CycloneDX Cryptography Registry structure. Target source: `b028180fd514a1fd22f650443a6c3c97a524f149`. Use the pinned CycloneDX 1.7.2 registry, blob `5e0d204800b1c48e68238b33a887733b6a140705`, lastUpdated 2026-02-24T00:00:00Z; locally pinned schema enum blob `e1781505723ce0c706291f146d24546d1cb6a02e`. [Registry](https://cyclonedx.org/registry/cryptography/) · [Pinned registry](https://github.com/CycloneDX/specification/blob/1.7.2/schema/cryptography-defs.json).

## Scope

The shared CryptoScan fixture draft already uses registry-backed names, family, primitive and parameter sets for six ML-KEM and ML-DSA variants. PCDE currently emits token labels with a source-reference suffix and omits structured algorithm family metadata deliberately. Neither is complete registry conformance. Preserve the raw evidence/status independently of any standardized identifier. Do not change the current strict consumer classification or synthesize operational usage.

## Proposed token crosswalk

| Detector label | Candidate family | Candidate variant | Status |
| --- | --- | --- | --- |
| RSA | — | — | ambiguous_family |
| RSA-PSS | RSASSA-PSS | RSA-PSS | named_variant |
| ECDSA | ECDSA | ECDSA | named_variant |
| ECDH | ECDH | ECDH | named_variant |
| Ed25519 | EdDSA | Ed25519 | named_variant |
| X25519 | ECDH | x25519 | named_variant |
| AES | AES | — | family_only |
| 3DES | 3DES | 3DES | named_variant |
| SHA-256 | SHA-2 | SHA-256 | named_variant |
| MD5 | MD5 | MD5 | named_variant |
| ML-KEM | ML-KEM | — | family_only |
| ML-KEM-768 | ML-KEM | ML-KEM-768 | named_variant |
| ML-DSA | ML-DSA | — | family_only |
| ML-DSA-65 | ML-DSA | ML-DSA-65 | named_variant |
| SLH-DSA | SLH-DSA | — | family_only |
| TLS | — | — | non_algorithm |
| SSH | — | — | non_algorithm |
| X.509 | — | — | non_algorithm |

The machine-readable [crosswalk](registry-token-crosswalk.json) records exact source patterns, scope limits and candidate primitive. Every non-null family is present in the pinned schema enum; the variant pattern interpretations need review and executable fixtures. Generic RSA is ambiguous because the registry differentiates signature and encryption schemes. Do not emit RSA as a 1.7 algorithmFamily. AES alone does not establish a particular construction or primitive; family-only PQC must remain unknown at parameter/category level. X25519 spelling differs from the registry's lowercase variant; raw observations must survive unchanged.

## Proposed implementation sequence

1. Establish a registry identity layer separate from token discovery, evidence status and migration classification. Preserve original label, provenance, and explicit ambiguity.
2. Implement only reviewed finite mapping rows; do not interpret the entire registry pattern notation as raw regex. Distinguish family-only reference, named variant and ambiguous reference.
3. Add versioned opt-in export mapping; preserve stable observation IDs and evidence binding. Test effects on downstream review IDs, generation hashes and signed approval bindings; old approvals must not silently authorize changed content.
4. For CBOM 1.7 validate exact variant/family/primitive semantics separately from local JSON Schema and pinned official CLI. For 1.6 preserve only representable supported fields and disclose loss of algorithmFamily. Never promote lexical candidate to verified deployment, assign missing category, or infer edges.
5. Review the strict consumer: SHA-2, MD5 and 3DES are not currently classified by its symmetric/hash allowlist; evaluate separately, rather than automatically changing exposure results. Require conflict handling and negative tests. No broad registry coverage or 2.0 compatibility claims.
6. Coordinate the shared fixture semantic contract with Mihir before changing producer or consumer behavior. Keep the existing six-variant draft, source evidence and licensing gates unchanged. Assess upcoming 2.0 against a released/pinned schema when available, not speculative fields.

## Acceptance

Every supported detector label is accounted for in the crosswalk, with explicit unknowns. Tests must demonstrate canonical family/variant recognition, no unsupported fields, raw provenance retention, no inferred operational usage or security levels, stable deterministic outputs within each version, schema/CLI and separate registry semantics checks, and regression of legacy paths. Review this draft before implementation.

No scanner changes, fixture edits, schema upgrades, deployment or security approval in this branch. The PCDE authorization work remains separate.

## Phase R1 — opt-in candidate naming implementation

Implemented a finite mapping table for all 18 existing detector labels, with explicit unknown and non-algorithm cases. `python -m qryptoe_pcde.export SOURCE --output BOM.json --evidence-output EVIDENCE.json --registry-names` opts in to canonical variant or family-only component names and namespaced candidate metadata. Raw observations, token references, evidence status, CBOM schema version and strict exposure classifications remain unchanged; authoritative algorithmProperties, OIDs, security category and dependency edges are not inferred from source references. Non-algorithm components retain their existing handling. Default export is unchanged. Candidate name normalization is not full registry conformance, and new content hashes require new approval binding. Seven regression tests and a separate official CLI workflow were added; CI pending. No 1.6 or 2.0 exporter changes; no registry grammar parser; no scanner changes, PCDE mainline merge, producer agreement or pilot authorization. Structured algorithmProperties mapping requires further semantic review.

## Phase R2 — isolated native identity projection

R1 general Tests workflow passed; all seven registry tests were observed passing on Python 3.12 (341 tests run, 147 skipped in that dependency environment). The dedicated profile workflow failed before any job was created. Suspected YAML plain-scalar parsing issue at --only-binary=:all: followed by whitespace; use block scalar, add pip check. Exact GitHub validation diagnostic not retrieved. See [R1 evidence](phase-r1-evidence.json). Dedicated official CLI profile result remains unverified.

Add a separate synthetic native identity projection for 15 algorithm references (14 registry-family candidates and generic RSA unresolved), with exact supported family, primitive and explicitly named parameter fields. CycloneDX 1.6 omits algorithmFamily, 1.7 includes it where known. No OID, category, edges or deployment assurance generated. Five tests cover exact fields, unknown/family-only cases, version loss, both schemas and an explicit consumer semantic gap. The current strict consumer classifies ML-KEM-768 as standardized_pqc_identifier when native fields are supplied, but does not recognize SHA-2 as a symmetric/hash family. This demonstrates that native-field promotion must not be applied to lexical production export without provenance-aware consumer review. The existing R1 opt-in profile and legacy behavior remain unchanged. Dedicated CI now attempts official CLI checks for both export profiles and both native synthetic version probes. Pending verification; not full registry conformance or 2.0 support. No changes to the separate PCDE or shared fixture branches.

## Phase R3 — independent evidence classification view

[Phase R2 evidence](phase-r2-evidence.json): both workflows passed, including 245 integrated tests and all four official CLI checks. The two naming profiles preserved raw evidence and strict exposure counts. The native-field projections changed legacy document classifications between 1.6 and 1.7; these are interpretation differences, not changes in deployed security.

The new opt-in `qryptoe_pcde.evidence_classification` module consumes the CBOM and bound PCDE evidence sidecar. It separates candidate registry identity, reported provenance, operational-use status, legacy document classification and review routing. Recompute token candidates from sidecar detector/label, verify matching token reference and occurrence locations, and flag conflicting native fields or candidate metadata. Reject a mismatched BOM digest, inconsistent token identity or unsupported token status. A matching native field does not verify usage. Report all provenance as unauthenticated; review routes are not risk rankings, migration obligations or approvals. No output forecast or inferred dependency. Existing exporter and strict consumer remain unchanged.

```sh
python -m qryptoe_pcde.evidence_classification BOM.json EVIDENCE.json --output REVIEW.json
```

Twelve new tests cover independent dimensions, legacy equivalence, native fields, conflicts, tampered labels and locations, non-token observations and private exclusive output. Integrated CI pending. This is a local trusted-sidecar view, not a general CBOM consumer, authenticated evidence service or a runtime verification engine. Mixed-channel relationships are deliberately unresolved. No CycloneDX 2.0 claim and no primary PCDE or shared fixture changes.

## Phase R4 — cross-channel identifier reconciliation

[Phase R3 evidence](phase-r3-evidence.json): 257 integrated tests, all twelve new evidence-classification tests and four official CLI checks passed. Add a separate identifier reconciliation view using the bound CBOM and sidecar. Exact named token variants group by family/variant/parameter; the first finite public-object mappings are Ed25519 and X25519 with explicit parsed subject-key metadata. SSH ssh-ed25519 host-key declaration and curve25519-sha256 (including libssh.org spelling) key-exchange constituent have distinct relation labels. Removal directives, hybrids, unknown public-key families, generic RSA, family-only token names and unsupported configurations remain unresolved. Certificate signature OIDs are not subject-key identities. Duplicate certificate observations linked to both certificate and SPKI components are deduplicated by observation digest and relationship while retaining both component refs. No all-pairs correlation, dependency edges, deployment merges or inferred independence. Report identifier agreement across channels only, with distinct paths and observation counts; all operational use and migration requirement remain unknown. Eight additional synthetic tests; CI pending.

```sh
python -m qryptoe_pcde.identifier_reconciliation BOM.json EVIDENCE.json --output IDENTIFIERS.json
```

The new view does not modify discovery, export, strict consumer, readiness or planning. It requires a trusted stable local sidecar; digest binding does not authenticate observations. Public-object metadata is reported by the scanner, not reparsed by this view. The finite SSH mappings do not establish effective configuration, algorithm negotiation or any certificate trust. No full registry conformance, runtime deployment verification or enterprise pilot authorization.

## Phase R5 — hybrid protocol identity research

[Phase R4 evidence](phase-r4-evidence.json): 265 integrated tests, eight identifier reconciliation tests, four CLI checks passed. Add an independent finite construction view for SSH `mlkem768x25519-sha256` ([RFC 10042 section 2.3.3](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3)) and `sntrup761x25519-sha512` including the `@openssh.com` alias ([RFC 9941](https://www.rfc-editor.org/rfc/rfc9941.html)). Distinguish traditional key agreement, PQ KEM and protocol hash; preserve exact original method, operation, scope, path and observation digest. The full method is a protocol identifier, not a newly invented registry family. sntrup761 has no mapping in the pinned registry; SHA-512 is a SHA-2 variant. Constituents are protocol definition metadata, not independent scanner detections. Do not infer actual negotiation, effective defaults or configuration, deployment count, hybrid security, completed migration or standalone constituent assets. Removals and unsupported hybrid names remain unresolved. Alias deduplication retains every raw name, counts distinct declaration observations and does not conflate multiple locations. No CBOM mutation or dependency graph edges. Nine synthetic tests added; CI pending.

```sh
python -m qryptoe_pcde.hybrid_identity BOM.json EVIDENCE.json --output HYBRIDS.json
```

Requires bound PCDE evidence including optional configuration observations. Only currently supported SSH methods are mapped, not TLS, arbitrary hybrids, certificates or full registry grammar. CORE-04 collaborative fixture is not modified or implemented by this work. Primary PCDE and interoperability branches remain separate; no operational or pilot authorization.

## Phase R6 — typed dependency semantics

[Phase R5 evidence](phase-r5-evidence.json): 274 integrated tests, nine hybrid tests and four official CLI checks passed. Add a separate, bound local PCDE relationship view. Preserve dependency collection missing/empty/nonempty and the four per-field states: no entry, omitted field, explicit empty, nonempty. Keep reported dependsOn and provides distinct; retain unresolved source/target refs. Typed certificate associations and protocol definition roles occupy separate collections, not dependency edges. No inferred transitive edges, deployed component matches, operational verification or migration prerequisites. Graph completeness remains unknown even for explicit empty entries. Nine new synthetic tests; CI pending. The module is limited to flat referenced PCDE component exports; services are out of scope. It does not replace the legacy consumer or change discovery/export/planning. Reuses existing bound-sidecar and hybrid validation; relationship caps are additional output bounds, not a qualification of graph resource exhaustion.

```sh
python -m qryptoe_pcde.dependency_semantics BOM.json EVIDENCE.json --output RELATIONSHIPS.json
```

CORE-06/07 shared fixture contract is not changed or executed. All migration prerequisites remain explicit human planning decisions. No new operational or security claims; no enterprise pilot authorization.

## Phase R7 — frozen review package

[Phase R6 evidence](phase-r6-evidence.json) confirms 283 integrated tests, nine dependency semantics tests and four CLI checks. Freeze functional target `77bab65a4e2a49287c37ea26e5af2aec7c04fe2c`; see [independent review instructions](INDEPENDENT-REVIEW.md) and [review target](review-target.json). Documentation-only closeout. All review criteria open; no reviewer appointed, no merge, full registry conformance or enterprise pilot authorization. The combined views' performance/resource envelope remains unqualified. Return to primary PCDE qualification gates in parallel with independent review.
