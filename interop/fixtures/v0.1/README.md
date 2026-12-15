# CryptoScan-PQC × Qryptoe — shared interoperability fixture contract v0.1

**Status: draft for mutual review.** No fixture execution, joint acceptance, partnership endorsement, standards certification, or release authorization is represented.

Coordination: [Qryptoe #2](https://github.com/Qryptoe/cbom-toolkit/issues/2) and [CryptoScan-PQC #20](https://github.com/munnamihir/cryptoscan-pqc/issues/20). Both maintainers retain authority over their own repositories.

The [machine-readable contract](contract.json) contains proposed expectations, not measured results. Existing research remains a historical unilateral baseline: two synthetic cases validated; 14 + 36 source occurrence records preserved; cases overlap and catalog serialization is not a recall test.

## 1. Stable identifiers and issue crosswalk

| Shared ID | Scenario | Qryptoe #2 | CryptoScan #20 |
| --- | --- | --- | --- |
| CORE-01 | Classical identity | F01 | F01 |
| CORE-02 | Explicit PQC parameter sets | F02, F03 | F02 |
| CORE-03 | Family-only and unknown parameters | F05 | F03 |
| CORE-04 | Hybrid and composite evidence | F04 | F04 |
| CORE-05 | Occurrence provenance and usage uncertainty | F06 | F05 |
| CORE-06 | Directed graph semantics | F07 | F06 |
| CORE-07 | Dependency evidence completeness | F07 | F07 |
| CORE-08 | CycloneDX version compatibility | F08 | F08 |
| CORE-09 | Contradictions, unresolved references and privacy | F05, F06 | F09 |
| EXT-Q01 | Conditional migration intelligence | F09 | Project-specific extension |

IDs are new, stable within this contract; the original F IDs are issue-local aliases, not shared identifiers. Each case is named by shared ID plus case slug. Do not reassign an ID to a different meaning. Record a version change when expectations change.

## 2. First proposed batch

CORE-01, CORE-02, CORE-03, CORE-05, CORE-06, CORE-07, CORE-08. Defer hybrid composition and contradiction/privacy expansion until the initial field mapping and representation are agreed. Privacy guardrails apply from the first fixture. EXT-Q01 is separate Qryptoe work; it is not a producer requirement.

## 3. Fixture contract

Each immutable fixture revision should include:

```
interop/fixtures/v0.1/<shared-id>/<case-slug>/
  README.md
  expected.semantic.json
  source/              # source-discovery cases only
  cbom-1.6.json        # if supported/representable
  cbom-1.7.json        # if supported/representable
  manifest.json
```

The manifest must identify the fixture contract version, case ID, generation method (hand-authored vs scanner-produced), file SHA-256 values, licensing, logical asset mapping and schema version. Expectations must be independently authored and agreed before testing; outputs never become expected values automatically. Keep generated producer CBOMs, consumer reports and evidence summaries outside immutable fixture inputs.

Exact case values are proposals in contract.json. Fields marked unknown, review-pending, or version-dependent must not be silently populated. The contract is not a CycloneDX schema and its internal comparison labels are not proposed CycloneDX fields. A fixture PR must settle exact source lines and expected hits, schema-specific representations, identifier mappings and loss lists before it is treated as executable.

## 4. Semantic comparison

- Match logical asset IDs through an explicit per-representation mapping to bom-ref; do not require identical bom-ref strings across implementations. Preserve internal references within each document. Compare counts and relationships after mapping, and retain raw reports separately.
- Compare reported fields and normalized candidate fields separately; distinguish absent, null, explicit zero, empty and conflicting values where the schema permits. Do not assign a specific category to a generic family.
- Compare occurrence records using synthetic relative location, line/position where reported, origin, and multiplicity. Agree on deduplication rules; test preservation separately from source detection. Do not require a scanner to emit unsupported metadata without recording a capability gap.
- Distinguish producer-reported evidence, inferred candidate, external usage assertion and independently verified usage. A synthetic assertion is not actual verification. Preserve provenance without publishing private fields.
- Compare directed dependsOn/provides edges separately. Omitted entries are unknown; explicit empty dependsOn is a reported statement, not independently verified absence. Report unresolved references; no invented edges.
- Validate each version separately using pinned local schema and official CLI; record version-specific loss. Schema validity does not imply semantic correctness, operational use or completeness.

## 5. Normative references and baseline pins

- Producer baseline: CryptoScan-PQC v1.2.0, commit `112685ec8e8a77c84329c05eb7cef223d3cb452c` (released 1.6 producer).
- Consumer baseline: Qryptoe research commit `5a6967be8de72b99d887903cdaddd017d81f47a0`.
- Schema baseline: [local CycloneDX schema manifest](../../../schemas/manifest.json) (specification release 1.7.2, separate 1.6/1.7 resources and recorded Git blob IDs).
- Official CLI baseline: v0.33.1 Linux x64, SHA-256 `bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746`.
- Proposed normative references: CycloneDX Cryptography Registry, [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and [NIST CSOR](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration). Agree exact registry revision, mapping citations and version-specific field placements during review; no new authoritative identifier mapping is claimed by this draft.

## 6. Reproduction record

For each implementation and case, record fixture revision and input digest, implementation commit, exact tool/schema/runtime versions, command, exit status, expected assertion ID, observed result, outcome (pass/fail/unsupported/not_run/blocked), output digest and limitation. A missing result is not a pass; unsupported requires rationale and stays distinct from fail. Compare each side independently against agreed expectations, then compare disagreements. Preserve source evidence only in synthetic or explicitly authorized private scope; public reports contain no real paths, credentials, private keys or customer material.

## 7. Agreement checklist

- [ ] Both maintainers approve the stable ID crosswalk and initial subset.
- [ ] Agree fixture licensing, location and change control.
- [ ] Agree exact normative registry revision and mappings, version-valid schema fields, synthetic source locations and expected hits.
- [ ] Review independently specified expected outputs before generating implementation results.
- [ ] Independently run producer and consumer implementations and record outcomes.
- [ ] Review differences and invite independent technical scrutiny before jointly attributed publication.

No changes to implementation, release tags or PCDE security/pilot gates are implied by this draft. Cross-project publication requires mutual approval.

## Draft revision 2

See [targeted producer review refinements](REVIEW-R2.md) and [pinned candidate PQC mapping](pqc-mapping.json). Draft schema probes are not finalized fixtures. Mutual review remains required.
