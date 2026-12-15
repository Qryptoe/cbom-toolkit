# CryptoScan PQC v1.2.0 interoperability experiment

Status: experimental branch; both cross-project jobs passed. See [measured findings](cryptoscan-interoperability-results.md) and [machine-readable report](evidence/cryptoscan-interoperability-2026-12-14.json). This is unilateral public-source research, not an announced partnership or upstream contribution.

Producer: [CryptoScan PQC v1.2.0](https://github.com/munnamihir/cryptoscan-pqc/tree/112685ec8e8a77c84329c05eb7cef223d3cb452c), MIT-licensed.
Consumer: [Qryptoe frozen candidate](https://github.com/Qryptoe/cbom-toolkit/tree/213365d00f1b6821fc84fa15d75ee28b71df6ff1), Apache-2.0.

Two isolated CI jobs generate and consume JSON only. The producer runs its own bundled synthetic application and serializes every catalog algorithm using synthetic occurrence records. No customer repositories, proprietary data, secrets, or external scanner installation. The consumer uses the actual pinned Qryptoe source and verified official CycloneDX CLI binary. Both repository checkouts disable credential persistence. No changes to main or to the review candidate.

## Questions

1. Are unmodified producer outputs valid against both CycloneDX 1.6 validators?
2. Does the consumer retain every cryptographic asset and expose the absence of dependency evidence rather than assuming zero dependencies?
3. How many assets provide OIDs, parameter sets, and occurrences? Which are identifiable without vendor-specific name inference?
4. What additional evidence is needed before migration sequencing and forecasting are defensible?

The experiment does not synthesize dependency edges, assign migration durations, change producer outputs or claim detector accuracy. All-algorithm serialization is not a detector-recall test. The current consumer does not preserve source occurrences in its report; input occurrences are counted separately. No human collaboration or endorsement is implied.

Potential upstream discussion: stable root identity, verified dependency relationships only, exact standardized OIDs and parameter sets, distinguishing unknown category from explicit zero, and preserving source occurrences with provenance. Report results and limitations before proposing changes.
