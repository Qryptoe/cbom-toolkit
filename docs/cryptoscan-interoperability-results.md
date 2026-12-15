# CryptoScan PQC / Qryptoe — initial interoperability findings

Status: completed unilateral synthetic experiment; no partnership, endorsement, or upstream acceptance implied.

## Reproduction

- CryptoScan Action release v1.2.0, commit [112685ec](https://github.com/munnamihir/cryptoscan-pqc/tree/112685ec8e8a77c84329c05eb7cef223d3cb452c).
- Qryptoe frozen candidate [213365d](https://github.com/Qryptoe/cbom-toolkit/tree/213365d00f1b6821fc84fa15d75ee28b71df6ff1).
- [Workflow run 49456921197](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49456921197): producer and consumer succeeded.
- [Regression run 49456921014](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49456921014): succeeded.
- [Machine-readable evidence](evidence/cryptoscan-interoperability-2026-12-14.json), transcribed programmatically from consumer job's emitted JSON.

The first case scans CryptoScan's bundled synthetic application. The second serializes all 36 catalog entries with synthetic occurrence records; it is not a scanner recall test. The two cases overlap and should not be described as 44 unique algorithms.

| Measure | Sample application | Full catalog serialization |
| --- | ---: | ---: |
| Local CycloneDX schema | Accepted | Accepted |
| Official CLI v0.33.1 | Accepted | Accepted |
| Producer / consumer assets | 8 / 8 | 36 / 36 |
| Source occurrence records in input | 14 | 36 |
| Assets with OID | 4 | 5 |
| Assets with explicit parameter-set field | 0 | 0 |
| Root metadata component has bom-ref | No | No |
| Reported dependsOn / provides edges | 0 / 0 | 0 / 0 |
| Assets with missing dependency entry | 8 | 36 |
| Qryptoe classical public-key classification | 1 | 1 |
| Qryptoe unclassified | 7 | 35 |
| Assets retained for review | 8 | 36 |

## Interpretation

Structural interoperability passed on both cases. The consumer preserved every asset and did not invent graph edges or treat omitted graph entries as confirmed absence of dependencies. However, only RSA was classified by Qryptoe's limited exact family/OID mappings. This is not a failure of schema validation and is not evidence that the other assets are safe, unsafe, or incorrectly detected.

CryptoScan's CycloneDX 1.6 output cannot use the later 1.7 algorithmFamily field. It supplies some OIDs and names, including parameter-specific names, but no explicit parameterSetIdentifier in the tested files. Generic PQC entries may carry a category despite unspecified parameters. The producer's advisory properties and occurrence records are present in the input; Qryptoe's frozen report does not expose them, a consumer-side limitation. Neither project independently establishes runtime use or complete inventory coverage.

## Proposed next steps for discussion

1. Producer: consider exact standard OIDs and parameterSetIdentifier where detection evidence supports them; avoid assigning a particular security category to a generic family reference with unknown parameters. Preserve uncertainty, including a missing level rather than claiming a specific level when unsupported.
2. Consumer: broaden verified OID coverage, preserve producer-reported properties and source occurrences with provenance and privacy safeguards, and consider a separately labeled, opt-in name-based candidate identification path rather than treating names as verified identifiers.
3. Both: discuss a stable root bom-ref, only evidence-supported dependency relationships, and how to represent heuristic observations separately from operationally confirmed use. Do not invent dependency edges merely to populate a graph.
4. Follow-on test: compare an agreed set of minimal fixtures with identical provenance and explicit unknowns. No migration schedule can be derived from these source findings alone; actual tasks, prerequisites, resource estimates and external gates are required.

No source changes were made to either frozen candidate or CryptoScan. This report is research-branch documentation only. No independent security review, broad conformance claim or formal collaboration is implied.

## Follow-on evidence layer

An isolated research implementation now preserves opt-in producer evidence and exact-name review candidates. The [verified evidence-layer results](evidence-layer.md#verified-results) show preservation of all 14 and 36 occurrence records, respectively, with strict exposure and graph output unchanged. This addresses a consumer-side evidence gap without modifying CryptoScan's source or inferring runtime use.
