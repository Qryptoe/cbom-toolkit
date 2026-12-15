# Fixture specification review — draft revision 2

Mihir's three proposals are incorporated for joint review. The original crosswalk and first batch remain unchanged. The new artifacts are draft inputs and schema probes, **not joint results**.

## CORE-05 — independent measurement tracks

[Exact proposed Python source](CORE-05/source-observation-vs-usage/source/example.py) and [expected results](CORE-05/source-observation-vs-usage/expected.semantic.json) freeze the source text, language and line positions before any execution. For CryptoScan v1.2.0 the proposed RSA hits are lines 1, 2, 3 and 6, one per line. The generic RSA comment at line 7 is an explicitly proposed unsupported/negative case for the pinned lexical rules. The source is never imported or executed. The uncalled function, comment and unused import do not establish operational usage. This is a rule-based expectation pending producer review, not a measured recall result. Keep hand-authored occurrence preservation separate; that case still expects three source occurrence records across two synthetic paths.

## CORE-07 — three document states plus positive control

| Document encoding | Semantic comparison label |
| --- | --- |
| No dependency entry | entry_not_reported |
| Entry with ref only | entry_reported_dependsOn_omitted |
| Entry with explicit empty dependsOn array | explicit_empty_dependsOn |
| Entry with one target | reported_nonempty |

Pinned schema inspection shows that both 1.6 and 1.7 require only ref on a dependency object. The two proposed schema probes include all states and a resolvable positive-control edge. Validate each independently against local schemas. No assertion of real-world dependency absence. Existing consumer output may collapse some distinctions; treat that as an explicit interoperability gap, not a pass.

## CORE-02/03/08 — pinned mappings

[Machine-readable mapping](pqc-mapping.json) uses CycloneDX registry data release 1.7.2, blob 5e0d204800b1c48e68238b33a887733b6a140705 (lastUpdated 2026-02-24), CSOR identifiers and FIPS 203/204. These are maintainer-proposed values for joint review, not upstream approval.

| Variant | OID | Parameter | Nominal NIST category |
| --- | --- | --- | --- |
| ML-KEM-512 | 2.16.840.1.101.3.4.4.1 | 512 | 1 |
| ML-KEM-768 | 2.16.840.1.101.3.4.4.2 | 768 | 3 |
| ML-KEM-1024 | 2.16.840.1.101.3.4.4.3 | 1024 | 5 |
| ML-DSA-44 | 2.16.840.1.101.3.4.3.17 | 44 | 2 |
| ML-DSA-65 | 2.16.840.1.101.3.4.3.18 | 65 | 3 |
| ML-DSA-87 | 2.16.840.1.101.3.4.3.19 | 87 | 5 |

For ML-DSA-44, category 2 is conditional on the applicable randomness requirements. Nominal categories are not runtime assurance. The draft schema probes omit category claims and occurrences; they are minimal structural probes, not full CORE-02 fixtures. For family-only cases omit OID, parameterSetIdentifier and nistQuantumSecurityLevel; unknown is not zero. The structured algorithmFamily field is unavailable in 1.6 and available in 1.7. The other mapped fields are representable in both. Do not manufacture evidence to fill a gap.

## Validation

The specification-only test module validates six minimal draft probes against the locally pinned schemas and checks exact field presence/absence, graph states, mapping consistency and source line expectations without running either implementation's discovery engine. Official CLI checks, exact full fixture metadata, licensing agreement and mutual semantic approval remain outstanding. No producer or consumer implementation is changed.

See [revision 3 disposition](REVIEW-R3.md) for subsequent review and verification plans.
