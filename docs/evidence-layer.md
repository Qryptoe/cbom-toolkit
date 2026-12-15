# Experimental producer-neutral evidence layer

Research branch only; not part of the frozen v0.1.0 candidate.

The default report remains unchanged. `--evidence-summary` adds source JSON pointers, field presence and occurrence/property counts, not raw evidence values. `--include-evidence` explicitly copies producer evidence, arbitrary properties, cryptoProperties, document serial/version, and timestamp/tool metadata without interpreting them. These may contain sensitive paths, names, metadata or secrets; only use authorized input and never publish unsanitized output. Counts are not evidence quality scores. A malformed occurrence array is reported as unknown (null), not zero. Use schema validation for structural guarantees.

`--name-candidates` adds a separately labeled exact case-insensitive display-name candidate, not a verified algorithm identity. A limited list of canonical names and parameter-specific names is recognized; legacy aliases and substring matches are deliberately excluded. Disagreements with reported fields or mapped OIDs are flagged on the candidate. Candidates never change strict exposure, graph results, migration sequencing or readiness. Review candidate disagreements manually even if the strict classifier has identified an OID. No operation is marked independently verified.

Example:

```sh
python -m qryptoe_cbom --validate --evidence-summary --name-candidates examples/synthetic-cbom.json
```

The integration workflow compares the same two CryptoScan outputs against the frozen consumer and current research implementation. It checks exact preservation of evidence values on opt-in, count agreement, and unchanged strict exposure and dependency semantics. It reports candidate statuses separately. No customer data, inferred dependency edges or guessed migration dates.

## Verified results

[Regression run 49458816832](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49458816832) passed all six jobs; 113 tests per Python environment and no known vulnerabilities reported by the point-in-time dependency audit. [Cross-project run 49458816823](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49458816823) passed both jobs using the same pinned producer and frozen consumer.

| Measure | Sample application | Full synthetic catalog |
| --- | ---: | ---: |
| Assets retained | 8/8 | 36/36 |
| Occurrence counts preserved | 14/14 | 36/36 |
| Exact opt-in raw evidence/property/cryptoProperties values | Preserved | Preserved |
| Strict exposure and dependency analysis | Unchanged | Unchanged |
| Unverified exact-name candidates | 3/8 | 14/36 |
| No exact-name match | 5/8 | 22/36 |

The exact-name candidates are not additional strict classifications. The counts include any overlap with already recognized identifiers; they do not measure unique incremental coverage. The two test cases also overlap. See [recorded evidence](evidence/evidence-layer-verification-2026-12-14.json). All inputs were synthetic; no claim of real-world recall or independently verified operational usage.

The next comparison adds a disjoint coverage partition: strict exposure already classified, candidate-only among unclassified, conflicting candidate among unclassified, and no candidate among unclassified. Candidate-only counts are review leads, not evidence of a safe algorithm or sufficient migration prerequisites.
