# Initial public research release: readiness gates

Proposed version: 0.1.0 (experimental, not an official release or certified product).

## Evidence requirements

- [x] Prior 84-test suite passed on Python 3.11, 3.12 and 3.13 ([run](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49446224108)).
- [x] Apache-2.0 license and contribution/security policies.
- [x] Local pinned CycloneDX 1.6 and 1.7 schema resources, verified blob identities.
- [x] Expanded 87 tests, ten independent CLI comparisons and benchmark job passed on commit 7fc1a8a70f904b0412d1633455405178b1637082.
- [x] [Recorded CI evidence](evidence/validation-2026-12-14.json): benchmark output, environment, tested commit and interpretation.
- [x] [98-test / 12-case expanded CI evidence](evidence/paired-fixtures-2026-12-14.json) recorded.
- [x] Initial [maintainer security review](security-review.md) and audit gate configured; independent verification remains pending.
- [x] [Release-candidate CI evidence](evidence/release-candidate-2026-12-14.json): all six jobs passed, 101 tests per environment, no known dependency vulnerabilities reported.
- [x] [Independent reviewer handoff](reviewer-handoff-v0.1.0.md) prepared for exact tested commit.
- [ ] Independent code review, including privacy and malformed inputs.
- [x] [Draft v0.1.0 release notes](release-notes-v0.1.0.md) prepared.
- [ ] Complete independent review, address findings, verify final release commit and publish a tagged release.
- [x] [Draft community proposal](community-proposal.md) prepared; paired examples verified; upstream discussion pending.

## Independent interoperability

The CI job uses the official [CycloneDX CLI v0.33.1](https://github.com/CycloneDX/cyclonedx-cli/releases/tag/v0.33.1), Linux x64 asset, verified against its published SHA-256 digest. Twelve synthetic positive and negative cases compare the two validators; all 12 passed in run 49449833496. Agreement on these cases is not complete standards conformance; discrepancies must be investigated rather than hidden or silently accepted.

## Benchmark

Run `python -m tools.benchmark_synthetic --sizes 100 1000 5000 --repeats 3`. The deterministic topology uses disjoint application-to-RSA edges. Timing excludes fixture generation and schema validation; peak traced Python allocations exclude the prebuilt input and are not total RSS. Record environment and raw results. These measurements cannot establish performance on dense graphs, malicious input, or real enterprise workloads.

Verified median seconds for 100, 1000 and 5000 assets: 0.001522, 0.015630, 0.100109; peak traced allocations: 301856, 3057732, 13813788 bytes. CI run 49447001301, Python 3.12.16 on Linux x86_64, three timing repetitions. Ten comparisons agreed (four accepted, six rejected). These are one-run measurements, not independent audit or capacity claims.

## Security review findings (initial review, not an audit)

Local-only schema resolution and no credential/network discovery reduce unintended disclosure. However, JSON documents and reports are still sensitive. The CLI now applies a 16 MiB limit per JSON document, post-parse depth/value-count limits, rejects nonfinite numbers, and suppresses detailed diagnostic content by default. These controls do not establish a hardened parser/resource-isolation boundary; deep or highly connected graphs can still consume disproportionate CPU or memory. Run only on authorized, trusted inputs in a constrained environment. Verbose errors and reports can contain input values; do not upload logs or reports without sanitization. The schema manifest verifies consistency, not publisher authenticity. Validation dependencies are not fully locked or independently audited. Classifier mappings and project estimates require independent corroboration. GitHub Actions testing is not independent code review or security certification.

No production readiness, regulatory compliance, supplier assurance, or enterprise-scale performance claim is authorized by this checklist.
