# Release security review — initial maintainer assessment

This is a scoped review, not an independent audit or sign-off. Target: experimental v0.1.0, source-only, local research use.

| Area | Current evidence and remaining work |
| --- | --- |
| Validation dependencies | Pin pip-audit 2.10.1 in a separate CI job and audit the resolved requirements-validation.txt dependency tree using public advisory data. CI run 49453699722 passed; pip-audit reported no known vulnerabilities found on 2026-12-15 UTC. No ignored advisories. This is a point-in-time scan, not an exact transitive lock or supply-chain attestation. |
| Algorithm identifiers | NIST [CSOR algorithm registration](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) identifies the ML-KEM and ML-DSA OID branches. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) define those algorithms. The classifier uses a limited exact lookup; an independent reviewer must verify every family, primitive, OID and category mapping and check unknown/ambiguous identifiers. |
| Resource controls | CLI bounds input bytes, then parsed depth and values. Direct library calls are not covered. Dense dependency graphs can still generate quadratic-sized results; run in a constrained environment, not as an untrusted service. |
| Diagnostic privacy | Default CLI errors suppress exception text; explicit verbose mode may reveal inventory values. End-to-end tests cover duplicate references and schema validation errors. Successful JSON output includes input-derived data and must be protected. |
| Schema integrity | Pinned schema blob identities and local-only resolution; manifest checks consistency, not publisher authenticity. |
| CI supply chain | Read-only token permissions, pinned checkout/setup actions, no persistent checkout credentials, verified external CLI digest. Audit tool and transitive Python packages still require provenance/locking review. |
| Forecast limitations | Explicit assumptions, conditional arithmetic, no risk probability or regulatory applicability inference. |

## Independent reviewer handoff

Review the exact candidate commit and its successful CI run. In particular, inspect parsing and error paths, graph traversal complexity, classification mappings and contradictory metadata, gate propagation, date arithmetic and intervention counterfactuals. Use only synthetic fixtures. Record reviewer identity, scope, findings, remediation commits and residual risk. Do not claim approval until the reviewer explicitly signs off. This review has not happened yet. See [frozen candidate and reviewer instructions](reviewer-handoff-v0.1.0.md).

## Release gate

No v0.1.0 tag or GitHub release until the new regression, benchmark, interoperability and dependency-audit jobs pass, findings are triaged, and independent review is recorded. If the audit service is unavailable or reports vulnerabilities, the gate remains open. A successful scan does not prove absence of vulnerabilities.
