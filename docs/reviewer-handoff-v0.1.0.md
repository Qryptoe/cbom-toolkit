# Independent reviewer handoff — proposed v0.1.0

Status: awaiting an independent reviewer. No sign-off or release authorization is represented.

## Frozen review target

Commit: [213365d00f1b6821fc84fa15d75ee28b71df6ff1](https://github.com/Qryptoe/cbom-toolkit/tree/213365d00f1b6821fc84fa15d75ee28b71df6ff1)

Evidence: [CI run 49453699722](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49453699722); [recorded evidence](evidence/release-candidate-2026-12-14.json).

All six jobs passed. 101 tests per Python environment, 12 CLI comparisons, synthetic benchmark, and dependency advisory scan with no known vulnerabilities found. The candidate is an experimental source-only research tool.

## Reproduction

```sh
git clone https://github.com/Qryptoe/cbom-toolkit.git
cd cbom-toolkit
git checkout --detach 213365d00f1b6821fc84fa15d75ee28b71df6ff1
python -m venv .venv
# Activate the virtual environment for your platform.
python -m pip install -r requirements-validation.txt
python -m unittest discover -s tests -v
python -m qryptoe_cbom --validate examples/dependency-evidence/omitted.json
python -m qryptoe_cbom --validate examples/dependency-evidence/explicit-empty.json
python -m tools.benchmark_synthetic --sizes 100 1000 5000 --repeats 3
```

For the independent CLI comparison and dependency audit, reproduce the pinned steps in the candidate's .github/workflows/ci.yml. Do not use real customer data.

## Review scope and acceptance criteria

| Area | Reviewer task |
| --- | --- |
| Parsing and diagnostic privacy | Challenge size, nesting, malformed types, duplicate fields, number handling, exception paths and default output. |
| Schema validation | Verify local-only reference resolution, pinned resources and version-specific behavior. |
| Graph semantics | Check reported dependency versus provides; absent versus empty entries; cycles, unresolved links and resource growth. |
| Exposure classification | Verify the exact NIST/other authoritative mappings, parameter sets and conflict handling; ensure unknowns are not classified as safe. |
| Migration planning | Check incomplete prerequisites, gate propagation, date arithmetic, conditional scope, intervention recomputation and deterministic results. |
| Supply chain | Review pinned CI dependencies, binary digest, advisory scan scope and residual transitive-dependency risks. |
| Documentation | Check experimental boundaries, sensitive inventory handling and no implied endorsement or certification. |

Record findings by severity and reproducible input. Release-blocking findings must be resolved and retested on the actual release commit. Record residual risks explicitly. A new code change invalidates sign-off for that changed code until reviewed. Documentation-only evidence updates may be separately reviewed as such.

## Reviewer response template

- Reviewer name and affiliation:
- Independence / conflict disclosure:
- Reviewed commit:
- Review date:
- Scope covered and exclusions:
- Findings and severity:
- Reproduction instructions:
- Remediation commits and retest results:
- Accepted residual risks:
- Decision: approve experimental source release / changes required / unable to conclude.

Approval is not implied by silence, CI success, or community membership. No external reviewer has accepted this assignment yet. Use the private reporting route in SECURITY.md for sensitive findings.
