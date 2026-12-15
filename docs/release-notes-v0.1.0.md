# Qryptoe CBOM Toolkit v0.1.0 — proposed release notes

Status: unpublished release draft. Intended audience: CBOM implementers and researchers. Apache-2.0 source release; not a hosted service, security scanner or certified readiness assessment.

## Scope

- Local CycloneDX 1.6/1.7 structural inspection and optional pinned JSON-schema validation.
- Reported cryptographic dependencies, implementation relationships and omitted graph entries.
- Conservative identifier-based exposure classification.
- Explicit migration sequencing, duration scenarios, external gates, deadline slack and intervention comparisons.
- Synthetic examples, reproducible tests, official CLI comparisons, and documented limitations.

## Verified baseline

Commit a781f22ed5ea1fcc80a6a38a04628aa99623fbad passed 98 regression tests on each of Python 3.11, 3.12 and 3.13, 12 independent CLI validation comparisons (six valid and six invalid), and the synthetic benchmark: [CI evidence](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49449833496). The paired dependency-evidence examples passed both validators.

## Installation and evaluation

Clone the public repository, check out the eventual verified release tag, use Python 3.11+, and follow the README. No PyPI distribution is claimed. Optional schema validation installs the documented validation dependencies.

## Release blockers

New audit and privacy test results, independent reviewer sign-off, final release commit selection and publication. See [release readiness](release-readiness.md) and [security review](security-review.md). Do not interpret these draft notes as a published version or endorsement by CycloneDX, OWASP, or NIST.
