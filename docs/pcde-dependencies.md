# Phase 4B — cryptographic library evidence

Research only; all ten library tests passed in [CI run 49545384137](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49545384137), job 152545167567, commit f90765c116c1c000bb1b2b143c1855a7c04609dd. General suite discovered 142 tests (8 optional structured tests skipped there and separately verified). Two new narrow detectors: Python (cryptography and pycryptodome) and npm (jose and node-forge). Each has exactly two package identities. They share the bounded local file inventory and read each eligible manifest once. No package installation, subprocess package-manager invocation, network resolution or project execution.

```sh
python -m qryptoe_pcde.dependencies ./authorized-synthetic-project
python -m unittest discover -s tests -p test_pcde_dependencies.py -v
```

Python supports PEP 621 project.dependencies and project.optional-dependencies in pyproject.toml via the standard-library TOML parser. Names use ASCII normalized spelling. Simple unconditional numeric == pins are emitted; extras, markers, direct URLs and ranges are not resolved. Other Python formats, build-system requirements, dynamic metadata and lockfiles are outside scope. This is narrow name extraction, not full PEP 508 validation.

npm supports package.json dependency, dev, optional and peer declarations and package-lock.json v2/v3 packages entries at ordinary node_modules paths. Nested copies remain distinct. Exact version strings are reported only in a limited safe lexical form. Linked entries and explicit alias-name mismatches are excluded. A lock record is not proof of installation, package provenance or integrity; path-derived identity is provisional. No transitive dependency graph inferred. Arbitrary specifications, URLs and raw manifest contents are not emitted; path and JSON pointer metadata remain sensitive. Scope is intentionally limited: four package names are not an exhaustive crypto inventory.

Separate observations retain provenance and verification status. No automatic CBOM edges or runtime-use claims. The next milestone will reconcile token, parsed public-object and library observations without promoting weak evidence, then validate a CBOM export.

Synthetic tests cover declaration scopes, exact pins, nested lock entries, alias/link exclusions, malformed/duplicate JSON, privacy and symlinks. All new source remains on research/pcde; no merge into frozen release candidate.

See [Phase 5 export](pcde-export.md).
