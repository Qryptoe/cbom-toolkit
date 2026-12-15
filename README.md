# Qryptoe CBOM Toolkit

Early-stage research toolkit for turning CycloneDX cryptography inventories into actionable post-quantum migration questions.

## Initial scope

- Read CycloneDX JSON 1.6 and 1.7 documents locally.
- Inventory cryptographic assets, including nested components.
- Report explicitly recorded quantum security levels and missing evidence without inferring compliance.
- Analyze reported direct and transitive dependencies, distinguish implementation (provides) from dependency (dependsOn), and expose unresolved references and opaque graph entries.
- Flag reported classical exposure, recognized PQC identifiers, contradictory claims, missing evidence and mixed combiners for review.
- Sequence explicit migration work items, expose unresolved gates and identify unmapped review candidates.
- Model conditional duration scenarios, external gate delays and deadline slack using explicit planning estimates.
- Compare explicit acceleration interventions and their modeled effect on deadline slack and controlling paths.
- Produce deterministic JSON output suitable for review and downstream tooling.

This is a structural inspection utility, **not** a vulnerability scanner or quantum-readiness certification. Optional JSON schema validation does not establish complete semantic conformance. Inventory completeness, actual cryptographic usage, supplier claims and migration feasibility require independent evidence.

## Quick start

Requires Python 3.11 or later. Structural inspection has no third-party Python dependencies; optional offline schema validation uses jsonschema.

```sh
python -m qryptoe_cbom examples/synthetic-cbom.json
python -m qryptoe_cbom examples/synthetic-dependencies.json
python -m pip install -r requirements-validation.txt
python -m qryptoe_cbom --validate examples/synthetic-dependencies.json
python -m qryptoe_cbom --validate examples/synthetic-dependencies.json --plan examples/synthetic-migration-plan.json
python -m qryptoe_cbom --validate examples/synthetic-dependencies.json --plan examples/synthetic-migration-plan.json --forecast examples/synthetic-duration-assumptions.json
python -m qryptoe_cbom --validate examples/synthetic-dependencies.json --plan examples/synthetic-migration-plan.json --forecast examples/synthetic-duration-assumptions.json --interventions examples/synthetic-interventions.json
python -m unittest discover -s tests -v
```

The optional validator uses the unmodified [pinned upstream schemas](schemas/README.md) with local-only reference resolution and format checks supported by the installed checker. For independent interoperability checks, use the official [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli). Reported level values, including the schema-permitted value 6, are not independent NIST security category certifications.

## Reproducibility and release readiness

See [release readiness](docs/release-readiness.md) for the independent CLI fixture comparison, synthetic benchmark and outstanding security review gates. See the [verified CI evidence](docs/evidence/validation-2026-12-14.json) and [draft community contribution](docs/community-proposal.md). See the [paired-fixture evidence](docs/evidence/paired-fixtures-2026-12-14.json), [security review](docs/security-review.md) and [draft v0.1.0 notes](docs/release-notes-v0.1.0.md). The [review candidate](docs/reviewer-handoff-v0.1.0.md) has passed automated checks; independent review and tagged publication remain pending. No production or certified release is claimed.

## Roadmap

See [research roadmap](docs/roadmap.md). Initial examples are synthetic only. No network discovery or customer data collection is implemented.

## Collaboration

See [contribution guidelines](CONTRIBUTING.md) and [security policy](SECURITY.md).

[Qryptoe](https://qryptoe.com/) is independent of OWASP, CycloneDX and NIST; references do not imply endorsement or certification.

Licensed under [Apache License 2.0](LICENSE). See [dependency analysis methodology](docs/dependency-analysis.md) for the exact interpretation and limitations of the report.

See [exposure classification](docs/exposure-classification.md) for supported identifiers, source references and limitations.

See [migration sequencing](docs/migration-sequencing.md) for the separate planning format and precedence semantics.

See [conditional duration forecasting](docs/duration-forecasting.md) for assumptions, limits and calendar semantics.

See [deadline and intervention analysis](docs/intervention-analysis.md) for counterfactual comparison methodology.
