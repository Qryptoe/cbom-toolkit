# Qryptoe CBOM Toolkit

Early-stage research toolkit for turning CycloneDX cryptography inventories into actionable post-quantum migration questions.

## Initial scope

- Read CycloneDX JSON 1.6 and 1.7 documents locally.
- Inventory cryptographic assets, including nested components.
- Report explicitly recorded quantum security levels and missing evidence without inferring compliance.
- Analyze reported direct and transitive dependencies, distinguish implementation (provides) from dependency (dependsOn), and expose unresolved references and opaque graph entries.
- Produce deterministic JSON output suitable for review and downstream tooling.

This is a structural inspection utility, **not** a complete CycloneDX schema validator, vulnerability scanner, or quantum-readiness certification. Inventory completeness, actual cryptographic usage, supplier claims and migration feasibility require independent evidence.

## Quick start

Requires Python 3.11 or later; no third-party Python dependencies.

```sh
python -m qryptoe_cbom examples/synthetic-cbom.json
python -m qryptoe_cbom examples/synthetic-dependencies.json
python -m unittest discover -s tests -v
```

For full schema validation, use the official [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli) with the matching specification version.

## Roadmap

See [research roadmap](docs/roadmap.md). Initial examples are synthetic only. No network discovery or customer data collection is implemented.

## Collaboration

See [contribution guidelines](CONTRIBUTING.md) and [security policy](SECURITY.md).

[Qryptoe](https://qryptoe.com/) is independent of OWASP, CycloneDX and NIST; references do not imply endorsement or certification.

Licensed under [Apache License 2.0](LICENSE). See [dependency analysis methodology](docs/dependency-analysis.md) for the exact interpretation and limitations of the report.
