# Dependency analysis

The graph follows the dependency object in the official CycloneDX [1.6](https://github.com/CycloneDX/specification/blob/1.7.2/schema/bom-1.6.schema.json) and [1.7](https://github.com/CycloneDX/specification/blob/1.7.2/schema/bom-1.7.schema.json) schemas (repository release 1.7.2).

For each asset with a reported level of zero or no recorded level, reverse breadth-first traversal of **dependsOn** returns known direct and transitive dependents with minimum hop distance. Cycles terminate and the candidate itself is excluded. **provides** is separately reported; an implementation does not establish runtime use. Unknown endpoints are listed and not traversed. Missing dependency entries are opaque, not proof of an empty graph.

The synthetic example models a service depending on an application, which depends on a library that reports a dependency on an RSA asset. The library also reports that it provides RSA and ML-KEM. This does not prove either is used in production.

Scope: structural inspection of local components (including the metadata component) and services. No schema conformance, external BOM resolution, runtime verification, algorithm inference, risk score, migration estimate or compliance claim. The report is an investigation queue, not an assurance verdict. Independent evidence remains essential, including for positive reported quantum security levels.
