# Phase 5 — evidence reconciliation and CycloneDX 1.7 export

Research implementation; verification pending. Three independent discovery passes run on the same authorized, stable local directory. This is not yet a single-read pipeline across all channels and the adaptive cache is not used by the export command.

```sh
python -m pip install -r requirements-pcde-structured.txt -r requirements-validation.txt
python -m qryptoe_pcde.export ./synthetic-input --output ./private-output/bom.json --evidence-output ./private-output/evidence.json
```

Output paths must be distinct, outside the input root, and not already exist. Existing outputs are not overwritten. Filesystem races and crash consistency of two output files are not solved. The evidence sidecar contains sensitive paths, identifiers and observations; use private storage. Its digest binds canonical JSON content, not file bytes or authenticated provenance.

## Mapping policy

- Textual algorithm/protocol references are explicitly labeled candidates, grouped by exact detector and label; no inferred family, OID, parameter or security category. X.509 text references remain in the sidecar, not certificate objects.
- Certificates are grouped by full DER SHA-256, kept as a custom property (not the schema's signature-excluding fingerprint field). Certificate validity and OIDs are preserved; trust is not assessed.
- SPKI public keys are grouped by SHA-256 of canonical encoded SPKI; certificate-to-key links use CycloneDX 1.7 relatedCryptographicAssets publicKey relationships, not dependency graph edges. Conflicting metadata for identical object identifiers fails closed. The key sidecar includes both certificate-derived and standalone evidence.
- Each library declaration/lock occurrence stays distinct. A reported exact version is not an installed version; no package resolution, provenance or operational use inferred.
- Every component has source occurrences and an evidence-status property. Full channel observations, source pointers, exclusions and non-exported token evidence remain in a separate sidecar. Inventory composition explicitly incomplete; no fabricated dependency graph or empty graph entries.

Local pinned schema validation and the existing consumer run before output. The independent pinned CycloneDX CLI is exercised in CI with generated synthetic certificates/public keys, tokens and manifests. No real keys, customer inputs or proprietary data uploaded. No claim of enterprise coverage or confirmed runtime usage. The current consumer will correctly leave textual algorithm references unclassified.

Next: verify end-to-end results; test richer mixed evidence and improve workload dispatch across discovery channels. Release candidate remains frozen.
