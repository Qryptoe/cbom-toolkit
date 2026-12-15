# Phase 5 — evidence reconciliation and CycloneDX 1.7 export

Phase 5 verified: [recorded CI evidence](evidence/pcde-phase5-2026-12-15.json). All 49 PCDE tests passed in the export workflow, and both schema validators accepted the generated inventory (7 components, 5 crypto assets, 0 graph edges). Separate performance workflow failed due to missing jsonschema; dependency installation corrected in Phase 6. Phase 6 shared coordinator verified; Phase 7 cross-channel cache verified.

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

## Phase 6 — shared coordinator

One inventory, one bounded raw read per eligible file, route by suffix/name. Token and manifest detectors share UTF-8 decoding. Structured object detectors receive raw bytes. Worker count 1–8; bounded batches of 16. The independent three-pass implementation remains available via `--mode independent` for comparison. Phase 7 introduces an opt-in cross-channel cache. Synthetic benchmark compares 60 mixed projects (240 eligible files, 360 independent read attempts) using serial execution and checks CBOM, sidecar evidence and exclusion equivalence. Verified synthetic median 0.129680 s shared vs 0.153982 s independent, with identical outputs and 240 vs 360 read attempts. See [Phase 6 evidence](evidence/pcde-phase6-2026-12-15.json). No real-world speedup claim. Combined input and report limits are intentionally stricter than separate passes. Stable authorized local directories only.

## Phase 7 — cross-channel incremental discovery

Use `--cache ./private-cache/pcde-shared.json` with shared mode. Every file is read and hashed; unchanged observations and deterministic parse gaps are reused only on matching path, content hash, detector/routing/parser source fingerprint, Python and cryptography/OpenSSL versions. Payload checksums detect accidental changes, not malicious forgery. Read failures are not cached. Deleted paths disappear. Cold workloads use bounded parallel miss batches; small changes use serial fallback. Existing private cache directory outside root required; dedicated trusted cache path only, no concurrent writers. Cache can contain sensitive metadata; never upload it. A cache can update before CBOM reconciliation/export succeeds; cached observations are not an approved CBOM. No authentication or runtime verification. All 62 PCDE tests and nine mixed-corpus trials passed; see [Phase 7 evidence](evidence/pcde-phase7-2026-12-15.json). Median cached vs fresh: cold 0.674490 vs 0.622855 s; warm 0.605601 vs 0.654475 s; delta 0.606025 vs 0.626549 s. All outputs matched, all 240 files read per scan, 240/240 warm hits and 237/240 delta hits. Cold cache overhead and modest end-to-end warm gains are important limitations. Reconciliation and validation repeat every time. See [Phase 8 configuration detectors](pcde-configuration.md).

## Phase 8B — measure before optimizing

Use `--profile` to add optional nanosecond wall-clock measurements to the evidence sidecar. Timings are excluded from the CBOM and its canonical digest; discovery metrics remain unchanged. Five stages are measured: discovery (including cache), reconciliation, schema validation, consumer analysis and sidecar assembly. Total excludes final file serialization/writes and CLI startup. No verification steps are bypassed.

Run `python -m tools.profile_pcde_pipeline` in the optional parser environment. Three repetitions of fresh, cold-cache and warm-cache export for each of two synthetic observation densities (18 total trials). All outputs must equal fresh discovery, including evidence and gaps. Schema bundle warmed before timed trials; no real-world speed claim. Benchmark records dominant measured stage and median stage shares to prioritize optimization. Fixed order and limited repetitions are methodological limitations. Configuration detectors remain separate; this is the verified 14-detector unified export, not all 16. Verified in Phase 8B evidence below.

## Phase 9 — evidence-driven optimization

Phase 8B verified: [18-trial evidence](evidence/pcde-phase8b-2026-12-15.json). Dense warm median schema validation 182.312 ms, reconciliation 128.785 ms, discovery 46.273 ms; total 367.567 ms. Sparse fresh discovery dominates, whereas warm and dense schema validation dominates. Stage medians are independent. Do not bypass schema checks.

First optimization: memoize exact token component identity within one reconciliation call. Repeated observations reuse the component reference and avoid repeated component construction/hashing; every distinct observation is still canonicalized, preserved and validated. Certificate and library paths remain unchanged. A reference implementation is selectable with the internal optimize_tokens=False keyword for comparison. No persisted validation cache or weaker schema is introduced. Five alternating pairs per density compare exact complete CBOM and sidecar outputs. Separately profile the unchanged full schema validator with cProfile to locate specific hot functions before considering any validator change. Timings exclude discovery in this paired experiment and cProfile instrumentation distorts runtime. Verified: all ten paired trials returned identical CBOM and sidecar outputs and all 77 PCDE tests passed. See [Phase 9 evidence](evidence/pcde-phase9-2026-12-15.json). Median reconciliation sparse 12.013 to 8.760 ms; dense 181.679 to 111.988 ms. Recursive validator descent/type checking and validator construction dominate the dense profile. Configuration detectors remain separate; main unchanged.

## Phase 10A — alternative validator research gate

Evaluate jsonschema-rs 0.65.0 (https://pypi.org/project/jsonschema-rs/0.65.0/) in an isolated research workflow. No default validator change, no new dependency in normal export, no weakened schema. Compile the identical digest-verified CycloneDX 1.6/1.7 bundle; format checks enabled, offline mode, deny external retrieval. Compare decisions of the existing Python validator, candidate and independently pinned CycloneDX CLI on 12 existing fixtures, one generated sparse CBOM and eight deliberate invalid mutations. Compare seven alternating timing pairs for sparse/dense complete validation; report compilation overhead separately. Any disagreement blocks further consideration until investigated. Candidate audit runs independently of benchmark outcome. Finite cases are not proof of equivalence; further broader differential/format/regex/number boundary testing and independent review are required before changing validation authority. Research only; results pending.
