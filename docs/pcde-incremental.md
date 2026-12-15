# PCDE phase 2 — content-verified incremental discovery

Phase 2 verified on the synthetic corpus; see [recorded evidence](evidence/pcde-phase2-2026-12-14.json). For stable authorized directories only. Store the trusted cache in a private existing directory outside the scan root.

```sh
python -m qryptoe_pcde ./synthetic-input --mode incremental --cache ./private-cache/pcde.json
```

Every eligible file is still read and hashed (SHA-256). A prior per-path finding list is reused only when its content digest matches and the cache's root and rule fingerprint match. The fingerprint incorporates detector source, cache implementation and Python runtime version. Changed files run all detectors; deleted and failed files are removed from the next snapshot. Renames are evaluated again. Atomic replacement prevents partial cache writes; concurrent writers are unsupported.

The cache is not authenticated and must not be supplied by an untrusted party. Shape checks do not prove correctness of stored findings. Cache contents reveal paths, hashes and labels; never publish them. Corrupt/oversize/unusable caches are ignored; output size limits remain. This is a serial incremental experiment, not a combination of cached and parallel modes. The prototype still reads and UTF-8 decodes the entire eligible corpus to verify content.

Tests cover cold/warm scans, equal-size/equal-mtime modifications, deletions/renames/additions, rule invalidation, malformed cache and invalid UTF-8. Benchmark uses three trials of 600 files and six modifications, comparing every observation to a fresh scan and explicit token truth. Expected warm cache hits 600; expected after six modifications 594. Three trials passed. Median full serial 0.533416 s, cold cached 0.539275 s, warm 0.040979 s, 1% changed 0.045909 s; fresh after change 0.535044 s. Warm 600 hits, 1% changed 594 hits. These are synthetic in-process timings. No production or real-world inventory assurance.

## Phase 3: adaptive parallel cache

```sh
python -m qryptoe_pcde ./synthetic-input --mode adaptive --workers 2 --cache ./private-cache/pcde.json
```

Read and hash each eligible file once in the coordinator. Reuse valid cache hits; queue only misses. Up to 64 misses or 8 MiB of raw input per batch (decoded text and results consume additional memory). For batches of at least 32 files, lazily create a bounded process pool when workers > 1; small batches stay serial. No pool starts when all files hit cache. The thresholds are initial engineering assumptions, not optimized or measured crossover points. Cache results are shared across modes. A changed implementation invalidates prior cache fingerprints; no partial cache update on worker failure. Every file still requires reads and hashes; no authenticated cache or real-time filesystem guarantee.

Phase 3 benchmarks compare serial incremental and adaptive mode on cold, unchanged, 1% and 20% changed synthetic inputs with fresh-scan agreement. Six new tests cover pool startup, cache reuse, fallback, worker validation and failure atomicity. Verified: all 12 trials passed; [Phase 3 recorded evidence](evidence/pcde-phase3-2026-12-14.json). Median cold 0.371265 s adaptive vs 0.541963 s serial; warm 0.040566 vs 0.040381; 1% delta 0.045099 vs 0.044573; 20% delta 0.106722 vs 0.140753. The 32-file threshold remains an initial heuristic, not globally optimized. No modification to main or other research branches.
