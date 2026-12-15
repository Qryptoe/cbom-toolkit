# PCDE phase 2 — content-verified incremental discovery

Experimental implementation, verification pending. For stable authorized directories only. Store the trusted cache in a private existing directory outside the scan root.

```sh
python -m qryptoe_pcde ./synthetic-input --mode incremental --cache ./private-cache/pcde.json
```

Every eligible file is still read and hashed (SHA-256). A prior per-path finding list is reused only when its content digest matches and the cache's root and rule fingerprint match. The fingerprint incorporates detector source, cache implementation and Python runtime version. Changed files run all detectors; deleted and failed files are removed from the next snapshot. Renames are evaluated again. Atomic replacement prevents partial cache writes; concurrent writers are unsupported.

The cache is not authenticated and must not be supplied by an untrusted party. Shape checks do not prove correctness of stored findings. Cache contents reveal paths, hashes and labels; never publish them. Corrupt/oversize/unusable caches are ignored; output size limits remain. This is a serial incremental experiment, not a combination of cached and parallel modes. The prototype still reads and UTF-8 decodes the entire eligible corpus to verify content.

Tests cover cold/warm scans, equal-size/equal-mtime modifications, deletions/renames/additions, rule invalidation, malformed cache and invalid UTF-8. Benchmark uses three trials of 600 files and six modifications, comparing every observation to a fresh scan and explicit token truth. Expected warm cache hits 600; expected after six modifications 594. No claim of measured speedup until CI evidence is recorded. No production or real-world inventory assurance.
