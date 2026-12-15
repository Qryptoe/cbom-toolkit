# Parallel Cryptographic Discovery Engine (PCDE) — research phase 1

Experimental, separate from the frozen CBOM release candidate and CryptoScan branch. This is not a production scanner or a competitor-performance claim.

## Hypothesis

A single inventory and one read per eligible file, with small specialized deterministic detectors and bounded parallel file shards, may reduce duplicated I/O and wall time. Specialization does not itself guarantee acceleration.

Ten detectors each handle one or two explicitly named token types (18 labels total). These are reference observations only, including algorithm, protocol and certificate-name tokens. Actual keys, certificates, library versions, source ASTs, negotiated protocols, runtime usage and cryptographic parameters are not discovered in this phase. No AI or external dependencies.

## Comparison

- Reference: detector-major, each group reads each eligible file separately.
- Serial: read each file once, apply all groups.
- Parallel: bounded process pool, each file assigned to one worker, all groups run within the worker.

The reference is a deliberately simple internal baseline, not CryptoScan or another external product. All modes use identical patterns. No claim that parallel mode is faster than a well-optimized scanner.

```sh
python -m qryptoe_pcde ./authorized-synthetic-directory --mode serial
python -m qryptoe_pcde ./authorized-synthetic-directory --mode parallel --workers 2
python -m unittest discover -s tests -p test_pcde.py -v
python -m tools.benchmark_pcde --files 600 --lines 100 --workers 2 --repeats 3
```

Synthetic truth labels exact token positions; the benchmark compares wall time, read attempts, bytes read, precision and recall on those generated inputs. It includes process and CLI startup, uses repeated warm-cache trials and does not measure real source accuracy, CPU/RSS, adversarial performance or enterprise scalability. [Verified Phase 1 evidence](evidence/pcde-phase1-2026-12-14.json): 600 files, 60,000 lines, 600/600 token observations in every trial; median wall times 0.873498 s reference, 0.644084 s serial and 0.514180 s parallel (1.6988x versus reference; 90% fewer read attempts). Three repetitions, Python 3.12.16, Linux, four logical CPUs, two workers. Initial boundary-test expectation corrected before successful run.

## Safety and scope

Only authorized, stable, trusted local directories. File extension allowlist, directory exclusions, symlink/nonregular file checks, per-file and corpus limits, observation limit. These are guardrails, not a sandbox; filesystem races, memory and output size remain review concerns. Skipped paths are reported, not proof of absence. Findings include paths and positions but not source lines; reports can still be sensitive. No network access or execution of scanned files. Do not scan customer or proprietary assets in public CI.

## Next phases

Measure realistic labeled positives and negatives; refine detector boundaries and contextual interpretation; profile CPU/RSS and compare optimized shared matching with this baseline; incremental cache keyed by content hash and rule fingerprint (implemented in Phase 2, verification pending); semantic evidence reconciliation and a separate schema-validated CBOM export. Keep observations distinct from confirmed dependencies or operational use. Do not merge into the release candidate without review.

## Phase 2: incremental cache

See [incremental scanning](pcde-incremental.md). The cache skips detector evaluation, not content reads. No mtime-only trust or external storage.
