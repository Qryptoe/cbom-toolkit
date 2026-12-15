# PCDE independent review — consolidated Phase 16I-G target

**Status: awaiting independent reviewer.** Maintainer internal evidence, not an independent audit or approval.

Frozen source: [a64ad8517060a0961267cbd7a3f43770e7a56370](https://github.com/Qryptoe/cbom-toolkit/tree/a64ad8517060a0961267cbd7a3f43770e7a56370). Preserve the [historical Phase 16H handoff](https://github.com/Qryptoe/cbom-toolkit/blob/9e4a64905bc80202782da0667d6c023c73b3a0d0/docs/pcde-independent-review.md) and its separate target. This superseding handoff is documentation only; source revisions after the frozen commit must be separately reviewed and retested.

- [Consolidated qualification evidence](evidence/pcde-phase16ig-2026-12-15.json)
- [Updated review register](evidence/pcde-phase16ig-review-register.json)
- [Integrated verification](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49613680868/job/152789610778)
- [Aggregate controller verification](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49613680769/job/152789609892)
- [Blocked storage workflow](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49613680783/job/152789610042)
- [Prior evidence and limitations](pcde-qualification.md)

## Verified internal scope

218 PCDE regression tests twice, including nine generation completion tests; 34 reliability controls and seven process runtime controls twice; exact 21-wheel retained lock and offline replay; point-in-time advisory result no known vulnerabilities reported. Aggregate controller readback and task rejection passed, not CPU throttling or memory exhaustion. Six of seven workflows succeeded; isolated storage failed before mount because uid_map creation was denied. The completion manifest is opt-in, not a signature or inventory-completeness claim. The legacy CLI does not require the manifest. No customer data, production service, or active probing was qualified.

## Reproduction

Use Linux x86-64 CPython 3.12.16 with the retained wheel lock, private disposable directories and authorized synthetic source only. Acquire wheels and official CLI separately, verify pinned hashes, keep workload network access disabled in the approved isolated environment. Do not modify host security settings to make a test pass.

```sh
git clone https://github.com/Qryptoe/cbom-toolkit.git
cd cbom-toolkit
git checkout --detach a64ad8517060a0961267cbd7a3f43770e7a56370
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip --isolated install --index-url https://pypi.org/simple --only-binary=:all: --require-hashes -r requirements-pcde-pilot-linux-py312.lock
python -m pip check
python -m unittest discover -s tests -p 'test_pcde*.py' -v
python -m tools.qualify_pcde_cli --cli "$CLI"
python -m tools.qualify_pcde_reliability
python -m tools.qualify_pcde_schedule
python -m tools.qualify_pcde_cost
python -m tools.qualify_pcde_runtime
python -m tools.qualify_pcde_supply_chain --cli "$CLI"
```

Set CLI to independently obtained verified CycloneDX v0.33.1 Linux binary (SHA-256 in workflow). Supply chain qualification needs network access for separate acquisition/advisory tooling. In a specifically authorized disposable environment with an existing delegated systemd user manager and supported namespace creation, separately run `python -m tools.qualify_pcde_cgroup` and `python -m tools.qualify_pcde_storage`. A blocked test must remain blocked, not bypassed; combined execution has not been implemented or verified. Review the bounded storage probe before running it. No privileged fallback.

## Review domains and required disposition

### SR-01 — Filesystem scope and concurrent mutation

Bounded traversal and final-component checks verified; stable trusted source assumption, ancestor races, hardlinks and write confinement not qualified.

Remaining: Enforce read-only authorized snapshot and isolated private writable area; verify scope and detect concurrent mutation.

Reviewer acceptance: Demonstrate confinement for the supported execution boundary or enforce a read-only isolated snapshot and private single-writer output; reject ambiguous or changing scope. Explicitly exclude unsupported platforms and threat models.

### SR-02 — Interrupted output and artifact lifecycle

Bounded staging and opt-in completion manifest verified; SIGKILL before first pair completion or before manifest rejected, fresh retry succeeds. Legacy CLI bypasses protocol.

Remaining: Require completion verifier for supervised pilot use; qualify ENOSPC, interruption during staging and power-loss/retention controls; review manifest authenticity separately.

Reviewer acceptance: Interrupted/failed run cannot be accepted as a completed generation. Verify no overwrite, private permissions, cleanup or quarantine, and all-or-nothing consumer acceptance of a bound output set.

### SR-03 — Enumeration and resource exhaustion

Visited-entry, path/depth, observation, input/output and cache limits verified in test scope. Seven process controls and cgroup controller readback/task rejection verified. Storage namespace creation denied before probe.

Remaining: Use authorized disposable environment with namespace delegation; qualify storage byte/inode enforcement and combined envelope, CPU throttling and memory exhaustion; assess parser/graph complexity, aggregate storage and workload sizing.

Reviewer acceptance: Bound visited entries, retained gaps, actual bytes, workers, output size and parser/graph workload; demonstrate deterministic rejection under synthetic over-limit cases and explicit CPU/memory/time caps.

### SR-04 — Evidence integrity and approval authenticity

Local canonical content digest, bound review and completion marker tests passed; not authenticated approval, source provenance or replay prevention.

Remaining: External identity and authorization, immutable evidence retention, authenticated signed decisions, replay and stale-scope checks.

Reviewer acceptance: Verify digest binding and stale/replay rejection; require external authenticated authorization, scope, identity and immutable evidence records for any pilot. No local assertion treated as an authenticated approval.

### SR-05 — Dependency provenance and platform scope

Retained 21-wheel lock replay and point-in-time package advisory audit passed at frozen target; no independent publisher or platform provenance assessment.

Remaining: Review signed provenance where available; OS/interpreter/native and audit-tool inventory; CI trust.

Reviewer acceptance: Independent review of wheel origin, upstream attestations where available, pinned tools/schema and CI trust; inventory interpreter/OS/native dependencies, audit scope and exceptions. Record dated decision.

### SR-06 — Confidentiality and tenant isolation

Private files and directories, bounded local artifacts and logs; no tenant or network isolation, retention/deletion process or customer data processing approval.

Remaining: Enforce private isolated storage and access, controlled retention, no public customer data; review logs and deletion evidence.

Reviewer acceptance: Demonstrate synthetic data minimization, private artifact/cache retention, diagnostic review and deletion process. No shared mutable cache, customer data in public CI, or multi-tenant deployment.

### SR-07 — Model correctness and interoperability

Internal historical schedule/cost qualification and current regression passed. The separately maintained interoperability draft is not joint implementation validation.

Remaining: Independent model oracle, uncertainty and empirical calibration, producer-neutral fixture validation.

Reviewer acceptance: Independent fixtures validate evidence relationships, unknown handling, constraints, costs, date arithmetic and documented non-optimal/missed schedules. No inferred operational use or deadline guarantee.

## Release gate

Require reviewer identity/affiliation, independence/conflicts, exact commit, environment, methods, evidence hashes, per-ID disposition and severity, remediation/retest, residual risks, explicit exclusions, and authenticated written decision through a private agreed channel. All seven review items remain open. No reviewer is appointed, no final customer scope or approval is recorded. Do not proceed with enterprise pilot data until independent review, explicit customer scope, controlled environment and operational authorization are established. Review questions are not confirmed vulnerabilities. No secrets, customer data or exploit details in public CI/issues.
