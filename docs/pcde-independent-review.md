# PCDE independent security and engineering review — Phase 16H

Status: **awaiting independent reviewer**. This is a maintainer-prepared handoff, not a completed audit, external endorsement or release/pilot approval.

## Frozen review target

- Source commit: [b93c3eb81f8ddd0b0e1e355450bb6b58b03f413f](https://github.com/Qryptoe/cbom-toolkit/tree/b93c3eb81f8ddd0b0e1e355450bb6b58b03f413f)
- Branch: research/pcde (main remains separate).
- [Verified retained-lock run](https://github.com/Qryptoe/cbom-toolkit/actions/runs/49598222436/job/152733965231).
- [Phase 16H CI evidence](evidence/pcde-phase16h-2026-12-15.json).
- [Review register](evidence/pcde-phase16h-review-register.json).
- Historical findings and original failures: [Phase 16D](evidence/pcde-phase16d-2026-12-15.json); verified corrections: [Phase 16F](evidence/pcde-phase16f-2026-12-15.json).
- [Initial acquisition evidence](evidence/pcde-phase16g-2026-12-15.json), [wheel manifest](evidence/pcde-phase16g-wheels-2026-12-15.json), [package audit SBOM](evidence/pcde-phase16g-sbom-2026-12-15.cdx.json).

The target is a local research engine for synthetic or explicitly authorized sanitized inventory. Discovery observes token references, parsed public objects, declarations and configuration references; it does not establish runtime usage or complete cryptographic inventory. Planning is conditional on explicit assumptions and local assertions, not authenticated decisions. The original CBOM consumer release candidate is a separate review target.

## Reproduction environment

Linux x86-64 with glibc 2.39 and CPython 3.12.16; use a disposable isolated environment with private directories and no customer data, credentials, production endpoints or privileged execution. Apply external CPU/memory/time/disk limits; keep acquisition network access distinct from offline processing. Start with a read-only copy of the target and exclusive private output/cache storage. Obtain the CycloneDX v0.33.1 Linux binary independently and verify the expected SHA-256 recorded in the target CI workflow (hash matching does not authenticate publisher provenance).

```sh
git clone https://github.com/Qryptoe/cbom-toolkit.git
cd cbom-toolkit
git checkout --detach b93c3eb81f8ddd0b0e1e355450bb6b58b03f413f
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip --isolated install --index-url https://pypi.org/simple --only-binary=:all: --require-hashes -r requirements-pcde-pilot-linux-py312.lock
python -m pip check
python -m unittest discover -s tests -p 'test_pcde*.py' -v
python -m tools.qualify_pcde_schedule
python -m tools.qualify_pcde_cost
python -m tools.qualify_pcde_reliability
# Set CLI to the independently verified binary's absolute path.
python -m tools.qualify_pcde_cli --cli "$CLI"
python -m tools.qualify_pcde_supply_chain --cli "$CLI"
```

The last command acquires and verifies retained wheels, performs an offline replay and a fresh advisory query using separate audit tooling. The rest are local synthetic experiments. Save independent command transcripts, environment identity and exit results privately. Do not modify the reviewed source or refresh hashes to bypass errors. A changing advisory service may produce a different result; record it rather than overriding it.

## Internal evidence baseline

| Control | Observed |
|---|---|
| PCDE regression | 186 tests passed, including locked replay |
| Local reliability | 34 controls passed, including locked replay |
| Private named outputs | 13 checked under umask 022 |
| REL-001 / REL-002 | Rejected FIFO / mode 0600 in tested scope |
| Schedule reference | 153 scenarios; 95 feasible returned schedules, 7 missed feasible and 14 suboptimal (historical Phase 16B) |
| Cost reference | 50 cases / 450 alternatives (historical Phase 16C) |
| Retained package lock | 21 exact wheel identities matched; offline install passed |
| Advisory audit | No known vulnerabilities reported in 21-package scope at audit time |
| CI | All five workflows passed |

## Threat boundaries and review work

### SR-01 — Filesystem scope and concurrent mutation

Status: open. Source review; trusted stable root assumption, final-component protections only.

Reviewer acceptance: Demonstrate confinement for the supported execution boundary or enforce a read-only isolated snapshot and private single-writer output; reject ambiguous or changing scope. Explicitly exclude unsupported platforms and threat models.

Inspect: `qryptoe_pcde/engine.py`, `qryptoe_cbom/input.py`, `qryptoe_pcde/private_io.py`.

### SR-02 — Interrupted output and artifact lifecycle

Status: open. Source review; named outputs written directly; export pair is not crash-atomic.

Reviewer acceptance: Interrupted/failed run cannot be accepted as a completed generation. Verify no overwrite, private permissions, cleanup or quarantine, and all-or-nothing consumer acceptance of a bound output set.

Inspect: `qryptoe_pcde/private_io.py`, `qryptoe_pcde/export.py`.

### SR-03 — Enumeration and resource exhaustion

Status: open. Source review; excluded entries accumulate before later report limits; JSON structural checks occur after parse.

Reviewer acceptance: Bound visited entries, retained gaps, actual bytes, workers, output size and parser/graph workload; demonstrate deterministic rejection under synthetic over-limit cases and explicit CPU/memory/time caps.

Inspect: `qryptoe_pcde/engine.py`, `qryptoe_pcde/shared.py`, `qryptoe_cbom/input.py`.

### SR-04 — Evidence integrity and approval authenticity

Status: open. Documented local digest and identity assertions are not authentication.

Reviewer acceptance: Verify digest binding and stale/replay rejection; require external authenticated authorization, scope, identity and immutable evidence records for any pilot. No local assertion treated as an authenticated approval.

Inspect: `qryptoe_pcde/readiness.py`, `qryptoe_pcde/handoff.py`, `qryptoe_pcde/shared_cache.py`.

### SR-05 — Dependency provenance and platform scope

Status: open. Retained wheel hash replay passed; publisher identity and native/runtime trust not independently established.

Reviewer acceptance: Independent review of wheel origin, upstream attestations where available, pinned tools/schema and CI trust; inventory interpreter/OS/native dependencies, audit scope and exceptions. Record dated decision.

Inspect: `requirements-pcde-pilot-linux-py312.lock`, `tools/qualify_pcde_supply_chain.py`, `.github/workflows/pcde-export.yml`.

### SR-06 — Confidentiality and tenant isolation

Status: open. Linux mode 0600 verified for named outputs; private directory, trusted cache and local execution assumptions remain.

Reviewer acceptance: Demonstrate synthetic data minimization, private artifact/cache retention, diagnostic review and deletion process. No shared mutable cache, customer data in public CI, or multi-tenant deployment.

Inspect: `qryptoe_pcde/private_io.py`, `qryptoe_pcde/cache.py`, `SECURITY.md`.

### SR-07 — Model correctness and interoperability

Status: open. Internal scheduling and cost oracles passed within modeled limits; independent ground truth and producer interoperability remain open.

Reviewer acceptance: Independent fixtures validate evidence relationships, unknown handling, constraints, costs, date arithmetic and documented non-optimal/missed schedules. No inferred operational use or deadline guarantee.

Inspect: `docs/pcde-qualification.md`, `qryptoe_pcde/resources.py`, `qryptoe_pcde/selection.py`.

These are maintainer review questions, not independently confirmed vulnerabilities or assigned severities. Report sensitive technical details through the private route described in SECURITY.md, not public issues or logs. Use only isolated synthetic cases and do not test customer infrastructure.

## Reviewer deliverables and decision

1. Confirm independence, conflicts, exact source commit, environment and scope.
2. For each register ID, record tests performed, evidence hashes, observed outcome, severity and disposition. Explicitly distinguish not tested, passed, failed and outside scope.
3. Record remediation commit and retest results for every defect. Re-review changes to functional code. Unresolved blocking defects prohibit approval; any residual risk requires explicit owner acceptance and an operational control.
4. Independently assess provenance and SBOM coverage; distinguish wheel integrity from authentic origin and full platform inventory.
5. Return a written signed or otherwise authenticated decision through an agreed private channel. The maintainer must independently verify identity and authorization.

Reviewer response fields: reviewer identity/affiliation; independence and conflicts; reviewed commit; review date and method; test environment; evidence references; per-ID disposition; findings and severity; remediation and retest; residual risks and exclusions; decision (changes required / unable to conclude / acceptable for specifically scoped non-production pilot); decision scope and authenticated sign-off.

**No external review has been performed or accepted.** Even an acceptable review does not authorize a pilot without customer scope approval, data protection controls, operational owner acceptance and separate release decisions.

## Subsequent target

See the [consolidated Phase 16I-G review handoff](pcde-independent-review-phase16ig.md) for the newer frozen target. This document remains the historical Phase 16H scope.
