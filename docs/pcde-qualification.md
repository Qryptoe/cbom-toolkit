# PCDE integrated research candidate — qualification and pilot gates

## Scope and fixed baseline

Functional baseline: `37d14c01bf720272c17de7acef86ad7e4ae6a928`, research/pcde. [Phase 15B evidence](evidence/pcde-phase15b-2026-12-15.json): 179 PCDE-specific tests passed and all five workflows succeeded. This is a source-commit freeze, not a GitHub release or signed tag. Main and the initial CBOM consumer release candidate remain separate. Limit changes to qualification, documentation and necessary defect fixes; any functional change requires a new candidate and rerun.

## Automated serialized CLI qualification

`python -m tools.qualify_pcde_cli --cli /path/to/verified/cyclonedx`

Use pinned CycloneDX CLI v0.33.1 with SHA-256 bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746. Install requirements-validation.txt and requirements-pcde-structured.txt in an isolated environment. CI uses Python 3.12 and the existing binary-only install. Test synthetic token, certificate/SPKI, manifest and configuration evidence; no private key is written. Run export, official validation, readiness, handoff, intervention, recovery, resources, selection, reforecast, early_warning, current_recovery and current_selection through subprocess CLI invocations. Bind each input to the prior serialized artifact. Verify fixed expected arithmetic, retained unresolved scope and no automatic approvals. Negative checks cover stale approval, stale calendar, duplicate JSON members and overwrites; verify input/source integrity and byte-identical repeated selection within one corpus. Temporary artifacts are deleted. This is one small integrated corpus, not proof of all input coverage or platform support.

## Release/pilot gate register

| Gate | Status | Evidence required |
|---|---|---|
| Functional baseline | Passed | Exact commit and Phase 15B CI |
| Serialized CLI qualification | Passed | [18 checks and all five workflows](evidence/pcde-phase16a-2026-12-15.json) |
| Broader reliability | In qualification | Linux static-filesystem and malformed input checks pending CI; multi-platform, concurrency/race, interruption and scale remain open |
| Security review | Open | Independent reviewer findings on parsing, filesystem safety, dependency chain, approval integrity and data handling; remediation and retest |
| Standards and interoperability | Open | Independent CBOM interpretation, broader producer fixtures, no unsupported relationships; document validator disagreements |
| Supply chain | Open | Reproducible dependency lock/provenance, updated vulnerability audit and SBOM of toolkit |
| Schedule model validation | In qualification | [153 scheduling scenarios verified](evidence/pcde-phase16b-2026-12-15.json); 7 feasible schedules missed, 14 suboptimal. [450 cost alternatives verified](evidence/pcde-phase16c-2026-12-15.json); independent review and field calibration open. |
| Data protection | Open | Explicit authorized scope, private isolated execution, access/retention/deletion process, no production secrets or customer data in public CI |
| Pilot acceptance | Open | Written customer authorization, agreed objectives, evidence handling and exit criteria, reviewer and operational owner approval |

## Controlled pilot proposal (not authorized or started)

Start with an explicitly authorized, non-production, sanitized repository or synthetic replica. No active endpoint probing, application execution, private key collection, or automated remediation. Run locally in an isolated environment with a read-only input copy, capped CPU/memory/time and private output/cache storage. Treat every discovery observation as unverified until the customer owner confirms context. Obtain independently supplied inventory ground truth, documented task and gate estimates, resource calendars and cost assumptions.

Measure discovery precision/recall only against the labeled agreed scope, coverage gaps, time-to-inventory, analyst review time, time-to-first-plan, schedule calculation agreement with an independent oracle, and variance against subsequent reported progress. Record missing ground truth separately. Set acceptance thresholds with the pilot owner before execution; no enterprise speedup or guaranteed deadline recovery claim. Stop on unapproved scope, sensitive output, invalid evidence binding, inconsistent progress or security findings. Preserve original baseline and review decisions. Require independent sign-off before any broader deployment.

## Known limitations

Local digests and planner identity assertions are not authentication or signatures. Resource scheduling is a bounded deterministic first-fit heuristic, not global optimization. Scope and runtime usage remain unverified. Rust validator general-equivalence gate remains blocked; existing Python authority retained. CLI output writes are not crash-atomic; trusted private inputs, no multi-tenant service, concurrent writers or automatic monitoring. Existing CBOM CLI input bounds may prevent larger sidecars from downstream processing. No production readiness, compliance certification or actual customer performance claims.

## Phase 16B — separate scheduling oracle

Run `python -m tools.qualify_pcde_schedule`. The qualification-only harness implements repeated relaxation for unlimited-resource precedence arithmetic and exhaustive start-time assignments for small resource-constrained cases. It checks each returned schedule directly against durations, predecessors, gate releases, whole-task windows and daily resource capacity, and compares makespan against the exact minimum within the finite horizon. It checks date/slack arithmetic, missing gate estimates, completed predecessors, zero-duration milestones, and 48 seeded small cases across three scenarios. Explicit counterexamples demonstrate both a feasible schedule missed by first-fit and a feasible but slower first-fit schedule. Such outcomes are expected heuristic limitations, not proof of infeasibility. Verified: 81 optimal, 14 feasible but suboptimal, 7 missed feasible schedules and 51 with no schedule within the finite test horizon. All 95 returned schedules satisfied the reference constraints. See [Phase 16B evidence](evidence/pcde-phase16b-2026-12-15.json). This is separately implemented code by the same project, not an independent reviewer sign-off; larger-case performance, cost validation, real project calibration and pilot authorization remain open.

## Phase 16C — cost selection reference

Run `python -m tools.qualify_pcde_cost`. Exercise initial portfolio selection and current snapshot selection with 25 deterministic cases each. The reference enumerates eligible compatible subsets using bit vectors, checks overlapping estimate targets, computes earliest feasible finishes for the strict serial-chain fixtures by independent start enumeration, and derives all costs, deadline slack, exclusions, ranking and initial Pareto frontier. Unknown costs remain unknown. Both paths include the unchanged baseline. Vary budget, costs, minimum contingency, resource blackouts, restricted windows and excessive demand. Compare every option and check unchanged inputs; no production scheduling results are used as reference answers. Qualification-only. Verified: 50 cases, 450 alternatives, 16 cases with qualifying options and 35 with indeterminate options; all five workflows passed. [Phase 16C evidence](evidence/pcde-phase16c-2026-12-15.json). General resource-constrained optimality remains unproven; the Phase 16B counterexamples are retained as known limitations. No pilot gate is closed by this harness alone.

## Phase 16D — local reliability and security boundaries

Run `python -m tools.qualify_pcde_reliability` in isolated Linux CI. The harness creates only synthetic files, static symlinks and FIFOs within a temporary directory. Verify discovery exclusion/gap handling, parallel and warm-cache semantic equality, corrupt cache rebuild, unrelated payload redaction, source integrity, output/cache path rejection and JSON parser byte/depth/value/nonfinite/duplicate limits. Check stale CBOM binding. Record separately whether downstream JSON input FIFO blocks under an external timeout (REL-001) and whether output mode under umask 022 exposes group/other permission bits (REL-002). Expected findings are not passed security controls. Security gate remains open. Require regular input files, owner-only directory/umask 077 and process isolation pending hardening. Additional source-review concerns: unbounded enumeration of excluded paths prior to report cap, ancestor replacement/hardlink trust, non-crash-atomic output and downstream input/output size compatibility. These are review items, not demonstrated exploitation or fully tested findings. No functional changes; verification pending.

## Phase 16E — security defect remediation candidate

Preserve the original [Phase 16D evidence](evidence/pcde-phase16d-2026-12-15.json) as a historical observation. The research candidate rejects static non-regular JSON inputs and verifies the opened descriptor; all eleven named-output PCDE modules use a shared exclusive file-creation helper requesting POSIX mode 0600 at creation. Existing outputs and final symlinks must not be overwritten. The reliability harness now fails on a blocked FIFO or a non-private readiness output; the serialized CLI qualification additionally checks permissions of each generated export and planning artifact under umask 022. CI verification is required for this changed candidate. This is not a security sandbox: private parent directories, trusted paths, restrictive execution environment and timeouts remain mandatory; stdout redirection, existing external files, ancestor races, hardlinks, Windows ACLs and crash consistency are outside this remediation scope. Independent security review, remaining gates and pilot authorization are still open.
