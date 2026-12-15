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
| Serialized CLI qualification | Pending CI | Exact qualification commit, all checks and workflow outcomes |
| Broader reliability | Open | Multi-platform, malformed inputs, size/depth limits, concurrency/race and interruption tests; bounded resource use |
| Security review | Open | Independent reviewer findings on parsing, filesystem safety, dependency chain, approval integrity and data handling; remediation and retest |
| Standards and interoperability | Open | Independent CBOM interpretation, broader producer fixtures, no unsupported relationships; document validator disagreements |
| Supply chain | Open | Reproducible dependency lock/provenance, updated vulnerability audit and SBOM of toolkit |
| Schedule model validation | Open | Independent precedence/resource/cost oracle, edge cases and real schedule calibration; first-fit limitations |
| Data protection | Open | Explicit authorized scope, private isolated execution, access/retention/deletion process, no production secrets or customer data in public CI |
| Pilot acceptance | Open | Written customer authorization, agreed objectives, evidence handling and exit criteria, reviewer and operational owner approval |

## Controlled pilot proposal (not authorized or started)

Start with an explicitly authorized, non-production, sanitized repository or synthetic replica. No active endpoint probing, application execution, private key collection, or automated remediation. Run locally in an isolated environment with a read-only input copy, capped CPU/memory/time and private output/cache storage. Treat every discovery observation as unverified until the customer owner confirms context. Obtain independently supplied inventory ground truth, documented task and gate estimates, resource calendars and cost assumptions.

Measure discovery precision/recall only against the labeled agreed scope, coverage gaps, time-to-inventory, analyst review time, time-to-first-plan, schedule calculation agreement with an independent oracle, and variance against subsequent reported progress. Record missing ground truth separately. Set acceptance thresholds with the pilot owner before execution; no enterprise speedup or guaranteed deadline recovery claim. Stop on unapproved scope, sensitive output, invalid evidence binding, inconsistent progress or security findings. Preserve original baseline and review decisions. Require independent sign-off before any broader deployment.

## Known limitations

Local digests and planner identity assertions are not authentication or signatures. Resource scheduling is a bounded deterministic first-fit heuristic, not global optimization. Scope and runtime usage remain unverified. Rust validator general-equivalence gate remains blocked; existing Python authority retained. CLI output writes are not crash-atomic; trusted private inputs, no multi-tenant service, concurrent writers or automatic monitoring. Existing CBOM CLI input bounds may prevent larger sidecars from downstream processing. No production readiness, compliance certification or actual customer performance claims.
