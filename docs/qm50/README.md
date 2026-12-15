# Qryptoe Mission 50 (QM50)

Owner-defined engineering target: **at least 50% reduction in total elapsed post-quantum migration duration**, without compromising equivalent scope, security, reliability, regulatory obligations, acceptance tests, or resource budget. No performance guarantee or enterprise field result claimed. Research branch only; no execution authority. Primary PCDE security and pilot gates remain open.

## Measurement contract

Primary KPI: (baseline elapsed days - accelerated elapsed days) / baseline elapsed days, with a positive baseline. Same authorized migration scope, starting state, deadline definition, completion acceptance, resource availability and budget. Record any changed inputs as explicit interventions and account for their preparation, implementation, validation, approval and rollback cost. Distinguish elapsed calendar duration from engineering labor, scanner wall time and remediation action count. Failed/missing schedules are separate outcome classes, not zero-duration baselines. Report per-case ratios, paired distributions and aggregate paired duration totals separately; do not select only successful or favorable workloads. Track new bottlenecks on the controlling path and changes to constraint assumptions. Synthetic benchmarks are not external calibration.

## Workstreams

1. Baseline: freeze Phase 16B 153 scenarios; separate small reference oracle from production heuristic. Measure baseline/optimized paired makespan, feasibility recovery and gaps.
2. Scheduling: bounded exact small-model optimizer and later scalable constraint solver with independent feasible-schedule verification, lower bounds and explicit time limits.
3. Compression: evaluate explicitly eligible shared remediation versus individual changes; include per-application validation and all required prerequisites; reject unproven equivalence.
4. Waiting: model vendor release offsets, alternative approved paths, early parallel preparation, deployment windows and resource tradeoffs.
5. Automation: reusable migration and validation recipes, with qualification and rollback safeguards.
6. Integrated benchmark: 100/1,000/10,000 observations and representative task graphs, calibrated workloads, baseline/accelerated ablations; fixed scope and comparable budget.
7. Field validation: controlled authorized pilots, independently reviewed, record time-to-accepted migration and quality outcomes.

## QM50-01/03 initial prototype

Exact functional base: `b028180fd514a1fd22f650443a6c3c97a524f149`. The existing 16B evidence recorded 81 small-model optimal, 14 feasible suboptimal, seven feasible missed and 51 no schedule within the oracle horizon. The baseline stays unchanged. Add a bounded exact start-time enumerator (up to six pending tasks, 16-day horizon, 50,000 candidate attempts). Retain a valid baseline incumbent and report proof only after exhaustive search or attainment of the precedence/gate lower bound. For larger cases retain the baseline without claiming optimality. Missing inputs and exhausted searches remain indeterminate when no feasible schedule is found. No resource, duration, gate, precedence or budget relaxation. This prototype does not yet optimize portfolio costs or scale to enterprise-sized schedules.

Reproduce: `python -m tools.benchmark_qm50_schedule`. Six regression tests plus a dedicated CI workflow target all 153 original scenarios; actual results pending. No new dependency or change to production resource planner. Next: inspect results, then scalable scheduling and shared-remediation compression. No commitments imposed on external maintainers.

## QM50-01/03 qualification and QM50-04 experiment

[Retained schedule qualification](schedule-qualification-2026-12-15.json): six tests passed; 153/153 oracle matches, 14 improved, seven recovered feasible, 51 infeasible within reference horizon. Paired sum 422 to 397 days (5.924% reduction) across 95 both-feasible scenarios; zero reached 50%. Scheduling alone on this benchmark does not reach the mission objective.

Next experiment explicitly models shared-remediation eligibility (not inferred), individual work for uncovered apps, shared preparation/upgrade, optional per-app adaptation and exactly one unchanged validation task per application. Both alternatives use identical daily capacities and the same bounded scheduling policy, and every returned schedule is checked against the separate feasibility checker. Seven contrasting cases include full/partial coverage, validation bottleneck, vendor delay, adaptation overhead and no coverage. No claims of equivalent security outcomes or monetary cost; those are not validated. No real enterprise data. These are synthetic controlled counterfactuals and not a sampled population. Eight new tests; qualification pending.

Run `python -m tools.benchmark_qm50_compression`. Next: retain the results, build an explicit coverage/acceptance evidence contract and evaluate portfolio optimization with vendor and resource constraints. Investigate antivirus-inspired distributed discovery and content-level intelligence reuse as a separate measured workstream, without conflating analysis reuse with deployment-specific verification.

## QM50-04 qualification and bounded portfolio selection

[Compression qualification](compression-qualification-2026-12-15.json): 14 tests passed, including eight compression tests. Seven cases: three improved, three slower, one unchanged. First synthetic case above target: ten applications, 31 to 13 modeled days (58.06%), same validation tasks and resource capacities, hypothetical equivalent remediation, no monetary cost equivalence established.

Next prototype enumerates subsets of up to six explicit candidate options (64 portfolios). Reject unresolved coverage, overlapping coverage, missing cost or vendor release estimates and costs above a common budget. Retain individual remediation for uncovered apps and unchanged per-app validation. Charge preparation and upgrade time, per-app adaptation time/cost and all stated remediation/validation costs. Option cost includes preparation/upgrade monetary cost as supplied total. Select shortest computed feasible schedule, then lower modeled cost, then fewer options. Missing baseline yields no percent claim. No proven operational equivalence or global optimality. Ten new tests and three synthetic cases; CI pending.

Run python -m tools.benchmark_qm50_portfolio. Next: larger bounded scenarios, evidence/acceptance contract and measured discovery reuse. No production changes or execution authorization.

## QM50 portfolio qualification and endpoint discovery

[Portfolio qualification](portfolio-qualification-2026-12-15.json): 24 tests passed. Single shared upgrade 31 to 13 days; split shared upgrades 31 to 14; retain baseline 31 days. Synthetic assumptions only. [QEDA research](endpoint-discovery.md) references independent SignalScan architecture and starts actual PCDE token content reuse experiments. No real endpoint access or migration savings claimed. Reproduce with python -m tools.benchmark_qm50_discovery_reuse.

QEDA-01 qualified; QEDA-02 adds opt-in serial mixed-file reuse. See [endpoint discovery](endpoint-discovery.md) for evidence, controls and limitations.

## QM50-07 integrated workflow experiment

QEDA-02 dedicated workflow passed 40 tests and all six mixed-file comparisons. [Retained qualification](mixed-file-qualification-2026-12-15.json) includes the general test failure (optional cryptography import in minimal environments); fix uses lazy fixture imports and the existing optional-parser skip pattern, with no dependency added to the core suite. Rerun pending.

Integrated synthetic benchmark compares 16 feature subsets per case across seven deliberately contrasting workloads, keeping discovery, scope review, per-app validation, final approval and cutover in the calendar schedule. Features are hypothetical discovery reuse duration, eligible shared remediation, earlier known-vendor request and bounded schedule search. Same capacity/budget and acceptance criteria; include preparation, adaptation, vendor request/wait and cost inputs. Exact small-model search falls back to the incumbent on these larger graphs; no added scheduling improvement assumed. Choose fastest feasible evaluated subset, retain baseline fallback, report all candidates and paired totals. No claims of operational equivalence or actual enterprise migration reduction. Eight tests and CI run pending.

Run python -m tools.benchmark_qm50_integrated. Next: verify full results, develop scalable scheduling and calibrated workload/approval/rollback acceptance evidence. Existing independent review, security and authorized pilot gates unchanged.

## QM50-07 qualification and scalable scheduling experiment

[Integrated qualification](integrated-qualification-2026-12-15.json): 48 QM50 tests passed; general suite restored. Seven cases, 112 candidates, two exceed 50%; 523 to 407 summed modeled days (22.18%). Discovery and coverage assumptions synthetic; no field result. Original integrated benchmark remains default and reproducible.

Next prototype retains the validated exact/first-fit incumbent and tries at most five deterministic topological priority strategies (critical tail, tight window, longest, earliest release, shortest). Explicit task durations, gates, windows and daily capacity unchanged. Independent candidate checker verifies complete task identity, duration, precedence, windows, resource capacity via load deltas and makespan. Resource-energy lower bound uses total demand-days and cumulative original capacity; only proven impossibility or lower-bound attainment supports a new proof claim. Exhausted priority search remains indeterminate. Same 100-task, 3660-day and work-product bounds as existing optimizer; no large-scale optimality guarantee. Six constructed analytic cases at 15–100 tasks and integrated benchmark comparison with preserved old baseline; eight tests, CI pending. No production planner change. Run python -m tools.benchmark_qm50_scalable.

## QM50-07B qualification and validation preparation research

[Multi-priority qualification](multi-priority-qualification-2026-12-15.json): all 56 tests passed; all six analytic cases attain resource lower bounds (three 37.5% reductions and three recovered feasible schedules). Integrated result unchanged, 523 to 407 summed synthetic days. This identifies a workload bottleneck rather than a scheduling bottleneck.

New experiment decomposes the five-day per-app validation of the validation-dominated case into preparation and mandatory execution in both arms. Explicit synthetic eligible recipe reuse can reduce preparation only; every app still requires remediation, local preparation, independent modeled execution, final approval and cutover. Charge a one-time QA qualification, local binding and costs, unchanged execution cost/duration and the same daily capacity and budget. Unresolved eligibility or budget overruns exclude the alternative. Seven cases include 10/20 apps, partial coverage, execution dominance, overhead and budget/eligibility exclusions. Eight tests, pending CI. Not actual test automation or proven security equivalence; no pass result is reused. Do not aggregate this separately decomposed experiment with prior integrated results. Run python -m tools.benchmark_qm50_validation. Next: implement synthetic recipe execution/evidence contracts, including negative cases and stale-context rejection, then measure actual preparation overhead before calibrating durations.

## QM50-08A qualification and QM50-08B executable synthetic recipes

[Validation preparation qualification](validation-preparation-qualification-2026-12-15.json): all 64 tests passed. Best 20-app modeled case 119 to 60 days (49.58%); ten-app case 69 to 40 (42.03%); partial 69 to 58 (15.94%); four controls retain baseline. No case reaches 50%. These are modeled preparation assumptions, not measured automation.

QM50-08B introduces a bounded in-memory synthetic procedure with four mandatory checks (protocol, key exchange label, peer verification flag, rollback flag). Recipe qualification validates exact checks and expectations. Each application/revision/run context is separately evaluated, missing values remain unknown, any failure or unknown blocks synthetic acceptance. Compare cold per-app recipe qualification versus a reusable immutable local recipe, no reused results. Context/recipe digests bind records; verification recomputes consistency, not authenticity, live execution attestation or replay resistance. Reject duplicate run identity within batch. Only finite allowlisted synthetic values, no arbitrary commands, networking, real endpoints, signatures or production authority. All timings include context validation and evidence generation; verification recomputation outside timed arms. Three 100/1,000/10,000-app cases with passing, failing and missing observations; every arm executes four checks per application. Ten additional tests; CI pending. Run python -m tools.benchmark_qm50_recipe. Next: qualify real controlled protocol checks and independently authored acceptance contracts before calibrating calendar savings. No security/pilot gate closed.

## QM50-08B qualification and QM50-08C real local primitive tests

[Recipe qualification](recipe-qualification-2026-12-15.json): all 74 tests passed. Three 100/1,000/10,000 synthetic observation-check cases, 42.25–42.89% processing-time reduction, exact evidence agreement, 30% failed/missing cases not accepted. These were dictionary evaluations only.

QM50-08C exercises actual ML-KEM-512/768/1024 and ML-DSA-44/65/87 operations using the existing pinned cryptography 51.0.1 wheel. API references: https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/mlkem/ and https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/mldsa/. Fresh ephemeral KEM and signature keys per application per run; KEM secret equality, modified valid-length ciphertext yields different secret (implicit rejection, not authenticated rejection), signature verifies and altered-message/wrong-context controls reject. Two deliberate negative workload types block synthetic acceptance without skipping other checks. No secrets or private key digests exported. Run-bound message and public artifact digests; no signature attestation of evidence, durable replay protection or production security claim. Reuse only prepared procedure, never results. Same-backend roundtrip is not independent implementation interoperability or known-answer/FIPS validation. Four benchmark cases, three trials, 100 per parameter-pair and 1,000 default pair; full outcome agreement with distinct run IDs/random artifacts. Nine new tests, dedicated workflow runs actual benchmark (unsupported backend fails, not pass); optional API tests skip in minimal core environments. CI pending. No TLS negotiation, actual application validation, rollback, deployment or migration duration claim. Run python -m tools.benchmark_qm50_pqc_recipe.

## QM50-08C correction and QM50-08D isolated TLS

[Failure record](primitive-qualification-failure-2026-12-15.json): general tests passed, dedicated workflow failed with six AttributeErrors during 83 tests because cryptography 51.0.1 has no MLKEM512PrivateKey API. Previous six-set execution claim is withdrawn; no primitive benchmark ran. Pinned documentation confirms ML-KEM-768/1024 and ML-DSA-44/65/87 APIs. Resolve requested type only; unsupported ML-KEM-512 is a separate outcome, never substituted or counted as passing. Rerun required. No dependency change.

QM50-08D uses Python SSL MemoryBIO with a private synthetic ECDSA trust root/leaf, bounded handshake steps and bytes, TLS 1.3 requirement, peer hostname/trust verification and request/response delivery. Negative controls: untrusted peer, wrong hostname, TLS 1.2-only server. No network sockets, no remote probing, no customer material. Synthetic private key briefly written in private temporary directory for SSLContext.load_cert_chain, removed after loading (no secure-erasure claim). Cipher suite and TLS version do not establish KEM group; group explicitly not observed; no PQC TLS claim. No actual rollback, production or independent cross-backend assurance. Six new tests total; CI pending. Reproduce python -m tools.benchmark_qm50_tls.
