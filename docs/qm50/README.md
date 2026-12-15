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
