# Deadline and intervention analysis v0.1

Run:
```sh
python -m qryptoe_cbom --validate examples/synthetic-dependencies.json --plan examples/synthetic-migration-plan.json --forecast examples/synthetic-duration-assumptions.json --interventions examples/synthetic-interventions.json
```

Provide a qryptoe-interventions/0.1 JSON document with 1–100 independently evaluated interventions. Each requires a unique id and title plus replacements for existing duration or gate-release estimates, using the same ordered three-scenario and documented-basis format as the forecast. At least one value must decrease; no estimate may increase. Task scope, prerequisites, deadline and start date remain fixed. Missing estimates cannot be filled through this acceleration comparison.

Every option is recomputed against the original schedule. Report modeled project days saved, dates, deadline slack and one controlling chain before and after. Rank by baseline days saved descending, then id; unknowns last. This is not an optimization or cost ranking. Multiple reductions in one option must be specified together. Individual savings cannot be added to estimate a combined result. Missing completion estimates remain unknown.

Synthetic baseline: 34 days. Faster testing: 34 days; earlier approval: 29 days; combined: 24 days. Pessimistic original: 55 days versus a 45-day target. Earlier approval: 45 days; combined: 40 days (subject to the explicit synthetic assumptions). No actual approval, additional staffing, empirical cost or customer result is asserted.

The underlying forecast assumes unlimited parallel resources and elapsed calendar days. The tool does not recommend bypassing approval, compatibility testing or security controls. It does not determine whether a proposed acceleration is achievable, affordable, safe or compliant. Verify all proposed interventions before execution.
