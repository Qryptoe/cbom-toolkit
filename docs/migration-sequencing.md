# Migration sequencing v0.1

Use `python -m qryptoe_cbom --validate examples/synthetic-dependencies.json --plan examples/synthetic-migration-plan.json`.

The separate JSON planning document uses format qryptoe-migration-plan/0.1. Each task has a unique id and title, optional asset_refs (local cryptographic asset bom-refs), prerequisites (explicit task IDs), status (pending by default, or complete), and external_blockers (unresolved descriptive strings). Omitting an external blocker is an assertion by the planner, not proof of approval.

The engine checks input references and detects cycles using topological ordering. Completed tasks must have completed prerequisites and no external blockers. Pending tasks with only completed prerequisites and no blockers are ready now. External blockers propagate along prerequisite edges; blocked tasks never enter conditional waves. Conditional wave numbers represent the longest chain of remaining unblocked precedence steps. Tasks in the same wave may be parallelizable but resource and operational constraints are not modeled. Unmapped review candidates and inventory gaps remain visible.

**Do not confuse a CBOM dependsOn edge with a work-item prerequisite.** Runtime usage, compatibility, certificate trust chains, supplier release dates, change windows, staffing, cutover policy and approvals require separate evidence and planner judgment. A task linked to a cryptographic asset is not proof of remediation. Completion is a user assertion.

No durations, dates, budgets, confidence probabilities or regulatory conclusions are produced. Future scheduling must accept separately documented durations, calendar assumptions, resources and deadline provenance.
