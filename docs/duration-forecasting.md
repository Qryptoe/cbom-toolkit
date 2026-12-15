# Conditional duration forecasting v0.1

Run the local example:
```sh
python -m qryptoe_cbom --validate examples/synthetic-dependencies.json --plan examples/synthetic-migration-plan.json --forecast examples/synthetic-duration-assumptions.json
```

The forecast is a separate qryptoe-duration-assumptions/0.1 document. It requires an ISO as_of date, optional deadline and mandatory source if supplied, task durations keyed by pending task id, and optional gate_release_offsets keyed by task id and exact external blocker string. Each estimate contains optimistic, baseline, pessimistic integer elapsed calendar days (ordered, 0 to 36500) and a nonempty basis. Gate offsets are from as_of, not from task start. These are assertions, not observed approvals. Completed tasks are assumed complete at as_of.

Each scenario uses finish-to-start precedence and unlimited parallel resources. Earliest start is the maximum of zero, predecessor finish offsets and all estimated gate releases. Finish is earliest start plus duration; offset zero is as_of, and a one-day task finishes at the next date boundary. Deadline slack is deadline offset minus modeled completion. One deterministic controlling chain is emitted for complete schedules; tied chains are not enumerated. Missing durations, unestimated gates and unscheduled predecessors propagate; incomplete schedules have no project completion date or full deadline slack. Known scheduled work may already exceed a deadline even when the entire schedule is unknown.

The synthetic example has 17 / 34 / 55 day conditional scenarios and an internal 45-day target, hence 28 / 11 / -10 days slack. These are scenario results, not probabilities, business-day calendars, a resource-constrained schedule, or compliance determinations. Review gaps are retained; the modeled scope can be incomplete. Future work includes constrained calendars, resource leveling, empirical estimate calibration, uncertainty distributions and independent interoperability. No actual customer data is used.
