"""Deterministic, conditional calendar-day scheduling of explicit work items."""
from datetime import date, timedelta
from collections import defaultdict
import heapq

SCENARIOS = ("optimistic", "baseline", "pessimistic")

def _date(value, field):
    if not isinstance(value, str):
        raise ValueError(f"{field} requires YYYY-MM-DD")
    try:
        result = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field} requires YYYY-MM-DD") from exc
    if result.isoformat() != value:
        raise ValueError(f"{field} requires YYYY-MM-DD")
    return result

def _estimate(row, field):
    if not isinstance(row, dict) or set(row) != {*SCENARIOS, "basis"}:
        raise ValueError(f"{field} requires three scenarios and basis")
    numbers = [row[s] for s in SCENARIOS]
    if any(type(n) is not int or not 0 <= n <= 36500 for n in numbers) or numbers != sorted(numbers):
        raise ValueError(f"{field} requires ordered nonnegative integer calendar days (max 36500)")
    if not isinstance(row["basis"], str) or not row["basis"].strip():
        raise ValueError(f"{field} requires a documented basis")
    return row

def forecast_plan(sequence, assumptions):
    if not isinstance(assumptions, dict) or assumptions.get("format") != "qryptoe-duration-assumptions/0.1":
        raise ValueError("Expected qryptoe-duration-assumptions/0.1")
    start = _date(assumptions.get("as_of"), "as_of")
    deadline = None
    deadline_source = assumptions.get("deadline_source")
    if assumptions.get("deadline") is not None:
        deadline = _date(assumptions["deadline"], "deadline")
        if not isinstance(deadline_source, str) or not deadline_source.strip():
            raise ValueError("deadline requires deadline_source")
    elif deadline_source is not None:
        raise ValueError("deadline_source requires deadline")
    tasks = {t["id"]: t for t in sequence["tasks"]}
    pending = {i for i, t in tasks.items() if t["status"] == "pending"}
    raw = assumptions.get("durations", {})
    gates = assumptions.get("gate_release_offsets", {})
    if not isinstance(raw, dict) or not isinstance(gates, dict):
        raise ValueError("durations and gate_release_offsets must be objects")
    if (set(raw) | set(gates)) - pending:
        raise ValueError("Estimates must reference pending tasks")
    durations = {i: _estimate(v, f"duration {i}") for i,v in raw.items()}
    releases = {}
    for i, entries in gates.items():
        if not isinstance(entries, dict) or set(entries) - set(tasks[i]["external_blockers"]):
            raise ValueError(f"Unknown external blocker for {i}")
        releases[i] = {g: _estimate(v, f"gate {i}/{g}") for g,v in entries.items()}
    successors = defaultdict(list)
    indegree = {}
    for i,t in tasks.items():
        indegree[i] = len(t["prerequisites"])
        for p in t["prerequisites"]:
            successors[p].append(i)
    queue = [i for i,n in indegree.items() if n == 0]
    heapq.heapify(queue)
    order = []
    while queue:
        i = heapq.heappop(queue)
        order.append(i)
        for child in successors[i]:
            indegree[child] -= 1
            if indegree[child] == 0:
                heapq.heappush(queue, child)
    if len(order) != len(tasks):
        raise ValueError("Cycle in explicit migration prerequisites")
    available = (deadline - start).days if deadline is not None else None
    coverage = {"pending_tasks": len(pending), "duration_estimates": len(durations),
                "unmapped_review_candidates": sequence["unmapped_review_candidates"],
                "inventory_gaps": sequence["inventory_gaps"]}
    def iso(offset):
        try:
            return (start + timedelta(days=offset)).isoformat()
        except OverflowError as exc:
            raise ValueError("Forecast date outside supported range") from exc
    scenarios = {}
    for s in SCENARIOS:
        finish, chains, scheduled, unscheduled = {}, {}, [], []
        for i in order:
            t = tasks[i]
            if i not in pending:
                finish[i] = 0
                chains[i] = []
                continue
            missing = []
            if i not in durations:
                missing.append("duration_not_estimated")
            missing_gates = sorted(set(t["external_blockers"]) - releases.get(i, {}).keys())
            if missing_gates:
                missing.append("gate_release_not_estimated")
            missing_preds = sorted(p for p in t["prerequisites"] if p not in finish)
            if missing_preds:
                missing.append("unscheduled_prerequisite")
            if missing:
                unscheduled.append({"id": i, "reasons": missing, "missing_gates": missing_gates,
                                    "unscheduled_prerequisites": missing_preds})
                continue
            options = [(0, [], "as_of")]
            options += [(finish[p], chains[p], "task:" + p) for p in t["prerequisites"]]
            options += [(est[s], [{"gate_for": i, "blocker": g}], "gate:" + g)
                        for g,est in releases.get(i, {}).items()]
            # Choose one deterministic controlling chain when ties exist.
            offset, chain, control = max(options, key=lambda x: (x[0], len(x[1]), x[2]))
            end = offset + durations[i][s]
            finish[i] = end
            chains[i] = chain + [{"task": i}]
            scheduled.append({"id": i, "start_offset_days": offset, "finish_offset_days": end,
                              "start_date": iso(offset), "finish_date": iso(end),
                              "duration_days": durations[i][s], "controlling_predecessor": control})
        # Known finishes form a lower bound for this modeled plan, not the missing work.
        known = max(finish.values(), default=0)
        full = bool(tasks) and not unscheduled
        controlling = max((i for i in pending if i in finish), key=lambda i: (finish[i], len(chains[i]), i), default=None)
        slack = available - known if available is not None and full else None
        if available is None:
            deadline_status = "not_supplied"
        elif full:
            deadline_status = "within_modeled_deadline" if slack >= 0 else "exceeds_modeled_deadline"
        elif known > available and scheduled:
            deadline_status = "known_work_exceeds_deadline"
        else:
            deadline_status = "indeterminate"
        scenarios[s] = {"status": "conditional_complete_schedule" if full else "incomplete_schedule",
                        "scheduled_tasks": scheduled, "unscheduled_tasks": unscheduled,
                        "known_work_lower_bound_days": known,
                        "completion_days": known if full else None,
                        "completion_date": iso(known) if full else None,
                        "one_controlling_chain": chains[controlling] if full and controlling else None,
                        "deadline_slack_days": slack, "deadline_status": deadline_status}
    return {"format": "qryptoe-duration-report/0.1", "as_of": start.isoformat(),
            "deadline": deadline.isoformat() if deadline is not None else None,
            "deadline_source": deadline_source, "calendar": "elapsed_calendar_days",
            "coverage": coverage, "assumptions": {"durations": durations, "gate_release_offsets": releases},
            "scenarios": scenarios,
            "limitations": ["Conditional scenario arithmetic, not statistical prediction or readiness certification.",
                            "Unlimited parallel resources, finish-to-start precedence, no holidays or change windows.",
                            "Gate release offsets are estimated from as_of; blockers remain unverified.",
                            "Only explicit plan scope is modeled; missing inventory and unmapped work may change completion.",
                            "Deadline is supplied by planner; no regulatory applicability is inferred.",
                            "Completed tasks are assumed complete at as_of; one controlling chain is shown, not all tied paths."]}
