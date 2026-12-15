"""Explicit work-item sequencing, not inferred migration prerequisites."""
from collections import defaultdict
import heapq

def sequence_plan(report, plan):
    if not isinstance(plan, dict) or plan.get("format") != "qryptoe-migration-plan/0.1":
        raise ValueError("Expected qryptoe-migration-plan/0.1 object")
    rows = plan.get("tasks")
    if not isinstance(rows, list):
        raise ValueError("tasks must be an array")
    assets = {a["bom_ref"] for a in report["assets"] if a["bom_ref"] is not None}
    tasks = {}
    def strings(value, field):
        if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
            raise ValueError(f"{field} must be an array of nonempty strings")
        if len(value) != len(set(value)):
            raise ValueError(f"Duplicate value in {field}")
        return sorted(value)
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Task must be an object")
        task_id, title = row.get("id"), row.get("title")
        if not isinstance(task_id, str) or not task_id.strip() or task_id in tasks:
            raise ValueError("Missing or duplicate task id")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("Task title required")
        status = row.get("status", "pending")
        if status not in ("pending", "complete"):
            raise ValueError("Task status must be pending or complete")
        refs = strings(row.get("asset_refs", []), "asset_refs")
        if set(refs) - assets:
            raise ValueError(f"Unknown cryptographic asset reference in {task_id}")
        prerequisites = strings(row.get("prerequisites", []), "prerequisites")
        blockers = strings(row.get("external_blockers", []), "external_blockers")
        if status == "complete" and blockers:
            raise ValueError(f"Complete task has unresolved external blockers: {task_id}")
        tasks[task_id] = {"id": task_id, "title": title, "status": status,
                          "asset_refs": refs, "prerequisites": prerequisites,
                          "external_blockers": blockers}
    successors = defaultdict(list)
    indegree = {}
    for task_id, task in tasks.items():
        deps = task["prerequisites"]
        if set(deps) - tasks.keys():
            raise ValueError(f"Unknown prerequisite for {task_id}")
        if task["status"] == "complete" and any(tasks[p]["status"] != "complete" for p in deps):
            raise ValueError(f"Complete task has incomplete prerequisite: {task_id}")
        indegree[task_id] = len(deps)
        for p in deps:
            successors[p].append(task_id)
    queue = [i for i in tasks if indegree[i] == 0]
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
    blocked = {}
    wave = {}
    ready = []
    for i in order:
        task = tasks[i]
        if task["status"] == "complete":
            wave[i] = 0
            continue
        inherited = sorted(p for p in task["prerequisites"] if p in blocked)
        if task["external_blockers"] or inherited:
            blocked[i] = {"id": i, "external_blockers": task["external_blockers"],
                          "blocked_prerequisites": inherited}
            continue
        wave[i] = 1 + max((wave[p] for p in task["prerequisites"]), default=0)
        if wave[i] == 1:
            ready.append(i)
    groups = defaultdict(list)
    for i, w in wave.items():
        if w:
            groups[w].append(i)
    covered = {ref for t in tasks.values() for ref in t["asset_refs"]}
    uncovered = []
    for candidate in report["dependency_analysis"]["review_candidates"]:
        if candidate["asset_ref"] is None or candidate["asset_ref"] not in covered:
            uncovered.append({"asset_ref": candidate["asset_ref"], "asset_name": candidate["asset_name"],
                              "reason": candidate["exposure_classification"] or candidate["reason"]})
    return {"format": "qryptoe-sequencing-report/0.1", "task_count": len(tasks),
            "tasks": [tasks[i] for i in sorted(tasks)],
            "completed": sorted(i for i in tasks if tasks[i]["status"] == "complete"),
            "ready_now": sorted(ready),
            "conditional_waves": [{"wave": w, "tasks": sorted(groups[w])} for w in sorted(groups)],
            "blocked_tasks": [blocked[i] for i in sorted(blocked)],
            "unmapped_review_candidates": uncovered,
            "inventory_gaps": {"unresolved_refs": report["dependency_analysis"]["unresolved_refs"],
                               "entities_without_dependency_entry": report["dependency_analysis"]["entities_without_dependency_entry"]},
            "limitations": ["Prerequisites, completion and blockers are user assertions, not verified facts.",
                            "Waves indicate precedence only; no durations, staffing or deadlines are inferred.",
                            "A wave is not a requirement that all its tasks execute simultaneously.",
                            "Asset association does not prove that a task resolves exposure.",
                            "No CBOM dependency or provides relationship is automatically converted to a migration prerequisite."]}
