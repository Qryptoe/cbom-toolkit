"""Counterfactual schedule comparisons over explicit intervention assumptions."""
from copy import deepcopy
from .forecast import SCENARIOS, forecast_plan, _estimate

def compare_interventions(sequence, assumptions, options):
    if not isinstance(options, dict) or options.get("format") != "qryptoe-interventions/0.1":
        raise ValueError("Expected qryptoe-interventions/0.1")
    proposals = options.get("interventions")
    if not isinstance(proposals, list) or not proposals or len(proposals) > 100:
        raise ValueError("Provide 1 to 100 interventions")
    original = forecast_plan(sequence, assumptions)
    seen = set()
    output = []
    for p in proposals:
        if not isinstance(p, dict) or set(p) - {"id", "title", "durations", "gate_release_offsets"}:
            raise ValueError("Invalid intervention fields")
        key, title = p.get("id"), p.get("title")
        if not isinstance(key, str) or not key.strip() or key in seen:
            raise ValueError("Missing or duplicate intervention id")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("Intervention title required")
        seen.add(key)
        revised = deepcopy(assumptions)
        changes = []
        def replace(target, replacements, label):
            if not isinstance(replacements, dict):
                raise ValueError(f"{label} must be an object")
            for k, value in sorted(replacements.items()):
                if k not in target:
                    raise ValueError(f"Intervention requires existing estimate: {label}/{k}")
                estimate = _estimate(value, f"{label}/{k}")
                prior = target[k]
                if any(estimate[s] > prior[s] for s in SCENARIOS):
                    raise ValueError("Acceleration estimates cannot increase durations or gate offsets")
                if any(estimate[s] < prior[s] for s in SCENARIOS):
                    changes.append({"target": f"{label}/{k}", "before": deepcopy(prior), "after": deepcopy(estimate)})
                target[k] = deepcopy(estimate)
        replace(revised.get("durations", {}), p.get("durations", {}), "duration")
        gates = p.get("gate_release_offsets", {})
        if not isinstance(gates, dict):
            raise ValueError("gate_release_offsets must be an object")
        for task, replacements in sorted(gates.items()):
            if task not in revised.get("gate_release_offsets", {}):
                raise ValueError("Intervention requires existing gate estimate")
            replace(revised["gate_release_offsets"][task], replacements, f"gate/{task}")
        if not changes:
            raise ValueError("Intervention must reduce at least one estimate")
        counterfactual = forecast_plan(sequence, revised)
        comparisons = {}
        for scenario in SCENARIOS:
            before, after = original["scenarios"][scenario], counterfactual["scenarios"][scenario]
            b, a = before["completion_days"], after["completion_days"]
            savings = b - a if b is not None and a is not None else None
            comparisons[scenario] = {
                "original_completion_days": b, "revised_completion_days": a,
                "days_saved": savings,
                "original_completion_date": before["completion_date"],
                "revised_completion_date": after["completion_date"],
                "original_deadline_slack_days": before["deadline_slack_days"],
                "revised_deadline_slack_days": after["deadline_slack_days"],
                "original_deadline_status": before["deadline_status"],
                "revised_deadline_status": after["deadline_status"],
                "original_controlling_chain": before["one_controlling_chain"],
                "revised_controlling_chain": after["one_controlling_chain"],
                "controlling_chain_changed": (
                    before["one_controlling_chain"] != after["one_controlling_chain"]
                    if savings is not None else None),
            }
        output.append({"id": key, "title": title, "changes": changes, "scenarios": comparisons})
    def rank(item):
        saved = item["scenarios"]["baseline"]["days_saved"]
        return (saved is None, -(saved or 0), item["id"])
    output.sort(key=rank)
    return {
        "format": "qryptoe-intervention-report/0.1",
        "ranking": "baseline_days_saved_descending_then_id; unknown_last",
        "interventions": output,
        "coverage": original["coverage"],
        "deadline": original["deadline"], "deadline_source": original["deadline_source"],
        "limitations": [
            "Counterfactual reductions are planner assumptions, not promised savings.",
            "Each intervention is evaluated independently against the same original schedule.",
            "Combined changes must be explicitly modeled; individual savings are not additive.",
            "Rank measures baseline schedule savings only, not cost, security, feasibility or return on investment.",
            "Unknown completion remains unknown; no project-level savings are inferred from partial schedules.",
            "No gate is approved and no prerequisite is removed by changing an estimated release offset.",
            *original["limitations"],
        ],
    }
