"""Cost-ranked selection of found, conditionally feasible migration portfolios."""
import argparse
import json
import sys
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from .resources import evaluate_resources, integer
from .handoff import nonempty
from .readiness import digest

def select(bom,evidence,approval,proposal,search,model,policy):
    report=evaluate_resources(bom,evidence,approval,proposal,search,model)
    fields={"format","resource_model_sha256","requested_by","basis","minimum_slack_days"}
    if not isinstance(policy,dict) or set(policy)!=fields or policy["format"]!="qryptoe-pcde-selection-policy/0.1" or policy["resource_model_sha256"]!=report["resource_model_sha256"]:
        raise ValueError("Invalid or stale selection policy")
    if not nonempty(policy["requested_by"]) or not nonempty(policy["basis"]):
        raise ValueError("Explicit selection requester and basis required")
    buffer=policy["minimum_slack_days"]
    if not integer(buffer,0,model["horizon_days"]):
        raise ValueError("Invalid minimum slack")
    qualified=[]
    excluded=[]
    for row in [report["baseline"],*report["portfolios"]]:
        slack=[v["deadline_slack_days"] for v in row["scenarios"].values()]
        worst=min(slack) if all(x is not None for x in slack) else None
        item={"option_ids":row["option_ids"],"cost_minor":row["cost_minor"],
              "worst_modeled_slack_days":worst,
              "completion_days":{s:v["completion_days"] for s,v in row["scenarios"].items()},
              "resource_status":row["status"],"authorization":row["authorization"]}
        if row["status"]=="within_modeled_constraints" and worst is not None and worst>=buffer:
            qualified.append(item)
        else:
            reason=("minimum_slack_not_met" if row["status"]=="within_modeled_constraints" else row["status"])
            excluded.append({**item,"exclusion_reason":reason})
    qualified.sort(key=lambda x:(x["cost_minor"],-x["worst_modeled_slack_days"],len(x["option_ids"]),x["option_ids"]))
    excluded.sort(key=lambda x:x["option_ids"])
    # Pareto frontier: lower cost and greater worst-scenario slack, with equal points retained.
    frontier=[x for x in qualified if not any(
        y["cost_minor"]<=x["cost_minor"] and y["worst_modeled_slack_days"]>=x["worst_modeled_slack_days"] and
        (y["cost_minor"]<x["cost_minor"] or y["worst_modeled_slack_days"]>x["worst_modeled_slack_days"])
        for y in qualified)]
    unknown=sum(x["resource_status"]=="indeterminate" for x in excluded)
    return {"format":"qryptoe-pcde-portfolio-selection/0.1",
            "approval_sha256":report["approval_sha256"],"search_sha256":report["search_sha256"],
            "resource_model_sha256":report["resource_model_sha256"],"policy_sha256":digest(policy),
            "scope_status":report["scope_status"],"unresolved_review_ids":report["unresolved_review_ids"],
            "deferred_review_ids":report["deferred_review_ids"],"out_of_scope_review_ids":report["out_of_scope_review_ids"],
            "currency":report["currency"],"budget_limit_minor":report["budget_limit_minor"],
            "minimum_slack_days":buffer,"evaluated_count":len(qualified)+len(excluded),
            "qualified_count":len(qualified),"indeterminate_count":unknown,
            "status":"lowest_cost_found_under_stated_model" if qualified else "indeterminate_no_qualified_portfolio_found" if unknown else "no_qualified_portfolio_found",
            "selected":qualified[0] if qualified else None,
            "qualified":qualified,"cost_slack_frontier":frontier,"excluded":excluded,
            "ranking":"cost ascending; worst scenario slack descending; fewer options; stable option ids",
            "limitations":["Selection is limited to schedules found by the existing bounded first-fit heuristic.",
                           "No global optimum or infeasibility proof; unknown or unsearched alternatives may be cheaper.",
                           "Baseline without interventions participates; no unnecessary intervention is required.",
                           "Worst slack is minimum across all three modeled scenarios, not a probability.",
                           "Costs, availability and compatibility are local assertions; no authorization or security certification.",
                           "The original plan and approval are unchanged; unresolved scope may alter results."]}

def main():
    p=argparse.ArgumentParser(description="Rank found resource-feasible migration alternatives by stated cost")
    for name in ("bom","evidence","approval","proposal","search","model","policy"):
        p.add_argument(name,type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.proposal,a.search,a.model,a.policy)
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in paths}:
            raise ValueError("Output must be distinct")
        result=select(*(read_document(x) for x in paths))
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Selection error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"status":result["status"],"qualified_count":result["qualified_count"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
