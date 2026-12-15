"""Re-screen explicitly proposed current recovery options against fresh resource constraints."""
import argparse
import json
import sys
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from qryptoe_cbom.forecast import SCENARIOS, _date
from .current_recovery import recover_current
from .handoff import nonempty
from .readiness import digest
from .reforecast import reforecast
from .resources import constraints, schedule

def select_current(bom,evidence,approval,snapshot,policy,proposal,model,previous=None):
    recovery=recover_current(bom,evidence,approval,snapshot,policy,proposal,previous=previous)
    current=reforecast(bom,evidence,approval,snapshot)
    fields={"format","recovery_sha256","as_of","requested_by","basis","horizon_days","resources","tasks","budget"}
    if not isinstance(model,dict) or set(model)!=fields or model["format"]!="qryptoe-pcde-current-resource-model/0.1":
        raise ValueError("Invalid current resource model")
    if model["recovery_sha256"]!=digest(recovery) or model["as_of"]!=current["as_of"]:
        raise ValueError("Current resource model is stale or misaligned")
    if not nonempty(model["requested_by"]) or not nonempty(model["basis"]):
        raise ValueError("Explicit resource requester and basis required")
    sequence=current["remaining_sequence"]
    base=current["remaining_assumptions"]
    options=proposal["options"]["interventions"]
    ids=[o["id"] for o in options]
    horizon,capacity,rules,money=constraints(model,sequence,ids,len(ids)+1)
    now=_date(current["as_of"],"as_of")
    deadline=_date(current["current_deadline"],"deadline")
    original=_date(current["original_deadline"],"original deadline") if current["original_deadline"] else None
    buffer=policy["minimum_slack_days"]
    rows=[]
    # Each explicit proposal is a complete alternative; no automatic combinations.
    for option in [None,*options]:
        assumptions=deepcopy(base)
        if option is not None:
            assumptions["durations"].update(deepcopy(option.get("durations",{})))
            for task,gates in option.get("gate_release_offsets",{}).items():
                assumptions["gate_release_offsets"].setdefault(task,{}).update(deepcopy(gates))
        forecasts={}
        for scenario in SCENARIOS:
            row=schedule(sequence,assumptions,scenario,capacity,rules,horizon)
            days=row["completion_days"]
            date=None if days is None else now+timedelta(days=days)
            row["completion_date"]=None if date is None else date.isoformat()
            row["current_deadline_slack_days"]=None if date is None else (deadline-date).days
            row["original_deadline_slack_days"]=None if date is None or original is None else (original-date).days
            prior=current["comparisons"][scenario]["current_completion_date"]
            row["days_recovered_vs_unconstrained_current"]=None if date is None or prior is None else (_date(prior,"prior completion")-date).days
            forecasts[scenario]=row
        costs=[money["baseline_remaining_minor"]]
        if option is not None:
            costs.append(money["incremental_option_minor"][option["id"]])
        cost=None if any(v is None for v in costs) else sum(costs)
        slacks=[x["current_deadline_slack_days"] for x in forecasts.values()]
        worst=None if any(x is None for x in slacks) else min(slacks)
        if cost is not None and cost>money["limit_minor"]:
            status="over_stated_budget"
        elif cost is None or worst is None:
            status="indeterminate"
        elif worst<0:
            status="modeled_deadline_overrun"
        elif worst<buffer:
            status="minimum_slack_not_met"
        else:
            status="within_modeled_constraints_and_policy"
        rows.append({"option_id":None if option is None else option["id"],
                     "status":status,"cost_minor":cost,"worst_slack_days":worst,
                     "scenarios":forecasts,"authorization":"current_local_assertion" if option is None else "hypothetical_not_approved"})
    baseline=rows[0]
    for row in rows:
        for scenario in SCENARIOS:
            prior=baseline["scenarios"][scenario]["completion_days"]
            after=row["scenarios"][scenario]["completion_days"]
            row["scenarios"][scenario]["days_recovered_vs_resource_screened_current"]=None if prior is None or after is None else prior-after
    qualified=sorted((r for r in rows if r["status"]=="within_modeled_constraints_and_policy"),
                     key=lambda r:(r["cost_minor"],-r["worst_slack_days"],r["option_id"] is not None,r["option_id"] or ""))
    unknown=sum(r["status"]=="indeterminate" for r in rows)
    return {"format":"qryptoe-pcde-current-selection/0.1","approval_sha256":recovery["approval_sha256"],
            "snapshot_sha256":recovery["snapshot_sha256"],"warning_sha256":recovery["warning_sha256"],
            "proposal_sha256":recovery["proposal_sha256"],"recovery_sha256":digest(recovery),"model_sha256":digest(model),
            "as_of":current["as_of"],"current_deadline":current["current_deadline"],"original_deadline":current["original_deadline"],
            "minimum_slack_days":buffer,"currency":money["currency"],"budget_limit_minor":money["limit_minor"],
            "scope_status":current["scope_status"],"unresolved_review_ids":current["unresolved_review_ids"],
            "deferred_review_ids":current["deferred_review_ids"],"out_of_scope_review_ids":current["out_of_scope_review_ids"],
            "warning_severity":recovery["warning_severity"],"warning_codes":recovery["warning_codes"],
            "status":"lowest_cost_found_under_stated_model" if qualified else "indeterminate_no_qualifying_option_found" if unknown else "no_qualifying_option_found",
            "selected":qualified[0] if qualified else None,"qualified_option_ids":[r["option_id"] for r in qualified],
            "indeterminate_count":unknown,"baseline":baseline,"options":rows[1:],
            "limitations":["Remaining resource demand and cost assertions are relative to current snapshot; no old calendars reused.",
                           "Deterministic nonpreemptive first-fit scheduling; no global optimum or infeasibility proof.",
                           "Demand fixed across alternatives and scenarios; in-progress work modeled as remaining work from as_of.",
                           "Each explicit alternative is screened independently; incremental costs must include its full combined changes.",
                           "Unknown cost or schedule remains indeterminate. No authorization or automatic execution.",
                           "Original and current deadline slack preserved; incomplete scope may change outcomes."]}

def main():
    p=argparse.ArgumentParser(description="Screen and cost-rank current recovery alternatives")
    for name in ("bom","evidence","approval","snapshot","policy","proposal","model"):
        p.add_argument(name,type=Path)
    p.add_argument("--previous",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.snapshot,a.policy,a.proposal,a.model)
        inputs=paths+((a.previous,) if a.previous is not None else ())
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in inputs}:
            raise ValueError("Output must be distinct")
        result=select_current(*(read_document(x) for x in paths),previous=read_document(a.previous) if a.previous else None)
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError,OverflowError) as exc:
        print("Current selection error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"status":result["status"],"qualified_option_ids":result["qualified_option_ids"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
