"""Bounded nonpreemptive resource schedule and incremental budget screening."""
import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from qryptoe_cbom.forecast import forecast_plan, SCENARIOS, _date
from .handoff import handoff, nonempty
from .recovery import recovery
from .readiness import digest

def integer(value,low,high):
    return type(value) is int and low<=value<=high

def intervals(value,horizon):
    if not isinstance(value,list) or len(value)>32:
        raise ValueError("At most 32 explicit intervals")
    result=[]
    for row in value:
        if not isinstance(row,list) or len(row)!=2 or not all(integer(x,0,horizon) for x in row) or row[0]>=row[1]:
            raise ValueError("Invalid half-open day interval")
        result.append(tuple(row))
    result.sort()
    if any(a[1]>b[0] for a,b in zip(result,result[1:])):
        raise ValueError("Overlapping intervals")
    return result

def constraints(model,sequence,selected,portfolio_count):
    horizon=model["horizon_days"]
    if not integer(horizon,1,3660):
        raise ValueError("Horizon must be 1 to 3660 calendar days")
    resources=model["resources"]
    if not isinstance(resources,dict) or not 1<=len(resources)<=8:
        raise ValueError("Provide 1 to 8 resources")
    capacity={}
    for name,resource in resources.items():
        if not nonempty(name) or not isinstance(resource,dict) or set(resource)!={"capacity","blackouts"} or not integer(resource["capacity"],1,1000):
            raise ValueError("Invalid resource")
        days=[resource["capacity"]]*horizon
        for start,end in intervals(resource["blackouts"],horizon):
            days[start:end]=[0]*(end-start)
        capacity[name]=days
    pending={t["id"] for t in sequence["tasks"] if t["status"]=="pending"}
    if len(pending)>100 or len(pending)*horizon*len(resources)*portfolio_count*3>20000000:
        raise ValueError("Resource search exceeds bounded work limit")
    raw=model["tasks"]
    if not isinstance(raw,dict) or set(raw)!=pending:
        raise ValueError("Explicit requirements for every pending task required")
    rules={}
    for tid,row in raw.items():
        if not isinstance(row,dict) or set(row)!={"demand","execution_windows"} or not isinstance(row["demand"],dict):
            raise ValueError("Invalid task resource requirements")
        demand=row["demand"]
        if set(demand)-set(resources) or any(not integer(x,1,1000) for x in demand.values()):
            raise ValueError("Invalid task demand")
        windows=row["execution_windows"]
        rules[tid]=(demand,[(0,horizon)] if windows is None else intervals(windows,horizon))
    money=model["budget"]
    if not isinstance(money,dict) or set(money)!={"currency","limit_minor","baseline_remaining_minor","incremental_option_minor"}:
        raise ValueError("Invalid budget structure")
    currency=money["currency"]
    if not isinstance(currency,str) or len(currency)!=3 or not currency.isascii() or not currency.isalpha() or currency!=currency.upper():
        raise ValueError("Specify a three-letter currency code")
    if not integer(money["limit_minor"],0,10**15):
        raise ValueError("Explicit budget limit required")
    base=money["baseline_remaining_minor"]
    extra=money["incremental_option_minor"]
    if base is not None and not integer(base,0,10**15):
        raise ValueError("Invalid baseline cost")
    if not isinstance(extra,dict) or set(extra)!=set(selected) or any(x is not None and not integer(x,0,10**15) for x in extra.values()):
        raise ValueError("Explicit option costs or null required")
    return horizon,capacity,rules,money

def schedule(sequence,assumptions,scenario,capacity,rules,horizon):
    # Full ordinary forecast validates all durations, gates and prerequisites.
    ordinary=forecast_plan(sequence,assumptions)["scenarios"][scenario]
    if ordinary["completion_days"] is None:
        return {"status":"missing_schedule_estimates","completion_days":None,"tasks":[]}
    available={k:v.copy() for k,v in capacity.items()}
    tasks={t["id"]:t for t in sequence["tasks"]}
    finish={t["id"]:0 for t in tasks.values() if t["status"]=="complete"}
    result=[]
    for entry in ordinary["scheduled_tasks"]:
        tid=entry["id"]
        task=tasks[tid]
        duration=entry["duration_days"]
        release=max([0]+[finish[x] for x in task["prerequisites"]]+
                    [x[scenario] for x in assumptions.get("gate_release_offsets",{}).get(tid,{}).values()])
        demand,windows=rules[tid]
        chosen=None
        for a,b in windows:
            start=max(a,release)
            if duration==0:
                if start<b:
                    chosen=start
                    break
                continue
            run=0
            for day in range(start,b):
                if all(available[name][day]>=units for name,units in demand.items()):
                    run+=1
                    if run==duration:
                        chosen=day-duration+1
                        break
                else:
                    run=0
            if chosen is not None:
                break
        if chosen is None:
            return {"status":"no_slot_found_by_bounded_heuristic","completion_days":None,"tasks":result,"unscheduled_task":tid}
        end=chosen+duration
        for name,units in demand.items():
            for day in range(chosen,end):
                available[name][day]-=units
        finish[tid]=end
        result.append({"id":tid,"start_offset_days":chosen,"finish_offset_days":end,"duration_days":duration,
                       "precedence_and_gate_release_days":release,"resource_or_window_wait_days":chosen-release,
                       "demand":demand})
    return {"status":"complete_conditional_schedule","completion_days":max(finish.values(),default=0),"tasks":result}

def evaluate_resources(bom,evidence,approval,proposal,search,model):
    result=recovery(bom,evidence,approval,proposal,search)
    approved=handoff(bom,evidence,approval)
    fields={"format","search_sha256","requested_by","basis","horizon_days","resources","tasks","budget"}
    if not isinstance(model,dict) or set(model)!=fields or model["format"]!="qryptoe-pcde-resource-model/0.1" or model["search_sha256"]!=result["search_sha256"]:
        raise ValueError("Invalid or stale resource model")
    if not nonempty(model["requested_by"]) or not nonempty(model["basis"]):
        raise ValueError("Resource assumptions require requester and basis")
    seq=approved["sequence"]
    horizon,capacity,rules,money=constraints(model,seq,search["eligible_option_ids"],len(result["portfolios"])+1)
    options={p["id"]:p for p in proposal["options"]["interventions"]}
    original=approval["assumptions"]
    deadline=(_date(original["deadline"],"deadline")-_date(original["as_of"],"as_of")).days
    rows=[]
    groups=[[]]+[p["option_ids"] for p in result["portfolios"]]
    for ids in groups:
        revised=deepcopy(original)
        for oid in ids:
            opt=options[oid]
            revised.setdefault("durations",{}).update(deepcopy(opt.get("durations",{})))
            for task,gates in opt.get("gate_release_offsets",{}).items():
                revised.setdefault("gate_release_offsets",{}).setdefault(task,{}).update(deepcopy(gates))
        forecasts={}
        for scenario in SCENARIOS:
            row=schedule(seq,revised,scenario,capacity,rules,horizon)
            days=row["completion_days"]
            row["deadline_slack_days"]=None if days is None else deadline-days
            forecasts[scenario]=row
        costs=[money["baseline_remaining_minor"]]+[money["incremental_option_minor"][oid] for oid in ids]
        total=None if any(x is None for x in costs) else sum(costs)
        budget_status="unknown" if total is None else "within_budget" if total<=money["limit_minor"] else "over_budget"
        slack=[f["deadline_slack_days"] for f in forecasts.values()]
        if budget_status=="over_budget":
            status="over_stated_budget"
        elif any(x is None for x in slack) or budget_status=="unknown":
            status="indeterminate"
        elif min(slack)<0:
            status="modeled_deadline_overrun"
        else:
            status="within_modeled_constraints"
        rows.append({"option_ids":ids,"status":status,"cost_minor":total,"budget_status":budget_status,
                     "scenarios":forecasts,"authorization":"hypothetical_not_approved" if ids else "baseline_local_assertion"})
    return {"format":"qryptoe-pcde-resource-report/0.1","search_sha256":result["search_sha256"],
            "resource_model_sha256":digest(model),"approval_sha256":result["approval_sha256"],
            "scope_status":result["scope_status"],"unresolved_review_ids":result["unresolved_review_ids"],
            "deferred_review_ids":result["deferred_review_ids"],"out_of_scope_review_ids":result["out_of_scope_review_ids"],
            "currency":money["currency"],"budget_limit_minor":money["limit_minor"],
            "baseline":rows[0],"portfolios":rows[1:],
            "within_modeled_constraints_count":sum(r["status"]=="within_modeled_constraints" for r in rows[1:]),
            "limitations":["Deterministic topological first-fit scheduling, not an optimal solver or infeasibility proof.",
                           "Nonpreemptive elapsed calendar days, fixed task demand across scenarios and proposals.",
                           "Blackouts and whole-task execution windows are supplied assertions; no external availability verified.",
                           "Explicit nonnegative incremental option costs are assumed additive, not inferred or optimized.",
                           "Unknown costs and missing durations stay indeterminate; no budget or security approval.",
                           "Scope remains limited to explicit modeled tasks and declared compatibility."]}

def main():
    p=argparse.ArgumentParser(description="Screen deadline recovery under explicit resource and budget constraints")
    for name in ("bom","evidence","approval","proposal","search","model"):
        p.add_argument(name,type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.proposal,a.search,a.model)
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in paths}:
            raise ValueError("Output must be distinct")
        result=evaluate_resources(*(read_document(x) for x in paths))
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Resource error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"within_modeled_constraints_count":result["within_modeled_constraints_count"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
