"""Separate cost and schedule reference for serial-chain selection fixtures.

Only fixture construction and the two public selection entrypoints use project
code. Reference arithmetic does not consume production schedules or rankings.
"""
from copy import deepcopy
from datetime import date
from itertools import product
import hashlib
import json
from pathlib import Path
import random
import tempfile
from tools.check_pcde_selection import fixture as initial_fixture
from tools.check_pcde_current_selection import fixture as current_fixture
from qryptoe_pcde.selection import select
from qryptoe_pcde.current_selection import select_current

SCENARIOS=("optimistic","baseline","pessimistic")

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=True,
             separators=(",",":"),allow_nan=False).encode("ascii")).hexdigest()

def require(condition,label):
    if not condition:
        raise AssertionError(label)

def chain_completion(chain,durations,gate,model,scenario):
    # For a strict serial chain, earliest feasible end at each stage is exact.
    # Independently inspect every candidate start against whole-task windows
    # and blackout days, without calling the production resource scheduler.
    end=0
    horizon=model["horizon_days"]
    for tid in chain:
        duration=durations[tid][scenario]
        release=max(end,gate[scenario] if tid=="pilot" else 0)
        rule=model["tasks"][tid]
        windows=rule["execution_windows"]
        if windows is None:
            windows=[[0,horizon]]
        candidates=[]
        for start in range(release,horizon):
            finish=start+duration
            if not any(a<=start<b and finish<=b for a,b in windows):
                continue
            if all(all(units<=r["capacity"] and not any(a<=day<b for a,b in r["blackouts"])
                       for day in range(start,finish))
                   for resource,units in rule["demand"].items()
                   for r in [model["resources"][resource]]):
                candidates.append(finish)
        if not candidates:
            return None
        end=min(candidates)
    return end

def evaluate_group(group,options,chain,base_durations,base_gate,model,deadline,buffer):
    durations=deepcopy(base_durations)
    gate=deepcopy(base_gate)
    for oid in group:
        option=options[oid]
        for task,value in option.get("durations",{}).items():
            durations[task]=value
        if "pilot" in option.get("gate_release_offsets",{}):
            gate=option["gate_release_offsets"]["pilot"]["approval"]
    days={s:chain_completion(chain,durations,gate,model,s) for s in SCENARIOS}
    slack=None if None in days.values() else deadline-max(days.values())
    b=model["budget"]
    costs=[b["baseline_remaining_minor"]]+[b["incremental_option_minor"][i] for i in group]
    cost=None if None in costs else sum(costs)
    if cost is not None and cost>b["limit_minor"]:
        reason="over_stated_budget"
    elif cost is None or slack is None:
        reason="indeterminate"
    elif slack<0:
        reason="modeled_deadline_overrun"
    elif slack<buffer:
        reason="minimum_slack_not_met"
    else:
        reason=None
    return {"ids":tuple(group),"cost":cost,"slack":slack,"days":days,"reason":reason}

def subsets(search,options):
    ids=sorted(search["eligible_option_ids"])
    allowed={frozenset(p) for p in search["compatible_pairs"]}
    result=[]
    for bits in product((0,1),repeat=len(ids)):
        group=tuple(i for i,bit in zip(ids,bits) if bit)
        if len(group)>search["max_combination_size"]:
            continue
        if any(frozenset((a,b)) not in allowed for n,a in enumerate(group) for b in group[n+1:]):
            continue
        targets=[]
        for oid in group:
            option=options[oid]
            targets.extend(("duration",t) for t in option.get("durations",{}))
            targets.extend(("gate",t,g) for t,entries in option.get("gate_release_offsets",{}).items() for g in entries)
        if len(targets)==len(set(targets)):
            result.append(group)
    return result

def check_initial(args):
    bom,evidence,approval,proposal,search,model,policy=args
    options={o["id"]:o for o in proposal["options"]["interventions"]}
    assumptions=approval["assumptions"]
    deadline=(date.fromisoformat(assumptions["deadline"])-date.fromisoformat(assumptions["as_of"])).days
    expected=[evaluate_group(g,options,["review","test","pilot"],assumptions["durations"],
                  assumptions["gate_release_offsets"]["pilot"]["approval"],model,deadline,policy["minimum_slack_days"])
              for g in subsets(search,options)]
    expected_map={r["ids"]:r for r in expected}
    actual=select(*args)
    rows=actual["qualified"]+actual["excluded"]
    require(len(rows)==len(expected_map),"initial group count")
    for row in rows:
        r=expected_map[tuple(row["option_ids"])]
        require((row["cost_minor"],row["worst_modeled_slack_days"],row["completion_days"],row.get("exclusion_reason"))==
                (r["cost"],r["slack"],r["days"],r["reason"]),"initial individual outcome")
    ranked=sorted((r for r in expected if r["reason"] is None),
                  key=lambda r:(r["cost"],-r["slack"],len(r["ids"]),r["ids"]))
    require([tuple(r["option_ids"]) for r in actual["qualified"]]==[r["ids"] for r in ranked],"initial ranking")
    frontier=[r for r in ranked if not any(
        q["cost"]<=r["cost"] and q["slack"]>=r["slack"] and
        (q["cost"]<r["cost"] or q["slack"]>r["slack"]) for q in ranked)]
    require([tuple(r["option_ids"]) for r in actual["cost_slack_frontier"]]==[r["ids"] for r in frontier],"frontier")
    unknown=sum(r["reason"]=="indeterminate" for r in expected)
    require(actual["indeterminate_count"]==unknown,"initial unknown count")
    require(actual["selected"]==(actual["qualified"][0] if ranked else None),"initial selection")
    require(actual["status"]==("lowest_cost_found_under_stated_model" if ranked else
            "indeterminate_no_qualified_portfolio_found" if unknown else "no_qualified_portfolio_found"),"initial status")
    return len(expected),bool(ranked),unknown

def check_current(args):
    bom,evidence,approval,snapshot,policy,proposal,model=args
    options={o["id"]:o for o in proposal["options"]["interventions"]}
    deadline=(date.fromisoformat(approval["assumptions"]["deadline"])-date.fromisoformat(snapshot["as_of"])).days
    durations={i:snapshot["tasks"][i]["remaining_duration"] for i in ("test","pilot")}
    gate=snapshot["gates"]["pilot"]["approval"]["remaining_release_offset"]
    expected=[evaluate_group(g,options,["test","pilot"],durations,gate,model,deadline,policy["minimum_slack_days"])
              for g in [(),*((i,) for i in options)]]
    actual=select_current(*args)
    by_id={r["ids"][0] if r["ids"] else None:r for r in expected}
    rows=[actual["baseline"],*actual["options"]]
    require(len(rows)==len(expected),"current group count")
    for row in rows:
        r=by_id[row["option_id"]]
        days={s:v["completion_days"] for s,v in row["scenarios"].items()}
        require((row["cost_minor"],row["worst_slack_days"],days,row["status"])==
                (r["cost"],r["slack"],r["days"],r["reason"] or "within_modeled_constraints_and_policy"),
                "current individual outcome")
    ranked=sorted((r for r in expected if r["reason"] is None),
                  key=lambda r:(r["cost"],-r["slack"],bool(r["ids"]),r["ids"]))
    expected_ids=[r["ids"][0] if r["ids"] else None for r in ranked]
    unknown=sum(r["reason"]=="indeterminate" for r in expected)
    require(actual["qualified_option_ids"]==expected_ids and actual["indeterminate_count"]==unknown,"current rank/unknown")
    require(actual["selected"]==(next(r for r in rows if r["option_id"]==expected_ids[0]) if ranked else None),"current selection")
    require(actual["status"]==("lowest_cost_found_under_stated_model" if ranked else
            "indeterminate_no_qualifying_option_found" if unknown else "no_qualifying_option_found"),"current status")
    return len(expected),bool(ranked),unknown

def vary(model,rng,n):
    # Explicit deterministic scenario variation, including exact budget ties.
    b=model["budget"]
    b["limit_minor"]=rng.choice([100000,120000,122000,130000,150000])
    b["baseline_remaining_minor"]=rng.choice([100000,100000,90000,None])
    for key in b["incremental_option_minor"]:
        b["incremental_option_minor"][key]=rng.choice([0,5000,10000,20000,30000,None])
    if n%3==0:
        model["resources"]["change_team"]["blackouts"]=[[8,10]]
    if n%5==0:
        model["tasks"]["pilot"]["execution_windows"]=[[0,12]]
    if n%7==0:
        model["resources"]["change_team"]["capacity"]=1
        model["tasks"]["pilot"]["demand"]["change_team"]=2

def main():
    rng=random.Random(20261215)
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        roots=[Path(tmp)/"initial",Path(tmp)/"current"]
        for root in roots:root.mkdir()
        init=initial_fixture(roots[0])
        cur=current_fixture(roots[1])
        for label,original,check in (("initial",init,check_initial),("current",cur,check_current)):
            for n in range(25):
                args=list(deepcopy(original))
                if label=="initial":
                    model,policy=args[-2:]
                else:
                    model,policy=args[-1],args[4]
                if n:
                    vary(model,rng,n)
                    policy["minimum_slack_days"]=rng.randrange(5)
                if label=="initial":
                    policy["resource_model_sha256"]=digest(model)
                else:
                    # A fresh warning is bound when changing policy; keep the
                    # independent reference free of production output values.
                    from qryptoe_pcde.early_warning import assess
                    from qryptoe_pcde.current_recovery import recover_current
                    args[5]["warning_sha256"]=digest(assess(*args[:5]))
                    model["recovery_sha256"]=digest(recover_current(*args[:6]))
                before=[digest(x) for x in args]
                count,qualified,unknown=check(args)
                require(before==[digest(x) for x in args],"inputs mutated")
                results.append({"path":label,"case":n,"alternatives_checked":count,
                                "qualified_found":qualified,"indeterminate_count":unknown})
    print(json.dumps({"passed":True,"seed":20261215,"cases":len(results),
        "alternatives_checked":sum(r["alternatives_checked"] for r in results),
        "cases_with_qualification":sum(r["qualified_found"] for r in results),
        "cases_with_indeterminate_options":sum(r["indeterminate_count"]>0 for r in results),
        "results":results,"limitations":"Separate serial-chain reference arithmetic, not an independent human review, general optimality proof or field calibration."},indent=2))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
