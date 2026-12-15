"""Independent finite-domain reference calculations for small scheduling cases.

The oracle never uses the production scheduler's task order, finish times or
resource reservation logic. It enumerates start-time assignments and checks
each complete assignment against the original inputs. Not a production solver.
"""
import itertools
import json
import random
from datetime import date, timedelta
from qryptoe_cbom.forecast import forecast_plan
from qryptoe_pcde.resources import schedule

SCENARIOS=("optimistic","baseline","pessimistic")

def require(condition,label):
    if not condition:
        raise AssertionError(label)

def estimate(a,b,c):
    return {"optimistic":a,"baseline":b,"pessimistic":c,"basis":"Synthetic oracle fixture"}

def task(tid,preds=(),gate=False,status="pending"):
    return {"id":tid,"status":status,"prerequisites":list(preds),
            "external_blockers":["vendor"] if gate else []}

def sequence(tasks):
    return {"tasks":tasks,"unmapped_review_candidates":[],"inventory_gaps":{}}

def assumptions(durations,gates=None):
    return {"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15",
            "deadline":"2026-12-23","deadline_source":"Synthetic target",
            "durations":durations,"gate_release_offsets":gates or {}}

def quantities(seq,assum,scenario):
    pending={t["id"]:t for t in seq["tasks"] if t["status"]=="pending"}
    d={i:assum["durations"][i][scenario] for i in pending}
    rel={i:max([0]+[assum["gate_release_offsets"][i][g][scenario] for g in t["external_blockers"]])
         for i,t in pending.items()}
    return pending,d,rel

def unconstrained_reference(seq,assum,scenario):
    pending,d,rel=quantities(seq,assum,scenario)
    # Repeated relaxation of finish-to-start inequalities, independent of topological order.
    finish={t["id"]:0 for t in seq["tasks"]}
    for _ in range(len(finish)+1):
        next_finish=dict(finish)
        for i,t in pending.items():
            next_finish[i]=d[i]+max([rel[i]]+[finish[p] for p in t["prerequisites"]])
        if next_finish==finish:
            return max(finish.values(),default=0)
        finish=next_finish
    raise AssertionError("Fixture must be acyclic")

def feasible(starts,seq,assum,scenario,capacity,rules,horizon):
    pending,d,rel=quantities(seq,assum,scenario)
    if set(starts)!=set(pending):
        return False
    ends={t["id"]:0 for t in seq["tasks"] if t["status"]=="complete"}
    ends.update({i:starts[i]+d[i] for i in starts})
    for i,t in pending.items():
        start,end=starts[i],ends[i]
        if not (0<=start<horizon and end<=horizon and start>=rel[i]):
            return False
        if any(ends[p]>start for p in t["prerequisites"]):
            return False
        demand,windows=rules[i]
        if not any(a<=start<b and end<=b for a,b in windows):
            return False
    for name,days in capacity.items():
        for day,cap in enumerate(days):
            load=sum(rules[i][0].get(name,0) for i in pending if starts[i]<=day<ends[i])
            if load>cap:
                return False
    return True

def exact_reference(seq,assum,scenario,capacity,rules,horizon):
    pending,d,rel=quantities(seq,assum,scenario)
    ids=sorted(pending)
    require(len(ids)<=4 and horizon<=10,"oracle bound")
    domains=[]
    for i in ids:
        demand,windows=rules[i]
        domains.append([s for s in range(rel[i],horizon)
                        if s+d[i]<=horizon and any(a<=s<b and s+d[i]<=b for a,b in windows)])
    best=None
    for vector in itertools.product(*domains):
        candidate=max((s+d[i] for i,s in zip(ids,vector)),default=0)
        if best is not None and candidate>=best:
            continue
        starts=dict(zip(ids,vector))
        if feasible(starts,seq,assum,scenario,capacity,rules,horizon):
            best=candidate
    return best

def check_case(label,seq,assum,capacity,rules,horizon):
    forecast=forecast_plan(seq,assum)
    rows=[]
    for scenario in SCENARIOS:
        ordinary=forecast["scenarios"][scenario]
        lower=unconstrained_reference(seq,assum,scenario)
        require(ordinary["completion_days"]==lower,label+" precedence arithmetic")
        expected_date=(date(2026,12,15)+timedelta(days=lower)).isoformat()
        require(ordinary["completion_date"]==expected_date and ordinary["deadline_slack_days"]==8-lower,
                label+" date/slack arithmetic")
        exact=exact_reference(seq,assum,scenario,capacity,rules,horizon)
        result=schedule(seq,assum,scenario,capacity,rules,horizon)
        observed=result["completion_days"]
        if observed is not None:
            starts={r["id"]:r["start_offset_days"] for r in result["tasks"]}
            require(feasible(starts,seq,assum,scenario,capacity,rules,horizon),label+" invalid heuristic schedule")
            _,d,_=quantities(seq,assum,scenario)
            require(observed==max((starts[i]+d[i] for i in starts),default=0),label+" incorrect makespan")
            require(exact is not None and lower<=exact<=observed,label+" invalid oracle bounds")
            classification="optimal_in_small_model" if exact==observed else "feasible_but_suboptimal"
        else:
            require(result["status"]=="no_slot_found_by_bounded_heuristic",label+" incorrect unknown status")
            classification="heuristic_missed_feasible_schedule" if exact is not None else "no_schedule_in_oracle_horizon"
        rows.append({"case":label,"scenario":scenario,"precedence_days":lower,"oracle_days":exact,
                     "heuristic_days":observed,"classification":classification})
    return rows

def main(case_checker=check_case):
    horizon=8
    cap={"staff":[1]*horizon}
    # Lexical first-fit chooses flexible a before b, blocking b's narrow window.
    seq=sequence([task("a"),task("b")])
    a=assumptions({"a":estimate(3,3,3),"b":estimate(2,2,2)})
    rules={"a":({"staff":1},[(0,horizon)]),"b":({"staff":1},[(0,2)])}
    rows=case_checker("narrow_window",seq,a,cap,rules,horizon)
    require(all(r["oracle_days"]==5 and r["heuristic_days"] is None for r in rows),"known missed schedule")
    # Prioritizing b enables c to overlap a, reducing makespan from eight to five.
    seq=sequence([task("a"),task("b"),task("c",["b"])])
    a=assumptions({"a":estimate(3,3,3),"b":estimate(2,2,2),"c":estimate(3,3,3)})
    cap2={"staff":[1]*horizon,"other":[1]*horizon}
    rules={"a":({"staff":1},[(0,horizon)]),"b":({"staff":1},[(0,horizon)]),
           "c":({"other":1},[(0,horizon)])}
    suboptimal=case_checker("resource_order",seq,a,cap2,rules,horizon)
    require(all(r["oracle_days"]==5 and r["heuristic_days"]==8 for r in suboptimal),"known suboptimal schedule")
    rows+=suboptimal
    # Explicit gate, zero-duration milestone, completed predecessor, blackout.
    seq=sequence([task("done",status="complete"),task("milestone",["done"],True),task("work",["milestone"])])
    a=assumptions({"milestone":estimate(0,0,0),"work":estimate(1,2,3)},
                  {"milestone":{"vendor":estimate(1,2,3)}})
    cap3={"staff":[1,1,0,1,1,1,1,1]}
    rules={"milestone":({},[(0,horizon)]),"work":({"staff":1},[(0,horizon)])}
    rows+=case_checker("completed_gate_zero_blackout",seq,a,cap3,rules,horizon)
    rng=random.Random(20261215)
    for case in range(48):
        ids=list("abcd"[:rng.choice([3,4])])
        tasks=[task(i,[p for p in ids[:n] if rng.random()<0.35],rng.random()<0.3) for n,i in enumerate(ids)]
        seq=sequence(tasks)
        durations={i:estimate(1,rng.randint(1,2),3) for i in ids}
        gates={t["id"]:{"vendor":estimate(0,1,2)} for t in tasks if t["external_blockers"]}
        a=assumptions(durations,gates)
        cap={"staff":[rng.choice([1,2]) for _ in range(horizon)],
             "vendor":[rng.choice([0,1,1]) for _ in range(horizon)]}
        rules={}
        for i in ids:
            demand={"staff":1}
            if rng.random()<0.35:
                demand["vendor"]=1
            window=(0,horizon) if rng.random()<0.65 else (rng.randrange(3),rng.randrange(5,horizon+1))
            rules[i]=(demand,[window])
        rows+=case_checker("seeded-"+str(case),seq,a,cap,rules,horizon)
    # Missing estimates must remain unknown rather than zero.
    seq=sequence([task("a",gate=True),task("b",["a"])])
    a=assumptions({"a":estimate(1,2,3),"b":estimate(1,2,3)})
    require(all(v["completion_days"] is None for v in forecast_plan(seq,a)["scenarios"].values()),"missing gate")
    unknown=schedule(seq,a,"baseline",{"staff":[1]*horizon},
                     {i:({"staff":1},[(0,horizon)]) for i in ("a","b")},horizon)
    require(unknown["status"]=="missing_schedule_estimates" and unknown["completion_days"] is None,"missing gate resource schedule")
    counts={}
    for row in rows:
        counts[row["classification"]]=counts.get(row["classification"],0)+1
    print(json.dumps({"passed":True,"seed":20261215,"small_cases":51,"scenario_checks":len(rows),
                      "classification_counts":counts,"missing_gate_check":True,
                      "known_counterexamples":rows[:6],
                      "results":rows,"limitations":"Separate exact finite-domain oracle authored in the same project; not independent human review or field calibration."},indent=2))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
