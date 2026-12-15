"""QM50 bounded multi-priority scheduling; research only, no execution authority."""
from qryptoe_cbom.forecast import forecast_plan
from .qm50_schedule import optimize_schedule

STRATEGIES=("critical_tail","tight_window","longest","earliest_release","shortest")


def verify_schedule(rows,sequence,assumptions,scenario,capacity,rules,horizon,completion):
    """Check the complete candidate using original requirements and load deltas."""
    pending={t["id"]:t for t in sequence["tasks"] if t["status"]=="pending"}
    if len(rows)!=len(pending) or {r["id"] for r in rows}!=set(pending):
        return False
    finishes={t["id"]:0 for t in sequence["tasks"] if t["status"]=="complete"}
    starts={}
    delta={k:[0]*(horizon+1) for k in capacity}
    for row in rows:
        i=row["id"]
        start,end=row["start_offset_days"],row["finish_offset_days"]
        duration=assumptions["durations"][i][scenario]
        demand,windows=rules[i]
        if type(start) is not int or type(end) is not int or not 0<=start<horizon or end!=start+duration or end>horizon:
            return False
        if row["duration_days"]!=duration or row["demand"]!=demand:
            return False
        if not any(a<=start<b and end<=b for a,b in windows):
            return False
        if start<max([0]+[v[scenario] for v in assumptions.get("gate_release_offsets",{}).get(i,{}).values()]):
            return False
        starts[i]=start
        finishes[i]=end
        for k,n in demand.items():
            delta[k][start]+=n
            delta[k][end]-=n
    for i,t in pending.items():
        if any(finishes[p]>starts[i] for p in t["prerequisites"]):
            return False
        release=max([0]+[finishes[p] for p in t["prerequisites"]]+
                    [v[scenario] for v in assumptions.get("gate_release_offsets",{}).get(i,{}).values()])
        row=next(r for r in rows if r["id"]==i)
        if row["precedence_and_gate_release_days"]!=release or row["resource_or_window_wait_days"]!=starts[i]-release:
            return False
    for name,days in capacity.items():
        load=0
        for day,cap in enumerate(days):
            load+=delta[name][day]
            if not 0<=load<=cap:
                return False
    return completion==max(finishes.values(),default=0)


def optimize_multi(sequence,assumptions,scenario,capacity,rules,horizon):
    """Retain exact/first-fit incumbent, then try five bounded deterministic priorities."""
    incumbent=optimize_schedule(sequence,assumptions,scenario,capacity,rules,horizon)
    best=incumbent["completion_days"]
    rows=incumbent["tasks"]
    if best is not None and not verify_schedule(rows,sequence,assumptions,scenario,capacity,rules,horizon,best):
        raise AssertionError("Invalid incumbent schedule")
    result={**incumbent,"selected_strategy":"incumbent" if best is not None else None,
            "strategy_results":[],"execution_authorized":False}
    lower=incumbent["lower_bound_days"]
    if incumbent["optimality_proven"] or incumbent["infeasibility_proven_within_horizon"] or lower is None:
        return result
    ordinary=forecast_plan(sequence,assumptions)["scenarios"][scenario]
    order=[r["id"] for r in ordinary["scheduled_tasks"]]
    tasks={t["id"]:t for t in sequence["tasks"]}
    duration={r["id"]:r["duration_days"] for r in ordinary["scheduled_tasks"]}
    release={i:max([0]+[v[scenario] for v in assumptions.get("gate_release_offsets",{}).get(i,{}).values()]) for i in order}
    children={i:[] for i in order}
    for i in order:
        for p in tasks[i]["prerequisites"]:
            if p in children:
                children[p].append(i)
    tail={}
    for i in reversed(order):
        tail[i]=duration[i]+max([0]+[tail[c] for c in children[i]])
    latest={i:max((b-max(1,duration[i]) for a,b in rules[i][1] if b-a>=max(1,duration[i])),default=-1) for i in order}
    # Resource-energy lower bound uses all original capacity days, not a
    # fabricated resource availability or a claim of independent optimality.
    for name,days in capacity.items():
        work=sum(duration[i]*rules[i][0].get(name,0) for i in order)
        total=0
        bound=0
        while total<work and bound<horizon:
            total+=days[bound]
            bound+=1
        if total<work:
            result.update({"status":"infeasible_within_horizon","infeasibility_proven_within_horizon":True,
                           "resource_energy_infeasible":True})
            return result
        lower=max(lower,bound)
    result["lower_bound_days"]=lower

    def attempt(strategy):
        available={k:v.copy() for k,v in capacity.items()}
        finish={i:0 for i,t in tasks.items() if t["status"]=="complete"}
        remaining=set(order)
        candidate=[]
        while remaining:
            ready=[i for i in remaining if all(p in finish for p in tasks[i]["prerequisites"])]
            def key(i):
                r=max([release[i]]+[finish[p] for p in tasks[i]["prerequisites"]])
                if strategy=="critical_tail":
                    return (-tail[i],latest[i]-r,r,i)
                if strategy=="tight_window":
                    return (latest[i]-r,-tail[i],r,i)
                if strategy=="longest":
                    return (-duration[i],-tail[i],r,i)
                if strategy=="earliest_release":
                    return (r,-tail[i],latest[i]-r,i)
                return (duration[i],-tail[i],r,i)
            i=min(ready,key=key)
            r=max([release[i]]+[finish[p] for p in tasks[i]["prerequisites"]])
            demand,windows=rules[i]
            d=duration[i]
            chosen=None
            for a,b in windows:
                start=max(a,r)
                if d==0:
                    if start<b:
                        chosen=start
                        break
                    continue
                run=0
                for day in range(start,b):
                    if all(available[k][day]>=n for k,n in demand.items()):
                        run+=1
                        if run==d:
                            chosen=day-d+1
                            break
                    else:
                        run=0
                if chosen is not None:
                    break
            if chosen is None:
                return None,[]
            end=chosen+d
            for k,n in demand.items():
                for day in range(chosen,end):
                    available[k][day]-=n
            finish[i]=end
            remaining.remove(i)
            candidate.append({"id":i,"start_offset_days":chosen,"finish_offset_days":end,"duration_days":d,
                              "precedence_and_gate_release_days":r,"resource_or_window_wait_days":chosen-r,"demand":dict(demand)})
        return max(finish.values(),default=0),candidate

    for strategy in STRATEGIES:
        if best is not None and best==lower:
            break
        end,candidate=attempt(strategy)
        if end is not None and not verify_schedule(candidate,sequence,assumptions,scenario,capacity,rules,horizon,end):
            raise AssertionError("Invalid candidate schedule")
        result["strategy_results"].append({"strategy":strategy,"completion_days":end})
        if end is not None and (best is None or end<best):
            best,rows=end,candidate
            result["selected_strategy"]=strategy
    proven=best is not None and best==lower
    base=incumbent["baseline_completion_days"]
    saving=base-best if base is not None and best is not None else None
    result.update({"completion_days":best,"tasks":rows,"optimality_proven":proven,
                   "status":"optimal_within_model" if proven else "feasible_not_proven_optimal" if best is not None else "indeterminate",
                   "search_status":"lower_bound_met" if proven else "bounded_priority_search",
                   "days_saved":saving,"reduction_percent":100*saving/base if saving is not None and base>0 else None})
    return result
