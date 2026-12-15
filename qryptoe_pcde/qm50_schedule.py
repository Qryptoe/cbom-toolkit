"""QM50 bounded makespan optimization under unchanged explicit constraints.

Research only: preserve the original heuristic as an incumbent. Enumerate
feasible start times for small models; report a bound, never false infeasibility
on search exhaustion. Larger models retain the incumbent without proof.
"""
from qryptoe_cbom.forecast import forecast_plan, SCENARIOS
from .resources import schedule, integer

MAX_SEARCH_ATTEMPTS=50000
MAX_EXACT_TASKS=6
MAX_EXACT_HORIZON=16


def optimize_schedule(sequence,assumptions,scenario,capacity,rules,horizon,*,attempt_limit=MAX_SEARCH_ATTEMPTS):
    if scenario not in SCENARIOS or not integer(horizon,1,3660) or not integer(attempt_limit,0,MAX_SEARCH_ATTEMPTS):
        raise ValueError("Invalid optimizer bounds")
    tasks=sequence["tasks"]
    if not isinstance(tasks,list) or len(tasks)>100:
        raise ValueError("Optimizer supports at most 100 tasks")
    by_id={t["id"]:t for t in tasks}
    if len(by_id)!=len(tasks) or any(t["status"] not in ("pending","complete") for t in tasks):
        raise ValueError("Invalid task identity or status")
    pending={i for i,t in by_id.items() if t["status"]=="pending"}
    for t in tasks:
        preds=t["prerequisites"]
        if len(preds)!=len(set(preds)) or set(preds)-set(by_id):
            raise ValueError("Invalid prerequisites")
        if t["status"]=="complete" and any(by_id[p]["status"]!="complete" for p in preds):
            raise ValueError("Completed task with pending prerequisite")
    if not isinstance(capacity,dict) or not 1<=len(capacity)<=8 or set(rules)!=pending:
        raise ValueError("Explicit resources and rules required")
    if len(pending)*horizon*len(capacity)>2000000:
        raise ValueError("Optimizer resource model exceeds bound")
    for days in capacity.values():
        if not isinstance(days,list) or len(days)!=horizon or any(not integer(x,0,1000) for x in days):
            raise ValueError("Invalid daily capacity")
    for demand,windows in rules.values():
        if not isinstance(demand,dict) or set(demand)-set(capacity) or any(not integer(x,1,1000) for x in demand.values()):
            raise ValueError("Invalid demand")
        if not isinstance(windows,list) or len(windows)>32:
            raise ValueError("Invalid windows")
        previous=0
        for a,b in windows:
            if not integer(a,0,horizon) or not integer(b,0,horizon) or not previous<=a<b:
                raise ValueError("Invalid window interval")
            previous=b
    ordinary=forecast_plan(sequence,assumptions)["scenarios"][scenario]
    lower=ordinary["completion_days"]
    result={"baseline_completion_days":None,"completion_days":None,"lower_bound_days":lower,
            "optimality_proven":False,"infeasibility_proven_within_horizon":False,
            "attempts":0,"tasks":[],"days_saved":None,"reduction_percent":None,
            "scope":"conditional_schedule_only","execution_authorized":False}
    if lower is None:
        return {**result,"status":"missing_schedule_estimates"}
    incumbent=schedule(sequence,assumptions,scenario,capacity,rules,horizon)
    baseline=incumbent["completion_days"]
    best=baseline
    best_rows=incumbent["tasks"] if baseline is not None else []
    result["baseline_completion_days"]=baseline
    # Every legal schedule must finish at least at the precedence/gate lower bound.
    if lower>horizon:
        return {**result,"status":"infeasible_within_horizon","infeasibility_proven_within_horizon":True}
    eligible=len(pending)<=MAX_EXACT_TASKS and horizon<=MAX_EXACT_HORIZON
    finished_search=False
    attempts=0
    stopped=False
    if eligible and best!=lower:
        order=[r["id"] for r in ordinary["scheduled_tasks"]]
        durations={r["id"]:r["duration_days"] for r in ordinary["scheduled_tasks"]}
        releases={i:max([0]+[v[scenario] for v in assumptions.get("gate_release_offsets",{}).get(i,{}).values()]) for i in pending}
        finishes={i:0 for i in by_id if i not in pending}
        available={k:v.copy() for k,v in capacity.items()}
        chosen=[]

        def dfs(index,current_finish):
            nonlocal attempts,stopped,best,best_rows
            if best==lower or stopped:
                return
            if index==len(order):
                if best is None or current_finish<best:
                    best=current_finish
                    best_rows=[dict(r) for r in chosen]
                return
            tid=order[index]
            duration=durations[tid]
            release=max([releases[tid]]+[finishes[p] for p in by_id[tid]["prerequisites"]])
            demand,windows=rules[tid]
            for a,b in windows:
                for start in range(max(a,release),b):
                    if best==lower or stopped:
                        return
                    end=start+duration
                    if end>b or (best is not None and max(current_finish,end)>=best):
                        continue
                    if attempts>=attempt_limit:
                        stopped=True
                        return
                    attempts+=1
                    if any(available[name][day]<units for name,units in demand.items() for day in range(start,end)):
                        continue
                    for name,units in demand.items():
                        for day in range(start,end):
                            available[name][day]-=units
                    finishes[tid]=end
                    chosen.append({"id":tid,"start_offset_days":start,"finish_offset_days":end,
                                   "duration_days":duration,"precedence_and_gate_release_days":release,
                                   "resource_or_window_wait_days":start-release,"demand":dict(demand)})
                    dfs(index+1,max(current_finish,end))
                    chosen.pop()
                    del finishes[tid]
                    for name,units in demand.items():
                        for day in range(start,end):
                            available[name][day]+=units

        dfs(0,0)
        finished_search=not stopped
    proven=best is not None and (best==lower or finished_search)
    impossible=best is None and finished_search
    result.update({"completion_days":best,"tasks":best_rows,"attempts":attempts,
                   "optimality_proven":proven,"infeasibility_proven_within_horizon":impossible,
                   "status":"optimal_within_model" if proven else
                            "infeasible_within_horizon" if impossible else
                            "feasible_not_proven_optimal" if best is not None else "indeterminate",
                   "search_status":"lower_bound_met" if best is not None and best==lower else
                                   "exhaustive" if finished_search else
                                   "attempt_limit" if stopped else "outside_exact_search_scope"})
    if best is not None and baseline is not None:
        result["days_saved"]=baseline-best
        if baseline>0:
            result["reduction_percent"]=100*(baseline-best)/baseline
    return result
