"""QM50 bounded synthetic portfolio selection; never authorizes remediation."""
from itertools import combinations
import re
from qryptoe_pcde.resources import integer
from qryptoe_pcde.qm50_schedule import optimize_schedule
from qryptoe_pcde.readiness import digest

MAX_COST=10**12
ID=re.compile(r"[A-Za-z0-9_]{1,48}")

def require(ok,message):
    if not ok:
        raise ValueError(message)

def valid_id(value):
    return isinstance(value,str) and ID.fullmatch(value) is not None

def compare_portfolios(model):
    require(isinstance(model,dict) and set(model)=={"format","scope","options","horizon_days","capacity","budget_limit_minor","currency"}
            and model["format"]=="qm50-synthetic-portfolio/0.1","Invalid model")
    scope,options=model["scope"],model["options"]
    horizon,capacity,budget=model["horizon_days"],model["capacity"],model["budget_limit_minor"]
    require(isinstance(scope,dict) and 1<=len(scope)<=40,"Invalid scope")
    require(isinstance(options,list) and len(options)<=6,"Too many options")
    require(integer(horizon,1,365) and integer(budget,0,MAX_COST) and model["currency"]=="USD","Invalid bounds")
    require(isinstance(capacity,dict) and set(capacity)=={"engineer","qa"},"Invalid resources")
    for days in capacity.values():
        require(isinstance(days,list) and len(days)==horizon and all(integer(x,0,8) for x in days),"Invalid capacity")
    for name,row in scope.items():
        require(valid_id(name) and isinstance(row,dict) and set(row)=={"remediation_days","validation_days","remediation_cost_minor","validation_cost_minor"},"Invalid application")
        require(all(integer(row[k],1,30) for k in ("remediation_days","validation_days")) and
                all(integer(row[k],0,MAX_COST) for k in ("remediation_cost_minor","validation_cost_minor")),"Invalid application estimates")
    candidates={}
    for row in options:
        require(isinstance(row,dict) and set(row)=={"id","coverage","coverage_status","basis","preparation_days","upgrade_days","vendor_release_day","adaptation_days","cost_minor","adaptation_cost_minor"},"Invalid option")
        oid,covered=row["id"],row["coverage"]
        require(valid_id(oid) and oid not in candidates,"Invalid option ID")
        require(isinstance(covered,list) and covered and all(valid_id(x) for x in covered)
                and len(covered)==len(set(covered)) and set(covered)<=set(scope),"Invalid coverage")
        require(row["coverage_status"] in ("synthetic_assumed_equivalent","unresolved") and
                isinstance(row["basis"],str) and bool(row["basis"].strip()),"Missing coverage basis")
        require(integer(row["preparation_days"],0,30) and integer(row["upgrade_days"],1,30)
                and integer(row["adaptation_days"],0,30) and
                (row["vendor_release_day"] is None or integer(row["vendor_release_day"],0,365)),"Invalid durations")
        require(all(row[k] is None or integer(row[k],0,MAX_COST) for k in ("cost_minor","adaptation_cost_minor")),"Invalid cost")
        candidates[oid]=row

    def evaluate(ids):
        covered={}
        def reject(status):
            return {"option_ids":list(ids),"status":status,"completion_days":None}
        for oid in ids:
            row=candidates[oid]
            if row["coverage_status"]!="synthetic_assumed_equivalent":
                return reject("coverage_unresolved")
            if any(row[k] is None for k in ("cost_minor","adaptation_cost_minor","vendor_release_day")):
                return reject("missing_assumptions")
            for app in row["coverage"]:
                if app in covered:
                    return reject("overlapping_coverage_unresolved")
                covered[app]=oid
        tasks,durations,gates,rules=[],{},{},{}
        total=0
        def estimate(days):
            return {"optimistic":days,"baseline":days,"pessimistic":days,"basis":"synthetic model"}
        def add(tid,days,resource,cost,preds=(),release=None):
            nonlocal total
            tasks.append({"id":tid,"status":"pending","prerequisites":list(preds),
                          "external_blockers":["vendor"] if release is not None else []})
            durations[tid]=estimate(days)
            rules[tid]=({resource:1},[(0,horizon)])
            total+=cost
            if release is not None:
                gates[tid]={"vendor":estimate(release)}
        for oid in ids:
            row=candidates[oid]
            add("prep-"+oid,row["preparation_days"],"engineer",0)
            add("upgrade-"+oid,row["upgrade_days"],"engineer",row["cost_minor"],["prep-"+oid],row["vendor_release_day"])
        for name,row in sorted(scope.items()):
            if name not in covered:
                predecessor="remediate-"+name
                add(predecessor,row["remediation_days"],"engineer",row["remediation_cost_minor"])
            else:
                opt=candidates[covered[name]]
                predecessor="upgrade-"+covered[name]
                if opt["adaptation_days"] or opt["adaptation_cost_minor"]:
                    add("adapt-"+name,opt["adaptation_days"],"engineer",opt["adaptation_cost_minor"],[predecessor])
                    predecessor="adapt-"+name
            add("validate-"+name,row["validation_days"],"qa",row["validation_cost_minor"],[predecessor])
        record={"option_ids":list(ids),"cost_minor":total,"covered_apps":len(covered),
                "validation_task_count":len(scope),"completion_days":None,"task_count":len(tasks)}
        if total>budget:
            return {**record,"status":"over_budget"}
        require(len(tasks)<=100,"Task bound exceeded")
        seq={"tasks":tasks,"unmapped_review_candidates":[],"inventory_gaps":{}}
        assumptions={"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15",
                     "durations":durations,"gate_release_offsets":gates}
        out=optimize_schedule(seq,assumptions,"baseline",capacity,rules,horizon)
        days=out["completion_days"]
        return {**record,"status":"modeled_feasible" if days is not None else out["status"],
                "completion_days":days,"schedule_optimality_proven":out["optimality_proven"],
                "schedule":out["tasks"] if days is not None else []}
    ids=sorted(candidates)
    rows=[evaluate(combo) for n in range(len(ids)+1) for combo in combinations(ids,n)]
    baseline=rows[0]
    feasible=[r for r in rows if r["status"]=="modeled_feasible"]
    best=min(feasible,key=lambda r:(r["completion_days"],r["cost_minor"],len(r["option_ids"]),r["option_ids"])) if feasible else None
    b=baseline["completion_days"]
    d=best["completion_days"] if best else None
    saving=b-d if b is not None and d is not None else None
    return {"format":"qm50-synthetic-portfolio-result/0.1","model_sha256":digest(model),
            "baseline":baseline,"best_modeled_portfolio":best,"portfolio_count":len(rows),
            "results":rows,"days_saved":saving,"reduction_percent":100*saving/b if saving is not None and b>0 else None,
            "scope_count":len(scope),"budget_limit_minor":budget,"currency":model["currency"],
            "equivalence":"synthetic_assumption_not_verified","execution_authorized":False,
            "limitations":["At most 64 portfolios; overlapping coverage excluded, not resolved.",
                           "Best computed feasible schedule, not proof of global optimality.",
                           "Identical scope, per-app validation, daily capacity and budget limit.",
                           "Synthetic costs and coverage, no real-world assurance."]}
