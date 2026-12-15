"""QM50 integrated synthetic calendar experiment; not field calibration.

Compare full-scope plans starting at the same day, with common validation,
approval/cutover, resource capacities and budget. Discovery estimates are
explicit hypothetical elapsed days, not extrapolated from scanner timings.
All alternative eligibility and cost inputs are synthetic.
"""
import itertools
import json
from qryptoe_pcde.resources import schedule
from qryptoe_pcde.qm50_schedule import optimize_schedule
from tools.qualify_pcde_schedule import feasible

FEATURES=("discovery_reuse","shared_remediation","early_vendor","schedule_search")
HORIZON=120
# Each tuple defines a deliberately contrasting full-workflow case.
CASES=[
    dict(name="shared_ready",apps=10,covered=10,discovery=10,reused=8,individual=6,prep=2,upgrade=3,adapt=0,vendor=0,early_known=True,qa=1,approval=2,cutover=1,budget=1000000,shared_cost=50000),
    dict(name="partial_coverage",apps=10,covered=5,discovery=10,reused=8,individual=6,prep=2,upgrade=3,adapt=1,vendor=0,early_known=True,qa=1,approval=2,cutover=1,budget=1000000,shared_cost=50000),
    dict(name="vendor_gated",apps=10,covered=10,discovery=12,reused=10,individual=6,prep=2,upgrade=3,adapt=0,vendor=18,early_known=True,qa=1,approval=2,cutover=1,budget=1000000,shared_cost=50000),
    dict(name="vendor_unknown",apps=10,covered=10,discovery=12,reused=10,individual=6,prep=2,upgrade=3,adapt=0,vendor=80,early_known=False,qa=1,approval=2,cutover=1,budget=1000000,shared_cost=50000),
    dict(name="validation_dominated",apps=10,covered=10,discovery=10,reused=10,individual=1,prep=2,upgrade=3,adapt=1,vendor=0,early_known=False,qa=5,approval=5,cutover=2,budget=1000000,shared_cost=50000),
    dict(name="budget_blocked",apps=10,covered=10,discovery=10,reused=8,individual=6,prep=2,upgrade=3,adapt=0,vendor=0,early_known=True,qa=1,approval=2,cutover=1,budget=1000000,shared_cost=2000000),
    dict(name="unique_content_no_coverage",apps=10,covered=0,discovery=10,reused=10,individual=6,prep=2,upgrade=3,adapt=0,vendor=0,early_known=False,qa=1,approval=2,cutover=1,budget=1000000,shared_cost=50000),
]


def build(case,features):
    shared="shared_remediation" in features and case["covered"]>0
    early=shared and "early_vendor" in features and case["early_known"]
    reuse="discovery_reuse" in features
    tasks=[]
    durations={}
    rules={}
    costs={}
    capacity={"engineer":[1]*HORIZON,"qa":[1]*HORIZON,"reviewer":[1]*HORIZON,"discovery":[1]*HORIZON}
    def add(tid,days,demand,preds=(),cost=0):
        tasks.append({"id":tid,"status":"pending","prerequisites":list(preds),"external_blockers":[]})
        durations[tid]={"optimistic":days,"baseline":days,"pessimistic":days,"basis":"explicit synthetic elapsed days"}
        rules[tid]=(dict(demand),[(0,HORIZON)])
        costs[tid]=cost
    add("discover",case["reused"] if reuse else case["discovery"],{"discovery":1},cost=10000)
    add("review_scope",1,{"reviewer":1},["discover"],10000)
    if shared:
        # Early vendor contact permitted only when the vendor is explicitly known
        # at the initial state. The request itself takes a reviewer day in either arm.
        add("vendor_request",1,{"reviewer":1},[] if early else ["review_scope"],5000)
        add("vendor_wait",case["vendor"],{},["vendor_request"])
        add("prep_shared",case["prep"],{"engineer":1},["review_scope"])
        add("upgrade_shared",case["upgrade"],{"engineer":1},["vendor_wait","prep_shared"],case["shared_cost"])
    acceptance=[]
    for i in range(case["apps"]):
        name=f"app{i:02d}"
        if shared and i<case["covered"]:
            pred="upgrade_shared"
            if case["adapt"]:
                pred="adapt_"+name
                add(pred,case["adapt"],{"engineer":1},["upgrade_shared"],5000)
        else:
            pred="remediate_"+name
            add(pred,case["individual"],{"engineer":1},["review_scope"],30000)
        val="validate_"+name
        add(val,case["qa"],{"qa":1},[pred],10000)
        acceptance.append(val)
    add("approval",case["approval"],{"reviewer":1},acceptance,5000)
    add("cutover",case["cutover"],{"engineer":1},["approval"],5000)
    seq={"tasks":tasks,"unmapped_review_candidates":[],"inventory_gaps":{}}
    assumptions={"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15","durations":durations,"gate_release_offsets":{}}
    return seq,assumptions,capacity,rules,costs


def evaluate(case,features,search_fn=optimize_schedule):
    seq,assumptions,capacity,rules,costs=build(case,features)
    cost=sum(costs.values())
    acceptance={t["id"]:{"duration":assumptions["durations"][t["id"]]["baseline"],
                "demand":rules[t["id"]][0],"cost_minor":costs[t["id"]]}
                for t in seq["tasks"] if t["id"].startswith("validate_")}
    result={"features":list(features),"cost_minor":cost,"acceptance":acceptance,
            "completion_days":None,"scope_count":case["apps"],"execution_authorized":False}
    if cost>case["budget"]:
        return {**result,"status":"over_budget"}
    if "schedule_search" in features:
        out=search_fn(seq,assumptions,"baseline",capacity,rules,HORIZON)
    else:
        out=schedule(seq,assumptions,"baseline",capacity,rules,HORIZON)
    days=out["completion_days"]
    if days is None:
        return {**result,"status":out["status"]}
    starts={r["id"]:r["start_offset_days"] for r in out["tasks"]}
    if not feasible(starts,seq,assumptions,"baseline",capacity,rules,HORIZON):
        raise AssertionError("Schedule violates explicit constraints")
    cutover=next(r for r in out["tasks"] if r["id"]=="cutover")
    if cutover["finish_offset_days"]!=days:
        raise AssertionError("Completion must include final acceptance/cutover")
    return {**result,"status":"modeled_feasible","completion_days":days,
            "schedule_optimality_proven":out.get("optimality_proven",False),
            "schedule":out["tasks"]}


def compare(case,search_fn=optimize_schedule):
    rows=[evaluate(case,features,search_fn) for n in range(len(FEATURES)+1)
          for features in itertools.combinations(FEATURES,n)]
    base=rows[0]
    if base["status"]!="modeled_feasible":
        raise AssertionError("Synthetic baseline must be feasible")
    if any(r["acceptance"]!=base["acceptance"] for r in rows):
        raise AssertionError("Acceptance scope or effort changed")
    eligible=[r for r in rows if r["status"]=="modeled_feasible"]
    best=min(eligible,key=lambda r:(r["completion_days"],r["cost_minor"],len(r["features"]),r["features"]))
    base_days=base["completion_days"]
    def summarize(r):
        d=r["completion_days"]
        return {"features":r["features"],"status":r["status"],"completion_days":d,"cost_minor":r["cost_minor"],
                "reduction_percent":100*(base_days-d)/base_days if d is not None else None,
                "schedule_optimality_proven":r.get("schedule_optimality_proven",False)}
    return {"case":case["name"],"assumptions":case,"baseline":summarize(base),
            "selected":summarize(best),"all_enabled":summarize(rows[-1]),
            "single_feature_ablations":[summarize(r) for r in rows if len(r["features"])==1],
            "all_candidates":[summarize(r) for r in rows],"acceptance_tasks":len(base["acceptance"]),
            "same_acceptance_requirements":True,"same_budget_and_resource_limits":True,
            "equivalence":"synthetic_assumption_not_verified","execution_authorized":False}


def benchmark(search_fn=optimize_schedule):
    rows=[compare(c,search_fn) for c in CASES]
    base=sum(r["baseline"]["completion_days"] for r in rows)
    best=sum(r["selected"]["completion_days"] for r in rows)
    return {"format":"qm50-integrated-synthetic-workflow/0.1","case_count":len(rows),
            "candidate_count":sum(len(r["all_candidates"]) for r in rows),
            "cases_at_least_50_percent":sum(r["selected"]["reduction_percent"]>=50 for r in rows),
            "paired_sum_baseline_days":base,"paired_sum_selected_days":best,
            "paired_sum_reduction_percent":100*(base-best)/base,"results":rows,
            "limitations":["Contrasting hand-authored scenarios, not representative enterprise prevalence.",
                           "Discovery days and shared coverage are hypothetical, not extrapolated from scan timings.",
                           "Same acceptance tasks, resource capacities and stated budget; no real security equivalence proven.",
                           ("Exact schedule optimizer falls back to original heuristic on larger models." if search_fn is optimize_schedule else "Bounded priority search; not a global optimum proof except where a lower bound is attained."),
                           "Early contact assumes vendor is known at project start and charges its request time/cost.",
                           "No real enterprise data or execution authority."]}


if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
