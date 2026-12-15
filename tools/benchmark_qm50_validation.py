"""QM50 validation-preparation reuse: explicit synthetic calendar/cost model.

No test result reuse. Each application retains its own execution, evidence
review, and final approval. Eligibility is a hypothetical input, not a
deduction from identical libraries, files, or application versions.
"""
from copy import deepcopy
import json
from qryptoe_pcde.qm50_schedule_search import optimize_multi
from tools.benchmark_qm50_integrated import build,CASES as INTEGRATED,HORIZON
from tools.qualify_pcde_schedule import feasible

def fixture(name,apps=10,covered=10,prep=4,local=1,qualification=2,
            qualification_cost=20000,eligibility="synthetic_assumed_eligible"):
    return dict(name=name,apps=apps,covered=covered,prep_days=prep,
                execution_days=5-prep,local_prep_days=local,qualification_days=qualification,
                qualification_cost_minor=qualification_cost,eligibility=eligibility)

CASES=[
    fixture("preparation_dominated"),
    fixture("twenty_applications",apps=20,covered=20),
    fixture("partial_eligibility",covered=4),
    fixture("execution_dominated",prep=1),
    fixture("expensive_qualification",qualification=35,qualification_cost=200000),
    fixture("unresolved_eligibility",eligibility="unresolved"),
    fixture("budget_blocked",qualification_cost=2000000),
]

def validate_model(model):
    keys={"name","apps","covered","prep_days","execution_days","local_prep_days",
          "qualification_days","qualification_cost_minor","eligibility"}
    if not isinstance(model,dict) or set(model)!=keys:
        raise ValueError("Invalid model")
    bounds={"apps":(1,20),"covered":(0,20),"prep_days":(1,4),"execution_days":(1,4),
            "local_prep_days":(1,10),"qualification_days":(1,60),"qualification_cost_minor":(0,10**9)}
    if any(type(model[k]) is not int or not a<=model[k]<=b for k,(a,b) in bounds.items()):
        raise ValueError("Invalid assumptions")
    if model["covered"]>model["apps"] or model["prep_days"]+model["execution_days"]!=5:
        raise ValueError("Invalid scope or baseline validation duration")
    if model["eligibility"] not in ("synthetic_assumed_eligible","unresolved"):
        raise ValueError("Unknown eligibility state")

def graph(model,reuse):
    validate_model(model)
    if reuse and model["eligibility"]!="synthetic_assumed_eligible":
        raise ValueError("Unresolved recipe eligibility")
    case=deepcopy(next(c for c in INTEGRATED if c["name"]=="validation_dominated"))
    case["apps"]=model["apps"]
    case["covered"]=0
    seq,assum,capacity,rules,costs=build(case,())
    # Keep original five-day validation baseline decomposed into preparation
    # and mandatory execution in BOTH arms; never compare different coverage.
    tasks=seq["tasks"]
    durations=assum["durations"]
    def add(tid,days,preds,cost):
        tasks.append({"id":tid,"status":"pending","prerequisites":list(preds),"external_blockers":[]})
        durations[tid]={"optimistic":days,"baseline":days,"pessimistic":days,"basis":"synthetic estimate"}
        rules[tid]=({"qa":1},[(0,HORIZON)])
        costs[tid]=cost
    covered=model["covered"] if reuse else 0
    if covered:
        add("qualify_recipe",model["qualification_days"],["review_scope"],model["qualification_cost_minor"])
    for i in range(model["apps"]):
        name=f"app{i:02d}"
        val=next(t for t in tasks if t["id"]=="validate_"+name)
        prep="prepare_validation_"+name
        preds=val["prerequisites"].copy()
        eligible=i<covered
        if eligible:
            preds.append("qualify_recipe")
        add(prep,model["local_prep_days"] if eligible else model["prep_days"],preds,
            2000 if eligible else 6000)
        val["prerequisites"]=[prep]
        durations[val["id"]]={"optimistic":model["execution_days"],"baseline":model["execution_days"],
                              "pessimistic":model["execution_days"],"basis":"unchanged synthetic mandatory execution"}
        costs[val["id"]]=4000
    return seq,assum,capacity,rules,costs,case["budget"]

def evaluate(model,reuse):
    if reuse and model["eligibility"]=="unresolved":
        return {"status":"eligibility_unresolved","completion_days":None}
    seq,assum,capacity,rules,costs,budget=graph(model,reuse)
    cost=sum(costs.values())
    if cost>budget:
        return {"status":"over_budget","completion_days":None,"cost_minor":cost}
    out=optimize_multi(seq,assum,"baseline",capacity,rules,HORIZON)
    end=out["completion_days"]
    if end is None:
        return {"status":out["status"],"completion_days":None,"cost_minor":cost}
    starts={r["id"]:r["start_offset_days"] for r in out["tasks"]}
    if not feasible(starts,seq,assum,"baseline",capacity,rules,HORIZON):
        raise AssertionError("Invalid schedule")
    required={f"validate_app{i:02d}" for i in range(model["apps"])}
    checks={i:{"duration_days":assum["durations"][i]["baseline"],"demand":rules[i][0],
               "cost_minor":costs[i]} for i in required}
    by_id={t["id"]:t for t in seq["tasks"]}
    if set(by_id["approval"]["prerequisites"])!=required:
        raise AssertionError("Changed final acceptance scope")
    for i in range(model["apps"]):
        name=f"app{i:02d}"
        val=by_id["validate_"+name]
        prep=by_id["prepare_validation_"+name]
        if val["prerequisites"]!=[prep["id"]] or "remediate_"+name not in prep["prerequisites"]:
            raise AssertionError("Missing application-specific preparation or remediation")
        if reuse and i<model["covered"] and "qualify_recipe" not in prep["prerequisites"]:
            raise AssertionError("Missing qualification gate")
    if next(r for r in out["tasks"] if r["id"]=="cutover")["finish_offset_days"]!=end:
        raise AssertionError("Incomplete final cutover")
    return {"status":"modeled_feasible","completion_days":end,"cost_minor":cost,
            "acceptance":checks,"qa_unit_days":sum(assum["durations"][t["id"]]["baseline"]*
                 rules[t["id"]][0].get("qa",0) for t in seq["tasks"]),
            "optimality_proven":out["optimality_proven"]}

def compare(model):
    validate_model(model)
    a,b=evaluate(model,False),evaluate(model,True)
    if a["status"]!="modeled_feasible":
        raise AssertionError("Baseline expected feasible")
    if b["status"]=="modeled_feasible" and a["acceptance"]!=b["acceptance"]:
        raise AssertionError("Changed mandatory execution")
    # Prefer baseline on equal elapsed time; costs retained for audit.
    use=b["status"]=="modeled_feasible" and b["completion_days"]<a["completion_days"]
    best=b if use else a
    return {"case":model["name"],"assumptions":model,"baseline":a,"recipe_reuse":b,
            "selected":"recipe_reuse" if use else "baseline",
            "selected_days":best["completion_days"],
            "reduction_percent":100*(a["completion_days"]-best["completion_days"])/a["completion_days"],
            "acceptance_count":len(a["acceptance"]),"execution_authorized":False,
            "recipe_equivalence":"synthetic_assumption_not_verified"}

def benchmark():
    rows=[compare(c) for c in CASES]
    return {"format":"qm50-validation-preparation-benchmark/0.1","results":rows,
            "cases_at_least_50_percent":sum(r["reduction_percent"]>=50 for r in rows),
            "limitations":["Hypothetical decomposition of five-day validation into setup and mandatory execution.",
                           "Identical application execution demands, costs, scope, resource capacity and overall budget.",
                           "Recipe qualification and per-application preparation charged explicitly.",
                           "No real test automation, security assurance, deployment or operational equivalence proven.",
                           "Not pooled with the earlier integrated benchmark; different experimental decomposition."]}

if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
