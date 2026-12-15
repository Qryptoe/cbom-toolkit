"""Contrasting synthetic shared remediation portfolios."""
import copy
import json
from qryptoe_pcde.qm50_portfolio import compare_portfolios

def fixture():
    horizon=120
    scope={f"app{i:02d}":{"remediation_days":3,"validation_days":1,"remediation_cost_minor":30000,"validation_cost_minor":10000} for i in range(10)}
    def option(oid,coverage,vendor=0,cost=30000,status="synthetic_assumed_equivalent"):
        return {"id":oid,"coverage":coverage,"coverage_status":status,"basis":"synthetic counterfactual only",
                "preparation_days":1,"upgrade_days":2,"vendor_release_day":vendor,"adaptation_days":0,
                "cost_minor":cost,"adaptation_cost_minor":0}
    apps=list(scope)
    return {"format":"qm50-synthetic-portfolio/0.1","scope":scope,
            "options":[option("fast",apps),option("left",apps[:5]),option("right",apps[5:]),
                       option("delayed",apps,vendor=40),option("costly",apps,cost=500000),
                       option("unresolved",apps,status="unresolved")],
            "horizon_days":horizon,"capacity":{"engineer":[1]*horizon,"qa":[1]*horizon},
            "budget_limit_minor":400000,"currency":"USD"}

def benchmark():
    model=fixture()
    cases=[("full_portfolio",model)]
    split=copy.deepcopy(model)
    split["options"]=[x for x in split["options"] if x["id"]!="fast"]
    cases.append(("split_portfolio",split))
    fallback=copy.deepcopy(model)
    fallback["options"]=[x for x in fallback["options"] if x["id"] in ("delayed","costly","unresolved")]
    cases.append(("retain_individual",fallback))
    rows=[]
    for label,m in cases:
        report=compare_portfolios(m)
        best=report["best_modeled_portfolio"]
        rows.append({"case":label,"baseline_days":report["baseline"]["completion_days"],
                     "selected_days":best["completion_days"],"selected_options":best["option_ids"],
                     "baseline_cost_minor":report["baseline"]["cost_minor"],"selected_cost_minor":best["cost_minor"],
                     "validation_tasks":best["validation_task_count"],"portfolios":report["portfolio_count"],
                     "reduction_percent":report["reduction_percent"]})
    return {"format":"qm50-portfolio-benchmark/0.1","results":rows,"limitations":"Synthetic costs and coverage; not enterprise outcomes."}

if __name__=="__main__":
    print(json.dumps(benchmark(),indent=2))
