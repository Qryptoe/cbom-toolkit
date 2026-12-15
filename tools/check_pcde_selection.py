"""Synthetic cost/slack tradeoff with independently specified alternative pilot."""
import json
import tempfile
from pathlib import Path
from tools.check_pcde_resources import fixture as resource_fixture
from tools.check_pcde_intervention import estimate
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.selection import select

def fixture(root):
    bom,evidence,approval,proposal,search,model=resource_fixture(root)
    proposal["options"]["interventions"].append({"id":"pilot_alternative","title":"Alternative pilot estimate",
                    "durations":{"pilot":estimate(3,6,10)}})
    search["eligible_option_ids"].append("pilot_alternative")
    search["compatible_pairs"].extend([["approval_expedited","pilot_alternative"],["test_faster","pilot_alternative"]])
    search["proposal_sha256"]=digest(proposal)
    model["search_sha256"]=digest(search)
    model["budget"]["incremental_option_minor"]["pilot_alternative"]=12000
    policy={"format":"qryptoe-pcde-selection-policy/0.1","resource_model_sha256":digest(model),
            "requested_by":"Synthetic planner","basis":"Illustrative minimum buffer policy","minimum_slack_days":0}
    return bom,evidence,approval,proposal,search,model,policy

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        before=digest(args[2])
        cases=[]
        for buffer,expected_cost,expected_slack in ((0,122000,1),(2,127000,2),(3,None,None)):
            args[-1]["minimum_slack_days"]=buffer
            r=select(*args)
            item=r["selected"] or {}
            observed=(item.get("cost_minor"),item.get("worst_modeled_slack_days"))
            cases.append({"minimum_slack_days":buffer,"selected":r["selected"],"status":r["status"],
                          "qualified_count":r["qualified_count"],"frontier":r["cost_slack_frontier"],
                          "passed":observed==(expected_cost,expected_slack)})
        passed=all(c["passed"] for c in cases) and digest(args[2])==before
        print(json.dumps({"passed":passed,"cases":cases,"baseline_unchanged":digest(args[2])==before,
                          "limitations":"Synthetic explicit costs, resources and estimates only; not a globally optimal solution."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
