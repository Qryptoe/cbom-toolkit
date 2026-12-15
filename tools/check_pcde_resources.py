"""Synthetic staffing, window and budget sensitivity of recovered schedule."""
import json
import tempfile
from copy import deepcopy
from pathlib import Path
from tools.check_pcde_recovery import recovery_fixture
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.resources import evaluate_resources

def fixture(root):
    args=recovery_fixture(root)
    model={"format":"qryptoe-pcde-resource-model/0.1","search_sha256":digest(args[4]),
           "requested_by":"Synthetic planner","basis":"Illustrative staffing, windows and costs only",
           "horizon_days":90,"resources":{"engineer":{"capacity":1,"blackouts":[]},"change_team":{"capacity":1,"blackouts":[]}},
           "tasks":{"review":{"demand":{"engineer":1},"execution_windows":None},
                    "test":{"demand":{"engineer":1},"execution_windows":None},
                    "pilot":{"demand":{"engineer":1,"change_team":1},"execution_windows":None}},
           "budget":{"currency":"USD","limit_minor":130000,"baseline_remaining_minor":100000,
                     "incremental_option_minor":{"approval_expedited":10000,"pilot_faster":15000,"test_faster":5000}}}
    return (*args,model)

def triple(result):
    return next(r for r in result["portfolios"] if len(r["option_ids"])==3)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        before=digest(args[2])
        cases=[]
        for label,change,expected in (
            ("stated_capacity",lambda m:None,(30,"within_modeled_constraints")),
            ("change_team_blackout",lambda m:m["resources"]["change_team"].update(blackouts=[[18,20]]),(32,"modeled_deadline_overrun")),
            ("budget_reduction",lambda m:m["budget"].update(limit_minor=125000),(30,"over_stated_budget")),
            ("unknown_cost",lambda m:m["budget"]["incremental_option_minor"].update(test_faster=None),(30,"indeterminate")),
        ):
            model=deepcopy(args[-1])
            change(model)
            report=evaluate_resources(*args[:-1],model)
            row=triple(report)
            observed=(row["scenarios"]["pessimistic"]["completion_days"],row["status"])
            cases.append({"case":label,"completion_days":observed[0],"status":observed[1],
                          "cost_minor":row["cost_minor"],"passed":observed==expected})
        passed=all(x["passed"] for x in cases) and digest(args[2])==before
        print(json.dumps({"passed":passed,"cases":cases,"baseline_unchanged":digest(args[2])==before,
                          "limitations":"Illustrative local assumptions, not actual project cost or feasibility."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
