"""Synthetic current recovery under fresh resource, cost and buffer assumptions."""
import json
import tempfile
from copy import deepcopy
from pathlib import Path
from tools.check_pcde_current_recovery import fixture as recovery_fixture
from tools.check_pcde_intervention import estimate
from qryptoe_pcde.current_recovery import recover_current
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.current_selection import select_current

def fixture(root):
    args=recovery_fixture(root)
    args[-1]["options"]["interventions"].append({"id":"alternative","title":"Alternative remaining pilot and gate",
         "durations":{"pilot":estimate(3,5,8)},"gate_release_offsets":{"pilot":{"approval":estimate(5,7,9)}}})
    recovery=recover_current(*args)
    model={"format":"qryptoe-pcde-current-resource-model/0.1","recovery_sha256":digest(recovery),
           "as_of":args[3]["as_of"],"requested_by":"Synthetic planner","basis":"Illustrative current constraints",
           "horizon_days":90,"resources":{"engineer":{"capacity":1,"blackouts":[]},"change_team":{"capacity":1,"blackouts":[]}},
           "tasks":{"test":{"demand":{"engineer":1},"execution_windows":None},
                    "pilot":{"demand":{"engineer":1,"change_team":1},"execution_windows":None}},
           "budget":{"currency":"USD","limit_minor":135000,"baseline_remaining_minor":100000,
                     "incremental_option_minor":{"earlier_gate":10000,"faster_pilot":10000,"combined":20000,
                       "higher_acceleration":30000,"alternative":22000}}}
    return (*args,model)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        before=[digest(x) for x in args]
        cases=[]
        for label,change,expected in (
            ("stated_constraints",lambda m:None,("alternative",122000,3)),
            ("unknown_alternative_cost",lambda m:m["budget"]["incremental_option_minor"].update(alternative=None),("higher_acceleration",130000,4)),
            ("change_team_blackout",lambda m:m["resources"]["change_team"].update(blackouts=[[8,10]]),(None,None,None)),
            ("budget_reduction",lambda m:m["budget"].update(limit_minor=121999),(None,None,None)),
        ):
            model=deepcopy(args[-1])
            change(model)
            report=select_current(*args[:-1],model)
            item=report["selected"] or {}
            observed=(item.get("option_id"),item.get("cost_minor"),item.get("worst_slack_days"))
            cases.append({"case":label,"selected":report["selected"],"status":report["status"],
                          "qualified_option_ids":report["qualified_option_ids"],"passed":observed==expected})
        passed=all(c["passed"] for c in cases) and before==[digest(x) for x in args]
        print(json.dumps({"passed":passed,"cases":cases,"inputs_unchanged":before==[digest(x) for x in args],
                          "limitations":"Synthetic fresh local constraints only; no operational authorization."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
