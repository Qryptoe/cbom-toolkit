"""Synthetic progress snapshots with delayed vendor approval and changed deadline."""
import json
import tempfile
from copy import deepcopy
from pathlib import Path
from tools.check_pcde_intervention import fixture as intervention_fixture,estimate
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.reforecast import reforecast

def fixture(root):
    bom,evidence,approval,_=intervention_fixture(root)
    snapshot={"format":"qryptoe-pcde-progress-snapshot/0.1","approval_sha256":digest(approval),
              "as_of":"2026-12-25","reported_by":"Synthetic planner","basis":"Synthetic progress exercise",
              "deadline_override":None,
              "tasks":{"review":{"status":"complete","started_on":"2026-12-15","completed_on":"2026-12-20","remaining_duration":None,"basis":"Synthetic actual dates"},
                       "test":{"status":"in_progress","started_on":"2026-12-20","completed_on":None,"remaining_duration":estimate(2,4,8),"basis":"Synthetic remaining estimate"},
                       "pilot":{"status":"not_started","started_on":None,"completed_on":None,"remaining_duration":estimate(5,10,16),"basis":"Synthetic remaining estimate"}},
              "gates":{"pilot":{"approval":{"status":"pending","released_on":None,"remaining_release_offset":estimate(8,15,30),"basis":"Synthetic revised approval expectation"}}}}
    return bom,evidence,approval,snapshot

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        baseline=digest(args[2])
        initial=reforecast(*args)
        extension=deepcopy(args[-1])
        extension["deadline_override"]={"deadline":"2027-01-24","source":"Synthetic revised target","basis":"Synthetic extension"}
        revised=reforecast(*args[:-1],extension)
        unknown=deepcopy(args[-1])
        unknown["gates"]["pilot"]["approval"]["remaining_release_offset"]=None
        missing=reforecast(*args[:-1],unknown)
        observed={k:v["remaining_days"] for k,v in initial["comparisons"].items()}
        variances={k:v["completion_variance_days"] for k,v in initial["comparisons"].items()}
        passed=(observed=={"optimistic":13,"baseline":25,"pessimistic":46}
                and variances=={"optimistic":8,"baseline":5,"pessimistic":5}
                and initial["comparisons"]["baseline"]["current_deadline_slack_days"]==-5
                and revised["comparisons"]["baseline"]["current_deadline_slack_days"]==5
                and revised["comparisons"]["baseline"]["original_deadline_slack_days"]==-5
                and all(v["current_completion_date"] is None for v in missing["comparisons"].values())
                and digest(args[2])==baseline)
        print(json.dumps({"passed":passed,"elapsed_days":initial["elapsed_days"],
                          "remaining_days":observed,"completion_variance_days":variances,
                          "comparisons":initial["comparisons"],"extension_comparisons":revised["comparisons"],
                          "missing_gate_comparisons":missing["comparisons"],
                          "baseline_unchanged":digest(args[2])==baseline,
                          "limitations":"Synthetic local progress assertions; resource-constrained reforecast not yet implemented."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
