"""Synthetic recovery requiring three explicitly compatible changes."""
import json
import tempfile
from itertools import combinations
from pathlib import Path
from tools.check_pcde_intervention import fixture,estimate
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.recovery import recovery

def recovery_fixture(root):
    bom,evidence,approval,proposal=fixture(root)
    proposal["options"]["interventions"].append({"id":"approval_expedited","title":"Hypothetical expedited approval",
        "gate_release_offsets":{"pilot":{"approval":estimate(8,12,18)}}})
    ids=["approval_expedited","pilot_faster","test_faster"]
    search={"format":"qryptoe-pcde-recovery-search/0.1","proposal_sha256":digest(proposal),
            "requested_by":"Synthetic planner","compatibility_basis":"Synthetic assumption of independent compatible changes",
            "eligible_option_ids":ids,"compatible_pairs":[list(x) for x in combinations(ids,2)],
            "max_combination_size":3}
    return bom,evidence,approval,proposal,search

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=recovery_fixture(Path(tmp))
        before=digest(args[2])
        result=recovery(*args)
        expected={("approval_expedited",):35,("pilot_faster",):47,("test_faster",):51,
                  ("approval_expedited","pilot_faster"):31,("approval_expedited","test_faster"):34,
                  ("pilot_faster","test_faster"):47,("approval_expedited","pilot_faster","test_faster"):30}
        observed={tuple(p["option_ids"]):p["completion_days"]["pessimistic"] for p in result["portfolios"]}
        passed=(observed==expected and result["status"]=="modeled_recovery_found"
                and result["minimum_option_count_in_successful_portfolios"]==3
                and result["portfolios"][0]["completion_days"]["pessimistic"]==30
                and before==digest(args[2]) and result["scope_status"]=="open_review_work")
        print(json.dumps({"passed":passed,"evaluated_count":result["evaluated_count"],
                          "status":result["status"],"minimum_option_count":result["minimum_option_count_in_successful_portfolios"],
                          "portfolios":result["portfolios"],"baseline_unchanged":before==digest(args[2]),
                          "limitations":"Synthetic explicitly compatible estimates, no actual approval or feasibility claim."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
