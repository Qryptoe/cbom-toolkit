"""Traceable what-if comparisons; never modify an approved plan or its estimates."""
import argparse
import json
import sys
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from qryptoe_cbom.interventions import compare_interventions
from .handoff import handoff, nonempty
from .readiness import digest

def evaluate(bom,evidence,approval,proposal):
    approved=handoff(bom,evidence,approval)
    if not isinstance(proposal,dict) or set(proposal)!={"format","approval_sha256","proposed_by","proposal_basis","options"}:
        raise ValueError("Invalid intervention proposal envelope")
    if proposal["format"]!="qryptoe-pcde-intervention-proposal/0.1":
        raise ValueError("Unexpected intervention proposal format")
    if proposal["approval_sha256"]!=approved["approval_sha256"]:
        raise ValueError("Proposal does not bind current approval")
    if not nonempty(proposal["proposed_by"]) or not nonempty(proposal["proposal_basis"]):
        raise ValueError("Explicit proposer and basis required")
    if approved["forecast"] is None:
        raise ValueError("Approved baseline assumptions required")
    comparison=compare_interventions(approved["sequence"],approval["assumptions"],proposal["options"])
    options=[]
    for item in comparison["interventions"]:
        scenarios=item["scenarios"]
        saved=scenarios["baseline"]["days_saved"]
        if saved is None:
            status="indeterminate"
        elif saved==0:
            status="no_modeled_baseline_time_recovered"
        else:
            status="modeled_baseline_time_recovered"
        options.append({"id":item["id"],"baseline_effect":status,
                        "baseline_days_saved":saved,
                        "pessimistic_days_saved":scenarios["pessimistic"]["days_saved"],
                        "pessimistic_remaining_overrun_days":None if scenarios["pessimistic"]["revised_deadline_slack_days"] is None else max(0,-scenarios["pessimistic"]["revised_deadline_slack_days"]),
                        "approval_status":"proposed_not_approved"})
    return {"format":"qryptoe-pcde-intervention-analysis/0.1",
            "approval_sha256":approved["approval_sha256"],"proposal_sha256":digest(proposal),
            "review_sha256":approved["review_sha256"],"plan_sha256":approved["plan_sha256"],
            "proposed_by":proposal["proposed_by"],"proposal_basis":proposal["proposal_basis"],
            "scope_status":approved["scope_status"],"unresolved_review_ids":approved["unresolved_review_ids"],
            "deferred_review_ids":approved["deferred_review_ids"],"out_of_scope_review_ids":approved["out_of_scope_review_ids"],
            "forecast_scope":approved["forecast_scope"],"baseline":approved["forecast"],
            "comparison":comparison,"option_summary":options,
            "limitations":["No proposal changes the approved baseline or grants authorization.",
                           "Local proposer and approver identities are assertions, not authenticated.",
                           "Schedule-only counterfactuals, not cost, feasibility, staffing or security assessments.",
                           "Do not add independently modeled savings; explicitly model combinations.",
                           "Incomplete scope or missing estimates can invalidate project-level conclusions."]}

def main():
    p=argparse.ArgumentParser(description="Compare explicitly proposed migration schedule interventions")
    for name in ("bom","evidence","approval","proposal"):
        p.add_argument(name,type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.proposal)
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in paths}:
            raise ValueError("Output must be distinct")
        result=evaluate(*(read_document(x) for x in paths))
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Intervention error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"options":len(result["option_summary"]),"scope_status":result["scope_status"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
