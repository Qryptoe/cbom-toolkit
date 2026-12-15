"""Snapshot-bound counterfactual recovery analysis; no automatic plan changes."""
import argparse
import json
import sys
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom.input import read_document
from qryptoe_cbom.forecast import SCENARIOS, _date
from qryptoe_cbom.interventions import compare_interventions
from .early_warning import assess
from .handoff import nonempty
from .readiness import digest
from .reforecast import reforecast

def recover_current(bom,evidence,approval,snapshot,policy,proposal,previous=None):
    current=reforecast(bom,evidence,approval,snapshot)
    warning=assess(bom,evidence,approval,snapshot,policy,previous=previous)
    fields={"format","approval_sha256","snapshot_sha256","warning_sha256","proposed_by","basis","options"}
    if not isinstance(proposal,dict) or set(proposal)!=fields or proposal["format"]!="qryptoe-pcde-current-recovery-proposal/0.1":
        raise ValueError("Invalid recovery proposal")
    if (proposal["approval_sha256"]!=current["approval_sha256"] or
        proposal["snapshot_sha256"]!=current["snapshot_sha256"] or
        proposal["warning_sha256"]!=digest(warning)):
        raise ValueError("Recovery proposal does not bind current assessment")
    if not nonempty(proposal["proposed_by"]) or not nonempty(proposal["basis"]):
        raise ValueError("Explicit proposer and basis required")
    if warning["trend"]["status"]=="history_requires_reconciliation":
        raise ValueError("Reconcile conflicting progress history before recovery")
    if current["reported_actual_completion_date"] is not None:
        raise ValueError("Reported complete scope has no remaining work")
    if current["current_deadline"] is None:
        raise ValueError("Explicit current deadline required")
    seq=current["remaining_sequence"]
    assumptions=current["remaining_assumptions"]
    comparison=compare_interventions(seq,assumptions,proposal["options"])
    buffer=policy["minimum_slack_days"]
    rows=[]
    for option in comparison["interventions"]:
        scenarios={}
        for scenario in SCENARIOS:
            row=option["scenarios"][scenario]
            date=row["revised_completion_date"]
            original=current["original_deadline"]
            original_slack=None if date is None or original is None else (_date(original,"original deadline")-_date(date,"revised completion")).days
            scenarios[scenario]={"current_forecast_completion_date":row["original_completion_date"],
                                 "revised_completion_date":date,
                                 "remaining_days":row["revised_completion_days"],
                                 "days_recovered":row["days_saved"],
                                 "current_deadline_slack_days":row["revised_deadline_slack_days"],
                                 "original_deadline_slack_days":original_slack,
                                 "controlling_chain":row["revised_controlling_chain"]}
        slack=[r["current_deadline_slack_days"] for r in scenarios.values()]
        worst=None if any(x is None for x in slack) else min(slack)
        status=("indeterminate" if worst is None else "deadline_overrun_remains" if worst<0 else
                "within_deadline_below_contingency_policy" if worst<buffer else "within_deadline_and_contingency_policy")
        rows.append({"id":option["id"],"title":option["title"],"changes":option["changes"],
                     "scenarios":scenarios,"worst_slack_days":worst,"status":status,
                     "authorization":"hypothetical_not_approved",
                     "resource_status":"not_rescreened"})
    rows.sort(key=lambda r:(r["worst_slack_days"] is None,-(r["worst_slack_days"] or 0),r["id"]))
    qualified=[r["id"] for r in rows if r["status"]=="within_deadline_and_contingency_policy"]
    unknown=sum(r["status"]=="indeterminate" for r in rows)
    return {"format":"qryptoe-pcde-current-recovery/0.1",
            "approval_sha256":current["approval_sha256"],"snapshot_sha256":current["snapshot_sha256"],
            "warning_sha256":digest(warning),"proposal_sha256":digest(proposal),
            "as_of":current["as_of"],"current_deadline":current["current_deadline"],
            "original_deadline":current["original_deadline"],"minimum_slack_days":buffer,
            "warning_severity":warning["highest_alert_severity"],"warning_codes":[a["code"] for a in warning["alerts"]],
            "scope_status":current["scope_status"],"unresolved_review_ids":current["unresolved_review_ids"],
            "deferred_review_ids":current["deferred_review_ids"],"out_of_scope_review_ids":current["out_of_scope_review_ids"],
            "current_forecast":current["comparisons"],"options":rows,"qualified_option_ids":qualified,
            "status":"modeled_recovery_options_found" if qualified else "indeterminate" if unknown else "no_qualifying_recovery_option_found",
            "limitations":["Compares explicitly supplied remaining-duration and gate-offset reductions against current snapshot only.",
                           "Completed tasks and released gates cannot be modified; no prerequisite or actual date is changed.",
                           "Combined changes must be explicitly proposed; no individual savings added.",
                           "Current and original deadline slack are separate; no budget, staffing or security feasibility claim.",
                           "No automatic remediation, authorization, monitoring or notification; missing estimates remain unknown.",
                           "Unresolved evidence scope and local assertions may invalidate modeled outcomes."]}

def main():
    p=argparse.ArgumentParser(description="Assess explicitly proposed recovery actions against current warning")
    for name in ("bom","evidence","approval","snapshot","policy","proposal"):
        p.add_argument(name,type=Path)
    p.add_argument("--previous",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        paths=(a.bom,a.evidence,a.approval,a.snapshot,a.policy,a.proposal)
        inputs=paths+((a.previous,) if a.previous is not None else ())
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in inputs}:
            raise ValueError("Output must be distinct")
        result=recover_current(*(read_document(x) for x in paths),previous=read_document(a.previous) if a.previous else None)
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Current recovery error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"status":result["status"],"qualified_option_ids":result["qualified_option_ids"]}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
