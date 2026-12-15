"""Traceable, locally asserted approval of explicit migration work and assumptions."""
import argparse
import json
import sys
from pathlib import Path
from .private_io import open_private_output
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.input import read_document
from qryptoe_cbom.planning import sequence_plan
from qryptoe_cbom.forecast import forecast_plan, _date
from .readiness import build_review, digest

def nonempty(value):
    return isinstance(value,str) and bool(value.strip())

def handoff(bom,evidence,approval):
    # Rebuild from original artifacts rather than trusting a supplied review queue.
    review=build_review(bom,evidence)
    if not isinstance(approval,dict) or approval.get("format")!="qryptoe-pcde-plan-approval/0.1":
        raise ValueError("Unexpected approval format")
    if approval.get("review_sha256")!=digest(review):
        raise ValueError("Approval does not bind current review content")
    if not nonempty(approval.get("approved_by")) or not nonempty(approval.get("approval_basis")):
        raise ValueError("Explicit approver and basis required")
    approved_on=_date(approval.get("approved_on"),"approved_on")
    plan=approval.get("plan")
    sequence=sequence_plan(inspect_bom(bom),plan)
    tasks={t["id"]:t for t in sequence["tasks"]}
    if not tasks:
        raise ValueError("Explicit nonempty plan required")
    reviews={r["id"]:r for r in review["reviews"]}
    decisions=approval.get("review_decisions")
    if not isinstance(decisions,list):
        raise ValueError("Review decisions must be an array")
    seen={}
    linked=set()
    for row in decisions:
        if not isinstance(row,dict) or set(row)!={"review_id","disposition","task_ids","basis"}:
            raise ValueError("Invalid review decision")
        rid=row["review_id"]
        if not isinstance(rid,str) or rid not in reviews or rid in seen:
            raise ValueError("Unknown or duplicate review decision")
        disposition=row["disposition"]
        if disposition not in ("linked_to_plan","deferred","out_of_scope") or not nonempty(row["basis"]):
            raise ValueError("Decision requires recognized disposition and basis")
        ids=row["task_ids"]
        if not isinstance(ids,list) or any(not isinstance(x,str) or x not in tasks for x in ids) or len(ids)!=len(set(ids)):
            raise ValueError("Unknown or duplicate task reference")
        if (disposition=="linked_to_plan")!=bool(ids):
            raise ValueError("Only linked decisions may name tasks")
        refs=set(reviews[rid]["crypto_asset_refs"])
        if refs and ids and not refs.issubset({a for tid in ids for a in tasks[tid]["asset_refs"]}):
            raise ValueError("Linked tasks must cover the review's explicit asset refs")
        linked.update(ids)
        seen[rid]={**row,"task_ids":sorted(ids)}
    if linked!=set(tasks):
        raise ValueError("Every explicit task must link to a review decision")
    unresolved=sorted(set(reviews)-set(seen))
    deferred=sorted(rid for rid,row in seen.items() if row["disposition"]=="deferred")
    excluded=sorted(rid for rid,row in seen.items() if row["disposition"]=="out_of_scope")
    assumptions=approval.get("assumptions")
    forecast=None
    if assumptions is not None:
        if not isinstance(assumptions,dict):
            raise ValueError("Assumptions must be an object")
        if _date(assumptions.get("as_of"),"as_of")<approved_on:
            raise ValueError("Forecast as_of precedes asserted approval")
        forecast=forecast_plan(sequence,assumptions)
    return {"format":"qryptoe-pcde-approved-handoff/0.1",
            "review_sha256":digest(review),"approval_sha256":digest(approval),
            "cbom_canonical_json_sha256":digest(bom),"plan_sha256":digest(plan),
            "approval":{"approved_by":approval["approved_by"],"approved_on":approved_on.isoformat(),
                        "basis":approval["approval_basis"],"status":"local_assertion_not_authenticated"},
            "review_decisions":[seen[k] for k in sorted(seen)],
            "unresolved_review_ids":unresolved,"deferred_review_ids":deferred,"out_of_scope_review_ids":excluded,
            "scope_status":"open_review_work" if unresolved or deferred else "all_reviews_dispositioned_not_verified",
            "sequence":sequence,"forecast":forecast,
            "forecast_scope":"explicit_plan_only_not_enterprise_readiness",
            "limitations":["Local approval assertions are not authenticated or independently verified.",
                           "Links do not establish resolution, operational use or mitigation effectiveness.",
                           "Unresolved, deferred and excluded review work may change completion.",
                           "Forecasts are conditional on explicit assumptions; no missing estimates invented."]}

def main():
    p=argparse.ArgumentParser(description="Validate explicit review-to-plan approval and conditional forecast")
    p.add_argument("bom",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("approval",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        result=handoff(*(read_document(x) for x in (a.bom,a.evidence,a.approval)))
        if a.output.is_symlink() or a.output.resolve() in {x.resolve() for x in (a.bom,a.evidence,a.approval)}:
            raise ValueError("Output must be distinct")
        with open_private_output(a.output) as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write("\n")
    except (ValueError,OSError,TypeError,KeyError,RecursionError) as exc:
        print("Handoff error: "+type(exc).__name__,file=sys.stderr)
        return 2
    print(json.dumps({"scope_status":result["scope_status"],"forecast_present":result["forecast"] is not None}))
    return 0
if __name__=="__main__":
    raise SystemExit(main())
