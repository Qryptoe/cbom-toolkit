"""Synthetic schedule intervention demonstration, with explicit independent alternatives."""
import json
import tempfile
from pathlib import Path
from qryptoe_pcde.export import discover
from qryptoe_pcde.readiness import build_review,digest
from qryptoe_pcde.intervention import evaluate

def estimate(a,b,c):
    return {"optimistic":a,"baseline":b,"pessimistic":c,"basis":"Synthetic planner estimate"}

def fixture(root):
    (root/"service.py").write_text("RSA TLS")
    (root/"nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;")
    bom,evidence=discover(root,1,include_configuration=True)
    review=build_review(bom,evidence)
    row=next(r for r in review["reviews"] if r["crypto_asset_refs"] and
             any(c["bom-ref"]==r["component_ref"] and c["name"]=="RSA (source reference)" for c in bom["components"]))
    ref=row["crypto_asset_refs"][0]
    approval={"format":"qryptoe-pcde-plan-approval/0.1","review_sha256":digest(review),
              "approved_by":"Synthetic planner","approved_on":"2026-12-15","approval_basis":"Synthetic exercise",
              "review_decisions":[{"review_id":row["id"],"disposition":"linked_to_plan","task_ids":["review","test","pilot"],"basis":"Synthetic scope"}],
              "plan":{"format":"qryptoe-migration-plan/0.1","tasks":[
                  {"id":"review","title":"Confirm role","asset_refs":[ref]},
                  {"id":"test","title":"Compatibility test","asset_refs":[ref],"prerequisites":["review"]},
                  {"id":"pilot","title":"Pilot","asset_refs":[ref],"prerequisites":["test"],"external_blockers":["approval"]}]},
              "assumptions":{"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15","deadline":"2027-01-14",
                             "deadline_source":"Synthetic exercise only",
                             "durations":{"review":estimate(2,4,7),"test":estimate(4,8,12),"pilot":estimate(5,10,16)},
                             "gate_release_offsets":{"pilot":{"approval":estimate(10,20,35)}}}}
    earlier={"pilot":{"approval":estimate(8,15,25)}}
    faster={"pilot":estimate(3,7,12)}
    proposal={"format":"qryptoe-pcde-intervention-proposal/0.1","approval_sha256":digest(approval),
              "proposed_by":"Synthetic planner","proposal_basis":"Compare explicit hypothetical estimates",
              "options":{"format":"qryptoe-interventions/0.1","interventions":[
                  {"id":"test_faster","title":"Shorter compatibility test","durations":{"test":estimate(2,4,6)}},
                  {"id":"approval_earlier","title":"Earlier approval estimate","gate_release_offsets":earlier},
                  {"id":"pilot_faster","title":"Shorter pilot","durations":faster},
                  {"id":"combined","title":"Earlier approval and shorter pilot","durations":faster,"gate_release_offsets":earlier}]}}
    return bom,evidence,approval,proposal

def main():
    with tempfile.TemporaryDirectory() as tmp:
        args=fixture(Path(tmp))
        before=digest(args[2])
        result=evaluate(*args)
        expected={"combined":(22,37,8,14),"approval_earlier":(25,41,5,10),
                  "pilot_faster":(27,47,3,4),"test_faster":(30,51,0,0)}
        rows=[]
        for item in result["comparison"]["interventions"]:
            b=item["scenarios"]["baseline"]
            p=item["scenarios"]["pessimistic"]
            observed=(b["revised_completion_days"],p["revised_completion_days"],b["days_saved"],p["days_saved"])
            rows.append({"id":item["id"],"baseline_days":observed[0],"pessimistic_days":observed[1],
                         "baseline_days_saved":observed[2],"pessimistic_days_saved":observed[3],
                         "pessimistic_overrun_days":max(0,-p["revised_deadline_slack_days"]),
                         "passed":observed==expected[item["id"]]})
        passed=(all(r["passed"] for r in rows) and [r["id"] for r in rows]==list(expected)
                and before==digest(args[2]) and result["scope_status"]=="open_review_work"
                and all(o["approval_status"]=="proposed_not_approved" for o in result["option_summary"]))
        print(json.dumps({"passed":passed,"baseline_days":30,"pessimistic_days":51,"deadline_days":30,
                          "options":rows,"baseline_unchanged":before==digest(args[2]),
                          "scope_status":result["scope_status"],
                          "limitations":"Synthetic planner assumptions only. Not a promise of savings or readiness."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
