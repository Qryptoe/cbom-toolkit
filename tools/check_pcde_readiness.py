"""Synthetic handoff from review to explicitly supplied plan and assumptions."""
import json
import tempfile
from pathlib import Path
from qryptoe_pcde.export import discover
from qryptoe_pcde.readiness import build_review
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.planning import sequence_plan
from qryptoe_cbom.forecast import forecast_plan

def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        (root/"service.py").write_text("RSA TLS")
        (root/"nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;")
        bom,e=discover(root,1,include_configuration=True)
        review=build_review(bom,e)
        report=inspect_bom(bom)
        rsa=next(a["bom_ref"] for a in report["assets"] if a["name"]=="RSA (source reference)")
        # Explicit synthetic planner assertions, not derived from observations.
        plan={"format":"qryptoe-migration-plan/0.1","tasks":[
            {"id":"review","title":"Confirm synthetic reference role","asset_refs":[rsa]},
            {"id":"test","title":"Synthetic compatibility test","asset_refs":[rsa],"prerequisites":["review"]},
            {"id":"pilot","title":"Synthetic pilot","asset_refs":[rsa],"prerequisites":["test"],
             "external_blockers":["approval"]}]}
        seq=sequence_plan(report,plan)
        def estimate(a,b,c):
            return {"optimistic":a,"baseline":b,"pessimistic":c,"basis":"Illustrative synthetic planner estimate"}
        assumptions={"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15",
                     "deadline":"2027-01-14","deadline_source":"Synthetic exercise only",
                     "durations":{"review":estimate(2,4,7),"test":estimate(4,8,12),"pilot":estimate(5,10,16)},
                     "gate_release_offsets":{"pilot":{"approval":estimate(10,20,35)}}}
        result=forecast_plan(seq,assumptions)
        missing=forecast_plan(seq,{**assumptions,"durations":{}})
        expected={"optimistic":15,"baseline":30,"pessimistic":51}
        observed={k:v["completion_days"] for k,v in result["scenarios"].items()}
        passed=(review["approved_tasks"]==[] and review["forecast"] is None and observed==expected
                and all(v["completion_days"] is None for v in missing["scenarios"].values()))
        print(json.dumps({"passed":passed,"review_requests":review["review_count"],
                          "approved_tasks_in_review":len(review["approved_tasks"]),
                          "explicit_plan_tasks":seq["task_count"],"expected_days":expected,
                          "observed_days":observed,
                          "deadline_status":{k:v["deadline_status"] for k,v in result["scenarios"].items()},
                          "missing_duration_completion":{k:v["completion_days"] for k,v in missing["scenarios"].items()},
                          "limitations":"Synthetic explicit plan and durations only; no discovery-to-duration inference."},indent=2))
        return 0 if passed else 1
if __name__=="__main__":
    raise SystemExit(main())
