import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.export import discover
from qryptoe_pcde.readiness import build_review,digest
from qryptoe_pcde.handoff import handoff

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        (root/"a.py").write_text("RSA TLS")
        self.bom,self.evidence=discover(root,1)
        review=build_review(self.bom,self.evidence)
        row=next(r for r in review["reviews"] if r["crypto_asset_refs"])
        ref=row["crypto_asset_refs"][0]
        self.approval={"format":"qryptoe-pcde-plan-approval/0.1",
                       "review_sha256":digest(review),"approved_by":"Synthetic planner",
                       "approved_on":"2026-12-15","approval_basis":"Synthetic exercise",
                       "review_decisions":[{"review_id":row["id"],"disposition":"linked_to_plan",
                                            "task_ids":["confirm"],"basis":"Explicit synthetic scope"}],
                       "plan":{"format":"qryptoe-migration-plan/0.1","tasks":[
                           {"id":"confirm","title":"Confirm role","asset_refs":[ref]}]},
                       "assumptions":{"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15",
                                      "deadline":"2026-12-20","deadline_source":"Synthetic exercise",
                                      "durations":{"confirm":{"optimistic":2,"baseline":5,"pessimistic":8,
                                                                "basis":"Synthetic estimates"}}}}
    def run_handoff(self):
        return handoff(self.bom,self.evidence,self.approval)
    def test_scope_and_deadline(self):
        r=self.run_handoff()
        self.assertEqual(r["scope_status"],"open_review_work")
        self.assertTrue(r["unresolved_review_ids"])
        self.assertEqual(r["forecast_scope"],"explicit_plan_only_not_enterprise_readiness")
        self.assertEqual([r["forecast"]["scenarios"][k]["completion_days"] for k in ("optimistic","baseline","pessimistic")],[2,5,8])
        self.assertEqual(r["approval"]["status"],"local_assertion_not_authenticated")
    def test_stale_evidence_binding(self):
        self.evidence["limitations"]="changed"
        with self.assertRaises(ValueError):self.run_handoff()
    def test_missing_approval(self):
        self.approval["approved_by"]=""
        with self.assertRaises(ValueError):self.run_handoff()
    def test_unlinked_task(self):
        self.approval["plan"]["tasks"].append({"id":"extra","title":"Unlinked"})
        with self.assertRaises(ValueError):self.run_handoff()
    def test_wrong_asset_reference(self):
        self.approval["plan"]["tasks"][0]["asset_refs"]=[]
        with self.assertRaises(ValueError):self.run_handoff()
    def test_duplicate_decision(self):
        self.approval["review_decisions"].append(copy.deepcopy(self.approval["review_decisions"][0]))
        with self.assertRaises(ValueError):self.run_handoff()
    def test_missing_estimate_stays_unknown(self):
        self.approval["assumptions"]["durations"]={}
        r=self.run_handoff()
        self.assertTrue(all(s["completion_days"] is None for s in r["forecast"]["scenarios"].values()))
    def test_no_assumptions_no_forecast(self):
        self.approval.pop("assumptions")
        self.assertIsNone(self.run_handoff()["forecast"])
    def test_forecast_before_approval_rejected(self):
        self.approval["assumptions"]["as_of"]="2026-12-14"
        with self.assertRaises(ValueError):self.run_handoff()
    def test_cycle_rejected(self):
        self.approval["plan"]["tasks"][0]["prerequisites"]=["confirm"]
        with self.assertRaises(ValueError):self.run_handoff()
