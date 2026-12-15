import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.intervention import evaluate
from qryptoe_pcde.readiness import digest

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class InterventionTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_intervention import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bom,self.evidence,self.approval,self.proposal=fixture(Path(self.tmp.name))
    def run_analysis(self):
        return evaluate(self.bom,self.evidence,self.approval,self.proposal)
    def rebind(self):
        self.proposal["approval_sha256"]=digest(self.approval)
    def test_rank_and_preserve_baseline(self):
        before=digest(self.approval)
        r=self.run_analysis()
        self.assertEqual([x["baseline_days_saved"] for x in r["option_summary"]],[8,5,3,0])
        self.assertEqual([x["pessimistic_remaining_overrun_days"] for x in r["option_summary"]],[7,11,17,21])
        self.assertEqual(before,digest(self.approval))
        self.assertTrue(all(x["approval_status"]=="proposed_not_approved" for x in r["option_summary"]))
        self.assertEqual(r["scope_status"],"open_review_work")
    def test_stale_proposal(self):
        self.approval["approval_basis"]="Changed basis"
        with self.assertRaises(ValueError):self.run_analysis()
    def test_stale_evidence(self):
        self.evidence["limitations"]="Changed evidence"
        with self.assertRaises(ValueError):self.run_analysis()
    def test_missing_proposer(self):
        self.proposal["proposed_by"]=""
        with self.assertRaises(ValueError):self.run_analysis()
    def test_no_approved_assumptions(self):
        self.approval.pop("assumptions")
        self.rebind()
        with self.assertRaises(ValueError):self.run_analysis()
    def test_unknown_completion_stays_unknown(self):
        self.approval["assumptions"]["durations"].pop("review")
        self.rebind()
        r=self.run_analysis()
        self.assertTrue(all(x["baseline_days_saved"] is None and x["baseline_effect"]=="indeterminate" for x in r["option_summary"]))
    def test_unknown_estimate_rejected(self):
        self.approval["assumptions"]["durations"].pop("test")
        self.rebind()
        with self.assertRaises(ValueError):self.run_analysis()
    def test_increasing_duration_rejected(self):
        self.proposal["options"]["interventions"][0]["durations"]["test"]["pessimistic"]=99
        with self.assertRaises(ValueError):self.run_analysis()
    def test_cannot_modify_prerequisites(self):
        self.proposal["options"]["interventions"][0]["prerequisites"]=[]
        with self.assertRaises(ValueError):self.run_analysis()
