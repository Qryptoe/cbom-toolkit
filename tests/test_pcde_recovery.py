import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.recovery import recovery
from qryptoe_pcde.readiness import digest

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_recovery import recovery_fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bom,self.evidence,self.approval,self.proposal,self.search=recovery_fixture(Path(self.tmp.name))
    def run_recovery(self):
        return recovery(self.bom,self.evidence,self.approval,self.proposal,self.search)
    def test_three_changes_recover_deadline(self):
        before=digest(self.approval)
        r=self.run_recovery()
        self.assertEqual(r["evaluated_count"],7)
        self.assertEqual(r["minimum_option_count_in_successful_portfolios"],3)
        self.assertEqual(r["portfolios"][0]["completion_days"]["pessimistic"],30)
        self.assertEqual(r["scope_status"],"open_review_work")
        self.assertEqual(before,digest(self.approval))
    def test_undeclared_pairs_excluded(self):
        self.search["compatible_pairs"]=[]
        r=self.run_recovery()
        self.assertEqual(r["evaluated_count"],3)
        self.assertEqual(r["skipped_counts"]["compatibility_not_declared"],4)
        self.assertEqual(r["status"],"no_recovery_in_searched_options")
    def test_max_size(self):
        self.search["max_combination_size"]=2
        r=self.run_recovery()
        self.assertEqual(r["evaluated_count"],6)
        self.assertEqual(r["status"],"no_recovery_in_searched_options")
        self.assertEqual(r["portfolios"][0]["completion_days"]["pessimistic"],31)
    def test_overlapping_gate_not_merged(self):
        self.search["eligible_option_ids"]=["approval_expedited","approval_earlier"]
        self.search["compatible_pairs"]=[["approval_expedited","approval_earlier"]]
        r=self.run_recovery()
        self.assertEqual(r["evaluated_count"],2)
        self.assertEqual(r["skipped_counts"]["overlapping_estimate_targets"],1)
    def test_stale_search(self):
        self.proposal["proposal_basis"]="Changed"
        with self.assertRaises(ValueError):self.run_recovery()
    def test_no_deadline(self):
        self.approval["assumptions"].pop("deadline")
        self.approval["assumptions"].pop("deadline_source")
        self.proposal["approval_sha256"]=digest(self.approval)
        self.search["proposal_sha256"]=digest(self.proposal)
        with self.assertRaises(ValueError):self.run_recovery()
    def test_unknown_schedule(self):
        self.approval["assumptions"]["durations"].pop("review")
        self.proposal["approval_sha256"]=digest(self.approval)
        self.search["proposal_sha256"]=digest(self.proposal)
        r=self.run_recovery()
        self.assertEqual(r["status"],"indeterminate")
        self.assertTrue(all(p["completion_days"]["pessimistic"] is None for p in r["portfolios"]))
    def test_invalid_size(self):
        self.search["max_combination_size"]=4
        with self.assertRaises(ValueError):self.run_recovery()
    def test_duplicate_pair(self):
        self.search["compatible_pairs"].append(list(reversed(self.search["compatible_pairs"][0])))
        with self.assertRaises(ValueError):self.run_recovery()
