import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.selection import select

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class SelectionTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_selection import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.args=fixture(Path(self.tmp.name))
    def run_selection(self):
        return select(*self.args)
    def rebind(self):
        self.args[-1]["resource_model_sha256"]=digest(self.args[-2])
    def test_cost_rank_and_frontier(self):
        before=digest(self.args[2])
        r=self.run_selection()
        self.assertEqual(r["selected"]["option_ids"],["approval_expedited","pilot_alternative"])
        self.assertEqual(r["selected"]["cost_minor"],122000)
        self.assertEqual(r["selected"]["worst_modeled_slack_days"],1)
        self.assertEqual([x["cost_minor"] for x in r["cost_slack_frontier"]],[122000,127000])
        self.assertEqual(before,digest(self.args[2]))
        self.assertEqual(r["scope_status"],"open_review_work")
    def test_minimum_buffer(self):
        self.args[-1]["minimum_slack_days"]=2
        r=self.run_selection()
        self.assertEqual(r["selected"]["cost_minor"],127000)
        self.assertEqual(r["selected"]["worst_modeled_slack_days"],2)
    def test_no_qualified_buffer(self):
        self.args[-1]["minimum_slack_days"]=3
        r=self.run_selection()
        self.assertIsNone(r["selected"])
        self.assertEqual(r["status"],"no_qualified_portfolio_found")
    def test_budget_exclusion(self):
        self.args[-2]["budget"]["limit_minor"]=121999
        self.rebind()
        self.assertIsNone(self.run_selection()["selected"])
    def test_unknown_alternative_not_ranked(self):
        self.args[-2]["budget"]["incremental_option_minor"]["pilot_alternative"]=None
        self.rebind()
        r=self.run_selection()
        self.assertEqual(r["selected"]["cost_minor"],130000)
        self.assertGreater(r["indeterminate_count"],0)
    def test_unknown_baseline_cost(self):
        self.args[-2]["budget"]["baseline_remaining_minor"]=None
        self.rebind()
        r=self.run_selection()
        self.assertIsNone(r["selected"])
        self.assertEqual(r["status"],"indeterminate_no_qualified_portfolio_found")
    def test_baseline_can_win(self):
        self.args[2]["assumptions"]["deadline"]="2027-02-15"
        self.args[3]["approval_sha256"]=digest(self.args[2])
        self.args[4]["proposal_sha256"]=digest(self.args[3])
        self.args[5]["search_sha256"]=digest(self.args[4])
        self.rebind()
        r=self.run_selection()
        self.assertEqual(r["selected"]["option_ids"],[])
        self.assertEqual(r["selected"]["cost_minor"],100000)
    def test_stale_policy(self):
        self.args[-2]["basis"]="Changed"
        with self.assertRaises(ValueError):self.run_selection()
    def test_invalid_buffer(self):
        self.args[-1]["minimum_slack_days"]=-1
        with self.assertRaises(ValueError):self.run_selection()
