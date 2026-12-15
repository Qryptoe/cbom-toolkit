import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.current_selection import select_current

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class CurrentSelectionTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_current_selection import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.args=fixture(Path(self.tmp.name))
    def run_selection(self):
        return select_current(*self.args)
    def test_cost_ranking_and_scope(self):
        before=[digest(x) for x in self.args]
        r=self.run_selection()
        self.assertEqual(r["qualified_option_ids"],["alternative","higher_acceleration"])
        self.assertEqual(r["selected"]["cost_minor"],122000)
        self.assertEqual(r["selected"]["worst_slack_days"],3)
        self.assertEqual(r["selected"]["scenarios"]["pessimistic"]["completion_days"],17)
        self.assertEqual(r["selected"]["scenarios"]["pessimistic"]["days_recovered_vs_resource_screened_current"],29)
        self.assertEqual(r["scope_status"],"open_review_work")
        self.assertEqual(before,[digest(x) for x in self.args])
    def test_blackout_excludes_both(self):
        self.args[-1]["resources"]["change_team"]["blackouts"]=[[8,10]]
        r=self.run_selection()
        self.assertIsNone(r["selected"])
        self.assertEqual(r["status"],"no_qualifying_option_found")
    def test_missing_cost(self):
        self.args[-1]["budget"]["incremental_option_minor"]["alternative"]=None
        r=self.run_selection()
        self.assertEqual(r["selected"]["option_id"],"higher_acceleration")
        self.assertEqual(r["indeterminate_count"],1)
    def test_budget_limit(self):
        self.args[-1]["budget"]["limit_minor"]=121999
        self.assertIsNone(self.run_selection()["selected"])
    def test_missing_baseline_cost(self):
        self.args[-1]["budget"]["baseline_remaining_minor"]=None
        r=self.run_selection()
        self.assertEqual(r["status"],"indeterminate_no_qualifying_option_found")
    def test_stale_model(self):
        self.args[-1]["recovery_sha256"]="wrong"
        with self.assertRaises(ValueError):self.run_selection()
    def test_wrong_calendar_origin(self):
        self.args[-1]["as_of"]="2026-12-15"
        with self.assertRaises(ValueError):self.run_selection()
    def test_completed_task_not_in_resource_model(self):
        self.args[-1]["tasks"]["review"]={"demand":{},"execution_windows":None}
        with self.assertRaises(ValueError):self.run_selection()
    def test_no_slot_indeterminate(self):
        self.args[-1]["tasks"]["pilot"]["execution_windows"]=[[0,1]]
        r=self.run_selection()
        self.assertEqual(r["status"],"indeterminate_no_qualifying_option_found")
        self.assertIsNone(r["selected"])
