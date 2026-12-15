import importlib.util
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from qryptoe_pcde.early_warning import assess

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class WarningTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_early_warning import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.args=fixture(Path(self.tmp.name))
    def run_warning(self,previous=None):
        return assess(*self.args,previous=previous)
    def codes(self,result):
        return {a["code"] for a in result["alerts"]}
    def test_baseline_overrun_critical(self):
        r=self.run_warning()
        self.assertEqual(r["highest_alert_severity"],"critical")
        self.assertIn("current_deadline_overrun",self.codes(r))
        self.assertIn("baseline_completion_deterioration",self.codes(r))
    def test_missing_gate_not_zero(self):
        self.args[3]["gates"]["pilot"]["approval"]["remaining_release_offset"]=None
        r=self.run_warning()
        self.assertIn("completion_indeterminate",self.codes(r))
        self.assertNotIn("current_deadline_overrun",self.codes(r))
    def test_prior_snapshot_absolute_movement(self):
        prior=deepcopy(self.args[3])
        prior["as_of"]="2026-12-24"
        r=self.run_warning(prior)
        self.assertEqual(r["trend"]["completion_movement_days"]["baseline"],1)
        self.assertIn("baseline_completion_moved_later",self.codes(r))
    def test_conflicting_actual_history(self):
        prior=deepcopy(self.args[3])
        prior["as_of"]="2026-12-24"
        prior["tasks"]["review"]["started_on"]="2026-12-16"
        r=self.run_warning(prior)
        self.assertEqual(r["trend"]["status"],"history_requires_reconciliation")
        self.assertIsNone(r["trend"]["completion_movement_days"])
        self.assertIn("progress_history_conflict",self.codes(r))
    def test_equal_snapshot_date_rejected(self):
        with self.assertRaises(ValueError):self.run_warning(deepcopy(self.args[3]))
    def test_deadline_extension(self):
        self.args[3]["deadline_override"]={"deadline":"2027-01-24","source":"Synthetic extension","basis":"Explicit"}
        r=self.run_warning()
        self.assertEqual(r["highest_alert_severity"],"warning")
        self.assertIn("original_deadline_overrun_preserved",self.codes(r))
    def test_low_contingency(self):
        self.args[4]["minimum_slack_days"]=8
        self.assertIn("contingency_below_policy",self.codes(self.run_warning()))
    def test_overdue_with_unknown_completion(self):
        self.args[3]["as_of"]="2027-01-15"
        self.args[3]["gates"]["pilot"]["approval"]["remaining_release_offset"]=None
        r=self.run_warning()
        self.assertEqual(r["highest_alert_severity"],"critical")
        self.assertIn("deadline_passed_with_unfinished_work",self.codes(r))
    def test_policy_binding(self):
        self.args[4]["approval_sha256"]="wrong"
        with self.assertRaises(ValueError):self.run_warning()
    def test_boolean_threshold_rejected(self):
        self.args[4]["minimum_slack_days"]=True
        with self.assertRaises(ValueError):self.run_warning()
    def test_completed_on_time_not_overdue(self):
        snap=self.args[3]
        snap["as_of"]="2027-01-20"
        snap["tasks"]["test"].update(status="complete",completed_on="2026-12-28",remaining_duration=None)
        snap["tasks"]["pilot"].update(status="complete",started_on="2026-12-30",completed_on="2027-01-09",remaining_duration=None)
        snap["gates"]["pilot"]["approval"].update(status="released",released_on="2026-12-30",remaining_release_offset=None)
        r=self.run_warning()
        self.assertNotIn("deadline_passed_with_unfinished_work",self.codes(r))
        self.assertNotIn("current_deadline_overrun",self.codes(r))
        self.assertNotIn("resource_screening_not_current",self.codes(r))
