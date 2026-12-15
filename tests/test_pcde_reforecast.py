import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.reforecast import reforecast
from qryptoe_pcde.readiness import digest

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class ReforecastTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_reforecast import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.args=fixture(Path(self.tmp.name))
    def run_snapshot(self):
        return reforecast(*self.args)
    def test_remaining_and_variance(self):
        before=digest(self.args[2])
        r=self.run_snapshot()
        self.assertEqual(r["elapsed_days"],10)
        self.assertEqual(r["comparisons"]["baseline"]["remaining_days"],25)
        self.assertEqual(r["comparisons"]["baseline"]["completion_variance_days"],5)
        self.assertEqual(r["comparisons"]["baseline"]["current_deadline_slack_days"],-5)
        self.assertEqual(r["reported_completed_task_ids"],["review"])
        self.assertEqual(r["reported_in_progress_task_ids"],["test"])
        self.assertEqual(before,digest(self.args[2]))
        self.assertEqual(r["resource_screening_status"],"requires_new_as_of_aligned_resource_model")
    def test_missing_gate_unknown(self):
        self.args[-1]["gates"]["pilot"]["approval"]["remaining_release_offset"]=None
        r=self.run_snapshot()
        self.assertTrue(all(x["current_completion_date"] is None for x in r["comparisons"].values()))
    def test_missing_duration_unknown(self):
        self.args[-1]["tasks"]["test"]["remaining_duration"]=None
        r=self.run_snapshot()
        self.assertTrue(all(x["current_completion_date"] is None for x in r["comparisons"].values()))
    def test_stale_snapshot(self):
        self.args[-1]["approval_sha256"]="wrong"
        with self.assertRaises(ValueError):self.run_snapshot()
    def test_missing_task(self):
        self.args[-1]["tasks"].pop("test")
        with self.assertRaises(ValueError):self.run_snapshot()
    def test_missing_gate(self):
        self.args[-1]["gates"].pop("pilot")
        with self.assertRaises(ValueError):self.run_snapshot()
    def test_actual_precedence(self):
        self.args[-1]["tasks"]["test"]["started_on"]="2026-12-19"
        with self.assertRaises(ValueError):self.run_snapshot()
    def test_actual_gate_precedence(self):
        self.args[-1]["tasks"]["test"].update(status="complete",completed_on="2026-12-23",remaining_duration=None)
        self.args[-1]["tasks"]["pilot"].update(status="in_progress",started_on="2026-12-24")
        with self.assertRaises(ValueError):self.run_snapshot()
    def test_deadline_extension_preserves_original_target(self):
        self.args[-1]["deadline_override"]={"deadline":"2027-01-24","source":"Synthetic extension","basis":"Explicit"}
        r=self.run_snapshot()
        self.assertEqual(r["comparisons"]["baseline"]["current_deadline_slack_days"],5)
        self.assertEqual(r["comparisons"]["baseline"]["original_deadline_slack_days"],-5)
    def test_actual_finish_separate_from_snapshot_date(self):
        snap=self.args[-1]
        snap["as_of"]="2027-01-20"
        snap["tasks"]["test"].update(status="complete",completed_on="2026-12-28",remaining_duration=None)
        snap["tasks"]["pilot"].update(status="complete",started_on="2026-12-30",completed_on="2027-01-09",remaining_duration=None)
        snap["gates"]["pilot"]["approval"].update(status="released",released_on="2026-12-30",remaining_release_offset=None)
        r=self.run_snapshot()
        self.assertEqual(r["reported_actual_completion_date"],"2027-01-09")
        self.assertEqual(r["comparisons"]["baseline"]["current_deadline_slack_days"],5)
        self.assertEqual(r["comparisons"]["baseline"]["remaining_days"],0)
    def test_snapshot_before_baseline(self):
        self.args[-1]["as_of"]="2026-12-14"
        with self.assertRaises(ValueError):self.run_snapshot()
