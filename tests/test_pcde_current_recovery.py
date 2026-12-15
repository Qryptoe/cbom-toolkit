import importlib.util
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from qryptoe_pcde.current_recovery import recover_current
from qryptoe_pcde.early_warning import assess
from qryptoe_pcde.readiness import digest

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class CurrentRecoveryTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_current_recovery import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.args=fixture(Path(self.tmp.name))
    def run_recovery(self,previous=None):
        return recover_current(*self.args,previous=previous)
    def rebind(self,previous=None):
        self.args[-1]["snapshot_sha256"]=digest(self.args[3])
        self.args[-1]["warning_sha256"]=digest(assess(*self.args[:-1],previous=previous))
    def test_recovery_and_contingency(self):
        before=[digest(x) for x in self.args]
        r=self.run_recovery()
        self.assertEqual(r["qualified_option_ids"],["higher_acceleration"])
        self.assertEqual(r["options"][0]["worst_slack_days"],4)
        self.assertEqual(r["options"][1]["status"],"within_deadline_below_contingency_policy")
        self.assertEqual(r["options"][0]["scenarios"]["pessimistic"]["days_recovered"],30)
        self.assertEqual(before,[digest(x) for x in self.args])
        self.assertTrue(all(o["resource_status"]=="not_rescreened" for o in r["options"]))
    def test_stale_snapshot(self):
        self.args[3]["basis"]="Changed"
        with self.assertRaises(ValueError):self.run_recovery()
    def test_stale_policy(self):
        self.args[4]["minimum_slack_days"]=1
        with self.assertRaises(ValueError):self.run_recovery()
    def test_completed_task_cannot_change(self):
        self.args[-1]["options"]["interventions"][0]["durations"]={"review":{"optimistic":0,"baseline":0,"pessimistic":0,"basis":"Invalid"}}
        with self.assertRaises(ValueError):self.run_recovery()
    def test_released_gate_cannot_change(self):
        self.args[3]["gates"]["pilot"]["approval"].update(status="released",released_on="2026-12-25",remaining_release_offset=None)
        self.rebind()
        with self.assertRaises(ValueError):self.run_recovery()
    def test_missing_estimates_unknown(self):
        self.args[3]["tasks"]["test"]["remaining_duration"]=None
        self.rebind()
        r=self.run_recovery()
        self.assertEqual(r["status"],"indeterminate")
        self.assertEqual(r["qualified_option_ids"],[])
        self.assertTrue(all(o["worst_slack_days"] is None for o in r["options"]))
    def test_deadline_extension_retains_original(self):
        self.args[3]["deadline_override"]={"deadline":"2027-01-24","source":"Synthetic extension","basis":"Explicit"}
        self.rebind()
        r=self.run_recovery()
        row=next(o for o in r["options"] if o["id"]=="combined")["scenarios"]["pessimistic"]
        self.assertEqual(row["current_deadline_slack_days"],11)
        self.assertEqual(row["original_deadline_slack_days"],1)
    def test_conflicting_history_rejected(self):
        prior=deepcopy(self.args[3])
        prior["as_of"]="2026-12-24"
        prior["tasks"]["review"]["started_on"]="2026-12-16"
        self.rebind(prior)
        with self.assertRaises(ValueError):self.run_recovery(prior)
    def test_policy_buffer(self):
        self.args[4]["minimum_slack_days"]=5
        self.rebind()
        self.assertEqual(self.run_recovery()["status"],"no_qualifying_recovery_option_found")
