import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.resources import evaluate_resources,schedule

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class ResourceTests(unittest.TestCase):
    def setUp(self):
        from tools.check_pcde_resources import fixture
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.args=fixture(Path(self.tmp.name))
    def run_model(self):
        from tools.check_pcde_resources import triple
        return triple(evaluate_resources(*self.args))
    def test_recovered_schedule(self):
        row=self.run_model()
        self.assertEqual(row["status"],"within_modeled_constraints")
        self.assertEqual(row["cost_minor"],130000)
        self.assertEqual(row["scenarios"]["pessimistic"]["completion_days"],30)
    def test_blackout(self):
        self.args[-1]["resources"]["change_team"]["blackouts"]=[[18,20]]
        row=self.run_model()
        self.assertEqual(row["status"],"modeled_deadline_overrun")
        self.assertEqual(row["scenarios"]["pessimistic"]["completion_days"],32)
    def test_budget(self):
        self.args[-1]["budget"]["limit_minor"]=125000
        self.assertEqual(self.run_model()["status"],"over_stated_budget")
    def test_unknown_cost(self):
        self.args[-1]["budget"]["baseline_remaining_minor"]=None
        self.assertEqual(self.run_model()["status"],"indeterminate")
    def test_no_slot_is_not_infeasibility_proof(self):
        self.args[-1]["tasks"]["pilot"]["execution_windows"]=[[0,1]]
        row=self.run_model()
        self.assertEqual(row["status"],"indeterminate")
        self.assertEqual(row["scenarios"]["pessimistic"]["status"],"no_slot_found_by_bounded_heuristic")
    def test_stale_model(self):
        self.args[-1]["search_sha256"]="wrong"
        with self.assertRaises(ValueError):self.run_model()
    def test_missing_demand(self):
        del self.args[-1]["tasks"]["pilot"]
        with self.assertRaises(ValueError):self.run_model()
    def test_bad_blackout(self):
        self.args[-1]["resources"]["engineer"]["blackouts"]=[[0,5],[4,6]]
        with self.assertRaises(ValueError):self.run_model()

class SchedulerTests(unittest.TestCase):
    def test_parallel_tasks_compete_for_one_resource(self):
        from tools.check_pcde_intervention import estimate
        seq={"tasks":[{"id":tid,"status":"pending","prerequisites":[],"external_blockers":[]} for tid in ("a","b")],
             "unmapped_review_candidates":[],"inventory_gaps":{}}
        assumptions={"format":"qryptoe-duration-assumptions/0.1","as_of":"2026-12-15",
                     "durations":{"a":estimate(3,3,3),"b":estimate(3,3,3)}}
        rules={tid:({"staff":1},[(0,10)]) for tid in ("a","b")}
        one=schedule(seq,assumptions,"baseline",{"staff":[1]*10},rules,10)
        two=schedule(seq,assumptions,"baseline",{"staff":[2]*10},rules,10)
        self.assertEqual(one["completion_days"],6)
        self.assertEqual(two["completion_days"],3)
        self.assertEqual(one["tasks"][1]["resource_or_window_wait_days"],3)
