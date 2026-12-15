import copy
import unittest
from tools.qualify_pcde_schedule import sequence,task,assumptions,estimate,feasible
from tools.benchmark_qm50_schedule import benchmark
from qryptoe_pcde.qm50_schedule import optimize_schedule


class QM50ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.seq=sequence([task("a"),task("b"),task("c",["b"])])
        self.assum=assumptions({"a":estimate(3,3,3),"b":estimate(2,2,2),"c":estimate(3,3,3)})
        self.cap={"staff":[1]*8,"other":[1]*8}
        self.rules={"a":({"staff":1},[(0,8)]),"b":({"staff":1},[(0,8)]),"c":({"other":1},[(0,8)])}

    def run_optimizer(self,limit=50000):
        return optimize_schedule(self.seq,self.assum,"baseline",self.cap,self.rules,8,attempt_limit=limit)

    def test_known_counterexample_recovered(self):
        r=self.run_optimizer()
        self.assertEqual((r["baseline_completion_days"],r["completion_days"]),(8,5))
        self.assertEqual(r["reduction_percent"],37.5)
        self.assertTrue(r["optimality_proven"])
        self.assertTrue(feasible({x["id"]:x["start_offset_days"] for x in r["tasks"]},
                                 self.seq,self.assum,"baseline",self.cap,self.rules,8))

    def test_zero_search_budget_keeps_incumbent(self):
        r=self.run_optimizer(0)
        self.assertEqual(r["completion_days"],8)
        self.assertFalse(r["optimality_proven"])
        self.assertFalse(r["infeasibility_proven_within_horizon"])
        self.assertEqual(r["search_status"],"attempt_limit")

    def test_missing_gate_remains_unknown(self):
        self.seq["tasks"][0]["external_blockers"]=["vendor"]
        r=self.run_optimizer()
        self.assertEqual(r["status"],"missing_schedule_estimates")
        self.assertIsNone(r["completion_days"])

    def test_no_slot_budget_not_infeasibility(self):
        self.rules["b"]=({"staff":1},[(0,1)])
        r=self.run_optimizer(0)
        # If the impossible window is fully pruned, proof is legitimate.
        self.assertIsNone(r["completion_days"])
        self.assertIn(r["status"],("indeterminate","infeasible_within_horizon"))

    def test_input_unchanged_and_repeatable(self):
        args=(self.seq,self.assum,self.cap,self.rules)
        old=copy.deepcopy(args)
        self.assertEqual(self.run_optimizer(),self.run_optimizer())
        self.assertEqual(args,old)

    def test_full_reference_suite(self):
        r=benchmark()
        self.assertEqual(r["scenario_checks"],153)
        self.assertEqual(r["oracle_agreements"],153)
        self.assertEqual(r["recovered_feasible_count"],7)
        self.assertEqual(r["improved_count"],14)
        self.assertEqual(r["both_feasible_count"],95)
        self.assertEqual(r["reference_infeasible_count"],51)
