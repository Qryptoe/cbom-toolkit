import copy
import unittest
from qryptoe_pcde.qm50_schedule_search import optimize_multi,verify_schedule
from tools.benchmark_qm50_scalable import chain_fixture,window_fixture,benchmark
from tools.qualify_pcde_schedule import sequence,task,assumptions,estimate

class QM50ScalableTests(unittest.TestCase):
    def test_large_chain_matches_lower_bound(self):
        s,a,c,r,h=chain_fixture(30)
        out=optimize_multi(s,a,"baseline",c,r,h)
        self.assertEqual((out["baseline_completion_days"],out["completion_days"]),(240,150))
        self.assertTrue(out["optimality_proven"])

    def test_tight_windows_recovered(self):
        s,a,c,r,h=window_fixture(50)
        out=optimize_multi(s,a,"baseline",c,r,h)
        self.assertIsNone(out["baseline_completion_days"])
        self.assertEqual(out["completion_days"],250)
        self.assertIsNone(out["reduction_percent"])

    def test_invalid_schedule_rejected(self):
        s,a,c,r,h=chain_fixture(5)
        out=optimize_multi(s,a,"baseline",c,r,h)
        rows=copy.deepcopy(out["tasks"])
        rows[0]["finish_offset_days"]+=1
        self.assertFalse(verify_schedule(rows,s,a,"baseline",c,r,h,out["completion_days"]))

    def test_repeatable_and_unchanged_inputs(self):
        s,a,c,r,h=chain_fixture(5)
        old=copy.deepcopy((s,a,c,r,h))
        self.assertEqual(optimize_multi(s,a,"baseline",c,r,h),optimize_multi(s,a,"baseline",c,r,h))
        self.assertEqual((s,a,c,r,h),old)

    def test_missing_estimates_remain_unknown(self):
        s,a,c,r,h=chain_fixture(5)
        del a["durations"]["000_a"]
        out=optimize_multi(s,a,"baseline",c,r,h)
        self.assertIsNone(out["completion_days"])
        self.assertEqual(out["status"],"missing_schedule_estimates")

    def test_resource_energy_proof(self):
        s,a,c,r,h=chain_fixture(5)
        c["staff"]=[0]*h
        out=optimize_multi(s,a,"baseline",c,r,h)
        self.assertTrue(out["infeasibility_proven_within_horizon"])
        self.assertIsNone(out["completion_days"])

    def test_unknown_does_not_become_impossible(self):
        s,a,c,r,h=chain_fixture(5)
        r["000_a"]=({"staff":1},[])
        out=optimize_multi(s,a,"baseline",c,r,h)
        self.assertIsNone(out["completion_days"])
        self.assertFalse(out["infeasibility_proven_within_horizon"])

    def test_full_benchmark(self):
        result=benchmark()
        self.assertEqual(len(result["results"]),6)
        self.assertLessEqual(result["integrated_new_sum_days"],result["integrated_previous_sum_days"])
