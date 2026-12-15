import unittest
from tools.benchmark_qm50_compression import benchmark,fixture,compare,CASES


class QM50CompressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=benchmark()
        cls.rows={r["case"]:r for r in cls.report["results"]}

    def test_all_scope_and_validation_preserved(self):
        for r in self.rows.values():
            self.assertEqual(r["baseline"]["acceptance_task_count"],r["inputs"]["apps"])
            self.assertEqual(r["shared"]["acceptance_task_count"],r["inputs"]["apps"])
            self.assertEqual(r["baseline"]["resource_unit_days"]["qa"],r["shared"]["resource_unit_days"]["qa"])
            self.assertTrue(r["same_capacity_and_validation"])

    def test_shared_preparation_and_upgrade_charged(self):
        r=self.rows["medium_shared"]
        self.assertEqual(r["baseline"]["resource_unit_days"]["engineer"],30)
        self.assertEqual(r["shared"]["resource_unit_days"]["engineer"],3)
        self.assertGreater(r["days_saved"],0)

    def test_partial_coverage_preserves_individual_work(self):
        r=self.rows["partial_coverage"]
        self.assertEqual(r["shared"]["resource_unit_days"]["engineer"],51)
        self.assertEqual(r["baseline"]["resource_unit_days"]["engineer"],75)

    def test_vendor_wait_can_reverse_benefit(self):
        self.assertLess(self.rows["vendor_delay"]["days_saved"],0)

    def test_adaptation_overhead_can_reverse_benefit(self):
        self.assertLess(self.rows["adaptation_overhead"]["days_saved"],0)

    def test_no_eligible_coverage_no_gain(self):
        self.assertEqual(self.rows["no_eligible_coverage"]["days_saved"],0)

    def test_invalid_scope_rejected(self):
        with self.assertRaises(ValueError):
            fixture(4,5,3,1,2,0,0,1)

    def test_no_claim_of_operational_equivalence_or_authority(self):
        for r in self.rows.values():
            self.assertFalse(r["execution_authorized"])
            self.assertEqual(r["equivalence"],"synthetic_assumption_not_verified")
            self.assertEqual(r["cost_equivalence"],"not_assessed")
