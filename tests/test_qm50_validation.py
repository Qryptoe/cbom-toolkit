import unittest
from tools.benchmark_qm50_validation import CASES,fixture,graph,benchmark,compare

class QM50ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows={r["case"]:r for r in benchmark()["results"]}

    def test_every_application_keeps_execution(self):
        for r in self.rows.values():
            self.assertEqual(r["acceptance_count"],r["assumptions"]["apps"])
            if r["recipe_reuse"]["status"]=="modeled_feasible":
                self.assertEqual(r["baseline"]["acceptance"],r["recipe_reuse"]["acceptance"])

    def test_preparation_reuse_reduces_qa_work(self):
        r=self.rows["preparation_dominated"]
        self.assertEqual(r["baseline"]["qa_unit_days"],50)
        self.assertEqual(r["recipe_reuse"]["qa_unit_days"],22)
        self.assertGreater(r["reduction_percent"],0)

    def test_qualification_and_local_binding_charged(self):
        seq,a,cap,rules,cost,budget=graph(CASES[0],True)
        self.assertEqual(a["durations"]["qualify_recipe"]["baseline"],2)
        self.assertEqual(cost["qualify_recipe"],20000)
        for t in seq["tasks"]:
            if t["id"].startswith("prepare_validation_"):
                self.assertIn("qualify_recipe",t["prerequisites"])
                self.assertEqual(a["durations"][t["id"]]["baseline"],1)

    def test_partial_eligibility_retains_full_preparation(self):
        r=self.rows["partial_eligibility"]
        self.assertEqual(r["recipe_reuse"]["qa_unit_days"],40)

    def test_unresolved_and_over_budget_excluded(self):
        self.assertEqual(self.rows["unresolved_eligibility"]["recipe_reuse"]["status"],"eligibility_unresolved")
        self.assertEqual(self.rows["budget_blocked"]["recipe_reuse"]["status"],"over_budget")
        self.assertEqual(self.rows["budget_blocked"]["selected"],"baseline")

    def test_overhead_keeps_baseline(self):
        self.assertEqual(self.rows["expensive_qualification"]["selected"],"baseline")
        self.assertEqual(self.rows["execution_dominated"]["selected"],"baseline")

    def test_invalid_scope_rejected(self):
        with self.assertRaises(ValueError):
            compare(fixture("bad",covered=11))

    def test_no_operational_authority(self):
        for r in self.rows.values():
            self.assertFalse(r["execution_authorized"])
            self.assertEqual(r["recipe_equivalence"],"synthetic_assumption_not_verified")
