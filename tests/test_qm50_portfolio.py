import copy
import unittest
from qryptoe_pcde.qm50_portfolio import compare_portfolios
from tools.benchmark_qm50_portfolio import fixture,benchmark

class QM50PortfolioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model=fixture()
        cls.result=compare_portfolios(cls.model)
        cls.rows={tuple(r["option_ids"]):r for r in cls.result["results"]}

    def test_full_portfolio(self):
        r=self.result
        self.assertEqual(r["portfolio_count"],64)
        self.assertEqual(r["baseline"]["completion_days"],31)
        self.assertEqual(r["best_modeled_portfolio"]["option_ids"],["fast"])
        self.assertEqual(r["best_modeled_portfolio"]["completion_days"],13)
        self.assertGreater(r["reduction_percent"],50)

    def test_overlapping_options_excluded(self):
        self.assertEqual(self.rows[("fast","left")]["status"],"overlapping_coverage_unresolved")

    def test_disjoint_options_preserve_scope(self):
        r=self.rows[("left","right")]
        self.assertEqual(r["status"],"modeled_feasible")
        self.assertEqual(r["covered_apps"],10)
        self.assertEqual(r["validation_task_count"],10)
        self.assertEqual(r["cost_minor"],160000)

    def test_budget_enforced(self):
        self.assertEqual(self.rows[("costly",)]["status"],"over_budget")

    def test_unresolved_coverage_excluded(self):
        self.assertEqual(self.rows[("unresolved",)]["status"],"coverage_unresolved")

    def test_missing_cost_or_gate_excluded(self):
        for field in ("cost_minor","vendor_release_day"):
            m=fixture()
            m["options"]=[m["options"][0]]
            m["options"][0][field]=None
            self.assertEqual(compare_portfolios(m)["results"][1]["status"],"missing_assumptions")

    def test_slow_option_does_not_replace_baseline(self):
        r=benchmark()["results"][2]
        self.assertEqual(r["selected_options"],[])
        self.assertEqual(r["reduction_percent"],0)

    def test_no_mutation_or_execution_authority(self):
        m=copy.deepcopy(self.model)
        r=compare_portfolios(m)
        self.assertEqual(m,self.model)
        self.assertFalse(r["execution_authorized"])
        self.assertEqual(r["equivalence"],"synthetic_assumption_not_verified")

    def test_invalid_scope_rejected(self):
        m=fixture()
        m["options"][0]["coverage"].append("not_in_scope")
        with self.assertRaises(ValueError):
            compare_portfolios(m)

    def test_infeasible_baseline_no_percent_claim(self):
        m=fixture()
        m["budget_limit_minor"]=130000
        r=compare_portfolios(m)
        self.assertEqual(r["baseline"]["status"],"over_budget")
        self.assertEqual(r["best_modeled_portfolio"]["option_ids"],["fast"])
        self.assertIsNone(r["reduction_percent"])
