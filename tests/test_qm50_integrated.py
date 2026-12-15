import unittest
from tools.benchmark_qm50_integrated import CASES,build,benchmark,compare,evaluate

class QM50IntegratedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=benchmark()
        cls.rows={r["case"]:r for r in cls.report["results"]}

    def test_all_candidates_and_controls_retained(self):
        self.assertEqual(self.report["case_count"],7)
        self.assertEqual(self.report["candidate_count"],112)
        for r in self.rows.values():
            self.assertEqual(r["acceptance_tasks"],10)
            self.assertTrue(r["same_acceptance_requirements"])
            self.assertTrue(r["same_budget_and_resource_limits"])

    def test_favorable_case_reaches_target(self):
        self.assertGreaterEqual(self.rows["shared_ready"]["selected"]["reduction_percent"],50)

    def test_unfavorable_cases_keep_fallback(self):
        for r in self.rows.values():
            self.assertLessEqual(r["selected"]["completion_days"],r["baseline"]["completion_days"])
        self.assertNotIn("shared_remediation",self.rows["vendor_unknown"]["selected"]["features"])

    def test_early_vendor_only_when_known(self):
        c=next(c for c in CASES if c["name"]=="vendor_unknown")
        seq,*_=build(c,("shared_remediation","early_vendor"))
        request=next(t for t in seq["tasks"] if t["id"]=="vendor_request")
        self.assertEqual(request["prerequisites"],["review_scope"])
        c=next(c for c in CASES if c["name"]=="vendor_gated")
        seq,*_=build(c,("shared_remediation","early_vendor"))
        request=next(t for t in seq["tasks"] if t["id"]=="vendor_request")
        self.assertEqual(request["prerequisites"],[])
        self.assertGreater(self.rows["vendor_gated"]["selected"]["reduction_percent"],0)

    def test_budget_exclusion(self):
        r=self.rows["budget_blocked"]
        self.assertEqual(r["all_enabled"]["status"],"over_budget")
        self.assertNotIn("shared_remediation",r["selected"]["features"])

    def test_unique_no_coverage_no_gain(self):
        self.assertEqual(self.rows["unique_content_no_coverage"]["selected"]["reduction_percent"],0)

    def test_approval_cutover_preserved(self):
        for case in CASES:
            seq,_,_,_,_=build(case,("shared_remediation","early_vendor"))
            approval=next(t for t in seq["tasks"] if t["id"]=="approval")
            self.assertEqual(len(approval["prerequisites"]),case["apps"])
            cutover=next(t for t in seq["tasks"] if t["id"]=="cutover")
            self.assertEqual(cutover["prerequisites"],["approval"])

    def test_no_execution_or_equivalence_claim(self):
        for r in self.rows.values():
            self.assertFalse(r["execution_authorized"])
            self.assertEqual(r["equivalence"],"synthetic_assumption_not_verified")
