import json
import unittest
from pathlib import Path
from copy import deepcopy
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.planning import sequence_plan
from qryptoe_cbom.interventions import compare_interventions

ROOT = Path(__file__).resolve().parents[1]
def example():
    def load(name):
        return json.loads((ROOT / "examples" / name).read_text())
    return (sequence_plan(inspect_bom(load("synthetic-dependencies.json")),
                          load("synthetic-migration-plan.json")),
            load("synthetic-duration-assumptions.json"),
            load("synthetic-interventions.json"))

def by_id(result, key):
    return next(item for item in result["interventions"] if item["id"] == key)

class InterventionTests(unittest.TestCase):
    def test_expected_results(self):
        r = compare_interventions(*example())
        self.assertEqual([v["id"] for v in r["interventions"]],
                         ["combined","earlier-approval","faster-testing"])
        for key, days, saved in (("combined",24,10),("earlier-approval",29,5),("faster-testing",34,0)):
            b = by_id(r,key)["scenarios"]["baseline"]
            self.assertEqual((b["revised_completion_days"],b["days_saved"]),(days,saved))

    def test_noncritical_acceleration(self):
        r = by_id(compare_interventions(*example()),"faster-testing")
        self.assertEqual(r["scenarios"]["baseline"]["days_saved"],0)

    def test_chain_switch(self):
        r = by_id(compare_interventions(*example()),"earlier-approval")
        self.assertTrue(r["scenarios"]["baseline"]["controlling_chain_changed"])

    def test_pessimistic_margin(self):
        r = compare_interventions(*example())
        self.assertEqual(by_id(r,"earlier-approval")["scenarios"]["pessimistic"]["revised_deadline_slack_days"],0)
        self.assertEqual(by_id(r,"combined")["scenarios"]["pessimistic"]["revised_deadline_slack_days"],5)

    def test_incomplete_scope_no_savings(self):
        s,a,o = example()
        del a["durations"]["unknown"]
        r = compare_interventions(s,a,o)
        self.assertTrue(all(i["scenarios"]["baseline"]["days_saved"] is None for i in r["interventions"]))

    def test_inputs_not_mutated(self):
        s,a,o = example()
        before = deepcopy((s,a,o))
        compare_interventions(s,a,o)
        self.assertEqual((s,a,o),before)

    def test_unknown_task_rejected(self):
        s,a,o = example()
        o["interventions"][0]["durations"]["absent"] = a["durations"]["test"]
        with self.assertRaisesRegex(ValueError,"existing estimate"):
            compare_interventions(s,a,o)

    def test_unknown_gate_rejected(self):
        s,a,o = example()
        o["interventions"][1]["gate_release_offsets"]["rollout"]["absent"] = a["durations"]["test"]
        with self.assertRaisesRegex(ValueError,"existing estimate"):
            compare_interventions(s,a,o)

    def test_increase_rejected(self):
        s,a,o = example()
        o["interventions"][0]["durations"]["test"]["pessimistic"] = 99
        with self.assertRaisesRegex(ValueError,"cannot increase"):
            compare_interventions(s,a,o)

    def test_noop_rejected(self):
        s,a,o = example()
        o["interventions"][0]["durations"]["test"] = a["durations"]["test"]
        with self.assertRaisesRegex(ValueError,"must reduce"):
            compare_interventions(s,a,o)

    def test_duplicate_rejected(self):
        s,a,o = example()
        o["interventions"].append(deepcopy(o["interventions"][0]))
        with self.assertRaisesRegex(ValueError,"duplicate"):
            compare_interventions(s,a,o)

    def test_scope_change_rejected(self):
        s,a,o = example()
        o["interventions"][0]["prerequisites"] = []
        with self.assertRaisesRegex(ValueError,"Invalid intervention fields"):
            compare_interventions(s,a,o)

    def test_missing_estimate_not_invented(self):
        s,a,o = example()
        del a["gate_release_offsets"]["rollout"]
        with self.assertRaisesRegex(ValueError,"existing gate estimate"):
            compare_interventions(s,a,o)

    def test_deterministic_rank(self):
        s,a,o = example()
        before = compare_interventions(s,a,o)
        o["interventions"].reverse()
        self.assertEqual(compare_interventions(s,a,o),before)
