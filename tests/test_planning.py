import json
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.planning import sequence_plan

ROOT = Path(__file__).resolve().parents[1]
def example():
    report = inspect_bom(json.loads((ROOT / "examples/synthetic-dependencies.json").read_text()))
    plan = json.loads((ROOT / "examples/synthetic-migration-plan.json").read_text())
    return report, plan

class PlanningTests(unittest.TestCase):
    def test_example_waves(self):
        report, plan = example()
        out = sequence_plan(report, plan)
        self.assertEqual(out["ready_now"], ["design", "unknown"])
        self.assertEqual(out["conditional_waves"], [{"wave":1,"tasks":["design","unknown"]},
                                                    {"wave":2,"tasks":["test"]}])
        self.assertEqual(out["completed"], ["inventory"])

    def test_transitive_blockers(self):
        report, plan = example()
        out = sequence_plan(report, plan)
        self.assertEqual([x["id"] for x in out["blocked_tasks"]], ["rollout","verify"])
        self.assertEqual(out["blocked_tasks"][1]["blocked_prerequisites"], ["rollout"])

    def test_clear_gate(self):
        report, plan = example()
        plan["tasks"][3]["external_blockers"] = []
        self.assertEqual(sequence_plan(report, plan)["conditional_waves"][-1],
                         {"wave":4,"tasks":["verify"]})

    def test_cycle_rejected(self):
        report, plan = example()
        plan["tasks"][1]["prerequisites"].append("test")
        with self.assertRaisesRegex(ValueError, "Cycle"):
            sequence_plan(report, plan)

    def test_unknown_prerequisite(self):
        report, plan = example()
        plan["tasks"][1]["prerequisites"].append("missing")
        with self.assertRaisesRegex(ValueError, "Unknown prerequisite"):
            sequence_plan(report, plan)

    def test_unknown_asset(self):
        report, plan = example()
        plan["tasks"][0]["asset_refs"].append("missing")
        with self.assertRaisesRegex(ValueError, "Unknown cryptographic"):
            sequence_plan(report, plan)

    def test_complete_with_pending_predecessor(self):
        report, plan = example()
        plan["tasks"][2]["status"] = "complete"
        with self.assertRaisesRegex(ValueError, "incomplete prerequisite"):
            sequence_plan(report, plan)

    def test_complete_with_external_blocker(self):
        report, plan = example()
        plan["tasks"][3]["status"] = "complete"
        with self.assertRaisesRegex(ValueError, "external blockers"):
            sequence_plan(report, plan)

    def test_duplicate_id(self):
        report, plan = example()
        plan["tasks"].append(dict(plan["tasks"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate task id"):
            sequence_plan(report, plan)

    def test_unmapped_candidates_and_no_inferred_tasks(self):
        report, plan = example()
        plan["tasks"] = []
        out = sequence_plan(report, plan)
        self.assertEqual(out["ready_now"], [])
        self.assertEqual({x["asset_ref"] for x in out["unmapped_review_candidates"]}, {"rsa","unknown"})

    def test_order_deterministic(self):
        report, plan = example()
        first = sequence_plan(report, plan)
        plan["tasks"].reverse()
        self.assertEqual(sequence_plan(report, plan), first)

    def test_no_automatic_completion_from_inventory(self):
        report, plan = example()
        plan["tasks"][0]["status"] = "pending"
        self.assertEqual(sequence_plan(report, plan)["ready_now"], ["inventory","unknown"])
