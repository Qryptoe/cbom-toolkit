import json
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.planning import sequence_plan
from qryptoe_cbom.forecast import forecast_plan

ROOT = Path(__file__).resolve().parents[1]
def example():
    def load(name):
        return json.loads((ROOT / "examples" / name).read_text())
    seq = sequence_plan(inspect_bom(load("synthetic-dependencies.json")),
                        load("synthetic-migration-plan.json"))
    return seq, load("synthetic-duration-assumptions.json")

class ForecastTests(unittest.TestCase):
    def test_three_scenarios(self):
        s,a = example()
        r = forecast_plan(s,a)["scenarios"]
        self.assertEqual([r[k]["completion_days"] for k in ("optimistic","baseline","pessimistic")], [17,34,55])
        self.assertEqual([r[k]["deadline_slack_days"] for k in ("optimistic","baseline","pessimistic")], [28,11,-10])
        self.assertEqual(r["baseline"]["completion_date"],"2027-02-04")
        self.assertEqual(r["pessimistic"]["deadline_status"],"exceeds_modeled_deadline")

    def test_gate_controls_chain(self):
        s,a = example()
        chain = forecast_plan(s,a)["scenarios"]["baseline"]["one_controlling_chain"]
        self.assertEqual(chain[0]["gate_for"],"rollout")
        self.assertEqual(chain[-1],{"task":"verify"})

    def test_dependency_controls_chain(self):
        s,a = example()
        a["gate_release_offsets"]["rollout"]["Change approval not yet received"].update(optimistic=0,baseline=0,pessimistic=0)
        chain = forecast_plan(s,a)["scenarios"]["baseline"]["one_controlling_chain"]
        self.assertEqual(chain,[{"task":"design"},{"task":"test"},{"task":"rollout"},{"task":"verify"}])

    def test_missing_gate(self):
        s,a = example()
        a["gate_release_offsets"] = {}
        r = forecast_plan(s,a)["scenarios"]["baseline"]
        self.assertIsNone(r["completion_date"])
        self.assertIsNone(r["deadline_slack_days"])
        self.assertEqual(r["deadline_status"],"indeterminate")
        self.assertEqual([t["id"] for t in r["unscheduled_tasks"]],["rollout","verify"])

    def test_missing_duration(self):
        s,a = example()
        del a["durations"]["design"]
        r = forecast_plan(s,a)["scenarios"]["baseline"]
        self.assertIsNone(r["completion_days"])
        self.assertIn("unscheduled_prerequisite", next(t for t in r["unscheduled_tasks"] if t["id"]=="test")["reasons"])

    def test_partial_known_work_exceeds(self):
        s,a = example()
        del a["durations"]["design"]
        a["deadline"] = "2027-01-02"
        self.assertEqual(forecast_plan(s,a)["scenarios"]["baseline"]["deadline_status"],"known_work_exceeds_deadline")

    def test_estimate_order(self):
        s,a = example()
        a["durations"]["design"]["optimistic"] = 100
        with self.assertRaisesRegex(ValueError,"ordered"):
            forecast_plan(s,a)

    def test_bool_not_duration(self):
        s,a = example()
        a["durations"]["design"]["optimistic"] = True
        with self.assertRaises(ValueError):
            forecast_plan(s,a)

    def test_unknown_task(self):
        s,a = example()
        a["durations"]["missing"] = a["durations"]["design"]
        with self.assertRaises(ValueError):
            forecast_plan(s,a)

    def test_unknown_gate(self):
        s,a = example()
        a["gate_release_offsets"]["design"] = a["gate_release_offsets"]["rollout"]
        with self.assertRaises(ValueError):
            forecast_plan(s,a)

    def test_deadline_provenance(self):
        s,a = example()
        del a["deadline_source"]
        with self.assertRaisesRegex(ValueError,"deadline_source"):
            forecast_plan(s,a)

    def test_no_deadline(self):
        s,a = example()
        del a["deadline"]; del a["deadline_source"]
        self.assertEqual(forecast_plan(s,a)["scenarios"]["baseline"]["deadline_status"],"not_supplied")

    def test_invalid_date(self):
        s,a = example()
        a["as_of"] = "20270101"
        with self.assertRaises(ValueError):
            forecast_plan(s,a)

    def test_empty_scope_not_complete(self):
        s,a = example()
        s["tasks"] = []
        a["durations"] = {}; a["gate_release_offsets"] = {}
        self.assertIsNone(forecast_plan(s,a)["scenarios"]["baseline"]["completion_date"])

    def test_zero_duration_and_exact_deadline(self):
        s,a = example()
        a["deadline"] = "2027-02-04"
        a["durations"]["unknown"].update(optimistic=0,baseline=0,pessimistic=0)
        r = forecast_plan(s,a)["scenarios"]["baseline"]
        self.assertEqual(r["deadline_slack_days"],0)
        self.assertEqual(r["deadline_status"],"within_modeled_deadline")

    def test_deterministic_task_order(self):
        s,a = example()
        first = forecast_plan(s,a)
        s["tasks"].reverse()
        self.assertEqual(forecast_plan(s,a),first)
