"""CORE-07 field presence: reported document state, never deployment completeness."""
import copy
import unittest
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.schema import validate_bom

def fixture(version):
    return {
        "bomFormat": "CycloneDX", "specVersion": version, "version": 1,
        "components": [{"type": "application", "name": r, "bom-ref": r}
                       for r in ("missing", "omitted", "empty", "nonempty", "target")],
        "dependencies": [
            {"ref": "omitted", "provides": ["target"]},
            {"ref": "empty", "dependsOn": []},
            {"ref": "nonempty", "dependsOn": ["target"]},
        ],
    }

def report(doc):
    return inspect_bom(doc)["dependency_analysis"]

def states(result):
    return {x["ref"]: x["state"] for x in result["depends_on_field_states"]}

class Core07FieldPresenceTests(unittest.TestCase):
    def test_four_states_both_schema_versions(self):
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                doc = fixture(version)
                self.assertEqual(validate_bom(doc)["status"], "passed")
                before = copy.deepcopy(doc)
                r = report(doc)
                self.assertEqual(states(r), {
                    "missing": "entry_not_reported",
                    "omitted": "entry_reported_dependsOn_omitted",
                    "empty": "explicit_empty_dependsOn",
                    "nonempty": "reported_nonempty",
                    "target": "entry_not_reported",
                })
                self.assertEqual(r["dependency_edge_count"], 1)
                self.assertEqual(r["provides_edge_count"], 1)
                self.assertEqual(r["unresolved_refs"], [])
                self.assertEqual(r["entities_without_dependency_entry"], ["missing", "target"])
                self.assertEqual(doc, before)

    def test_ref_only_entry(self):
        doc = fixture("1.7")
        doc["dependencies"][0] = {"ref": "omitted"}
        self.assertEqual(states(report(doc))["omitted"], "entry_reported_dependsOn_omitted")

    def test_missing_graph_and_empty_graph(self):
        doc = fixture("1.7")
        del doc["dependencies"]
        absent = report(doc)
        doc["dependencies"] = []
        self.assertEqual(report(doc), absent)
        self.assertEqual(set(states(absent).values()), {"entry_not_reported"})

    def test_unresolved_declared_source(self):
        doc = fixture("1.7")
        doc["dependencies"].append({"ref": "unresolved", "dependsOn": []})
        r = report(doc)
        self.assertIn("unresolved", r["unresolved_refs"])
        self.assertEqual(states(r)["unresolved"], "explicit_empty_dependsOn")

    def test_order_independence(self):
        doc = fixture("1.7")
        before = report(doc)
        doc["dependencies"].reverse()
        doc["components"].reverse()
        self.assertEqual(report(doc), before)

    def test_null_and_non_array_rejected(self):
        for value in (None, "", {}, 0):
            doc = fixture("1.7")
            doc["dependencies"][0]["dependsOn"] = value
            with self.assertRaises(ValueError):
                report(doc)

    def test_duplicate_entry_rejected(self):
        doc = fixture("1.7")
        doc["dependencies"].append({"ref": "omitted", "dependsOn": []})
        with self.assertRaises(ValueError):
            report(doc)
