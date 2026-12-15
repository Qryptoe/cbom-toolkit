import json
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom

def sample():
    return json.loads((Path(__file__).resolve().parents[1] / "examples/synthetic-dependencies.json").read_text())

def graph(doc):
    return inspect_bom(doc)["dependency_analysis"]

class GraphTests(unittest.TestCase):
    def test_transitive_dependents_and_providers(self):
        report = graph(sample())
        rsa = report["review_candidates"][0]
        self.assertEqual([(d["ref"], d["distance"]) for d in rsa["reported_dependents"]],
                         [("lib", 1), ("app", 2), ("service", 3)])
        self.assertEqual(rsa["reported_providers"], ["lib"])
        self.assertEqual(report["entities_without_dependency_entry"], ["unknown"])

    def test_provides_not_depends_on(self):
        doc = sample()
        doc["dependencies"][2]["dependsOn"] = []
        rsa = graph(doc)["review_candidates"][0]
        self.assertEqual(rsa["reported_dependents"], [])
        self.assertEqual(rsa["reported_providers"], ["lib"])

    def test_cycle(self):
        doc = sample()
        doc["dependencies"][3]["dependsOn"] = ["app"]
        self.assertEqual(len(graph(doc)["review_candidates"][0]["reported_dependents"]), 3)

    def test_missing_reference(self):
        doc = sample()
        doc["dependencies"][0]["dependsOn"].append("external-or-unknown")
        self.assertEqual(graph(doc)["unresolved_refs"], ["external-or-unknown"])

    def test_duplicate_ref_rejected(self):
        doc = sample()
        doc["components"].append(dict(doc["components"][0]))
        with self.assertRaisesRegex(ValueError, "Duplicate bom-ref"):
            graph(doc)

    def test_duplicate_entry_rejected(self):
        doc = sample()
        doc["dependencies"].append(dict(doc["dependencies"][0]))
        with self.assertRaisesRegex(ValueError, "Duplicate dependency entry"):
            graph(doc)

    def test_missing_graph_is_opaque(self):
        doc = sample()
        del doc["dependencies"]
        report = graph(doc)
        self.assertEqual(len(report["entities_without_dependency_entry"]), 6)
        self.assertEqual(report["review_candidates"][0]["graph_status"], "entry_not_reported")

    def test_unsupported_version_not_assumed(self):
        doc = sample()
        doc["specVersion"] = "1.6"
        self.assertEqual(graph(doc)["dependency_edge_count"], 4)

    def test_bad_edge_rejected(self):
        doc = sample()
        doc["dependencies"][0]["dependsOn"] = "lib"
        with self.assertRaises(ValueError):
            graph(doc)

    def test_deterministic_graph(self):
        doc = sample()
        first = graph(doc)
        doc["dependencies"].reverse()
        self.assertEqual(graph(doc), first)
