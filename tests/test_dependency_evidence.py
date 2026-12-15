import json
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.schema import validate_bom

ROOT = Path(__file__).resolve().parents[1] / "examples" / "dependency-evidence"

def pair():
    return tuple(json.loads((ROOT / name).read_text()) for name in ("omitted.json", "explicit-empty.json"))

class DependencyEvidenceTests(unittest.TestCase):
    def test_pair_differs_only_in_entry(self):
        a,b = pair()
        self.assertEqual(b["dependencies"].pop(), {"ref":"ecdh","dependsOn":[]})
        self.assertEqual(a,b)

    def test_both_validate(self):
        for doc in pair():
            self.assertEqual(validate_bom(doc)["status"],"passed")

    def test_opaque_vs_declared(self):
        a,b = [inspect_bom(doc)["dependency_analysis"] for doc in pair()]
        self.assertEqual(a["entities_without_dependency_entry"],["ecdh"])
        self.assertEqual(b["entities_without_dependency_entry"],[])
        for x,status in ((a,"entry_not_reported"),(b,"entry_reported")):
            e = next(v for v in x["review_candidates"] if v["asset_ref"]=="ecdh")
            self.assertEqual(e["graph_status"],status)
            self.assertEqual(e["reported_providers"],["lib"])
            self.assertEqual(e["reported_dependents"],[])

    def test_edge_counts_unchanged(self):
        a,b = [inspect_bom(doc)["dependency_analysis"] for doc in pair()]
        for key in ("dependency_edge_count","provides_edge_count","unresolved_refs"):
            self.assertEqual(a[key],b[key])
