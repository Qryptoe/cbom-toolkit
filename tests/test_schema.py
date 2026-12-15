import json
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.schema import validate_bom
from qryptoe_cbom.__main__ import _unique_object, _reject_constant

ROOT = Path(__file__).resolve().parents[1]

def sample():
    return json.loads((ROOT / "examples/synthetic-cbom.json").read_text())

class SchemaTests(unittest.TestCase):
    def test_both_examples_both_versions(self):
        for name in ("synthetic-cbom.json", "synthetic-dependencies.json"):
            for version in ("1.6", "1.7"):
                with self.subTest(name=name, version=version):
                    doc = json.loads((ROOT / "examples" / name).read_text())
                    doc["specVersion"] = version
                    if version == "1.6":
                        for component in doc["components"]:
                            component.get("cryptoProperties", {}).get("algorithmProperties", {}).pop("algorithmFamily", None)
                    self.assertEqual(validate_bom(doc)["status"], "passed")

    def test_invalid_family_17(self):
        doc = sample()
        doc["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "not-a-real-family"
        with self.assertRaisesRegex(ValueError, "schema violation"):
            validate_bom(doc)

    def test_missing_component_name(self):
        doc = sample()
        del doc["components"][0]["name"]
        with self.assertRaisesRegex(ValueError, "schema violation"):
            validate_bom(doc)

    def test_level_six_schema_range(self):
        doc = sample()
        doc["components"][0]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] = 6
        self.assertEqual(validate_bom(doc)["status"], "passed")
        self.assertEqual(inspect_bom(doc)["assets"][0]["reported_quantum_security_level"], 6)

    def test_out_of_range(self):
        doc = sample()
        doc["components"][0]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] = 7
        with self.assertRaises(ValueError):
            validate_bom(doc)

    def test_document_schema_uri_does_not_override(self):
        doc = sample()
        doc["$schema"] = "https://example.invalid/other.json"
        del doc["components"][0]["name"]
        with self.assertRaises(ValueError):
            validate_bom(doc)

    def test_spdx_reference(self):
        doc = sample()
        doc["components"][0]["licenses"] = [{"license": {"id": "Apache-2.0"}}]
        self.assertEqual(validate_bom(doc)["status"], "passed")
        doc["components"][0]["licenses"][0]["license"]["id"] = "not-an-spdx-id"
        with self.assertRaises(ValueError):
            validate_bom(doc)

    def test_duplicate_json_members(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            json.loads('{"name":1,"name":2}', object_pairs_hook=_unique_object)

    def test_nonfinite_json_constant(self):
        with self.assertRaises(ValueError):
            json.loads('{"value":NaN}', parse_constant=_reject_constant)

    def test_16_rejects_17_algorithm_family(self):
        doc = sample()
        doc["specVersion"] = "1.6"
        with self.assertRaisesRegex(ValueError, "algorithmFamily"):
            validate_bom(doc)
