import json
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom

def bom(components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": components}

class InspectionTests(unittest.TestCase):
    def test_synthetic_example(self):
        path = Path(__file__).resolve().parents[1] / "examples/synthetic-cbom.json"
        report = inspect_bom(json.loads(path.read_text()))
        self.assertEqual(report["asset_count"], 3)
        self.assertEqual(report["review_counts"], {"level_not_reported": 1,
            "reported_level_zero": 1, "reported_positive_level": 1})

    def test_empty_inventory(self):
        self.assertEqual(inspect_bom(bom([]))["asset_count"], 0)

    def test_nested_asset(self):
        asset = {"type": "cryptographic-asset", "name": "test",
                 "cryptoProperties": {"assetType": "algorithm"}}
        self.assertEqual(inspect_bom(bom([{"type": "application", "components": [asset]}]))["asset_count"], 1)

    def test_invalid_format(self):
        with self.assertRaises(ValueError):
            inspect_bom({"bomFormat": "SPDX"})

    def test_invalid_level(self):
        asset = {"type": "cryptographic-asset", "name": "test",
                 "cryptoProperties": {"assetType": "algorithm",
                 "algorithmProperties": {"nistQuantumSecurityLevel": True}}}
        with self.assertRaises(ValueError):
            inspect_bom(bom([asset]))

    def test_missing_properties(self):
        with self.assertRaises(ValueError):
            inspect_bom(bom([{"type": "cryptographic-asset", "name": "test"}]))

    def test_unsupported_version(self):
        with self.assertRaises(ValueError):
            inspect_bom({"bomFormat": "CycloneDX", "specVersion": "1.5"})

    def test_metadata_component(self):
        document = bom([])
        document["metadata"] = {"component": {"type": "cryptographic-asset", "name": "test",
            "cryptoProperties": {"assetType": "protocol"}}}
        self.assertEqual(inspect_bom(document)["asset_count"], 1)
