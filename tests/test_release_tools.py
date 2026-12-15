import unittest
from tools.benchmark_synthetic import inventory, measure
from tools.check_interoperability import cases
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.schema import validate_bom

class ReleaseToolsTests(unittest.TestCase):
    def test_benchmark_topology(self):
        report = inspect_bom(inventory(10))
        self.assertEqual(report["asset_count"],10)
        self.assertEqual(report["dependency_analysis"]["dependency_edge_count"],10)
        self.assertEqual(len(report["dependency_analysis"]["review_candidates"]),10)

    def test_small_benchmark(self):
        result = measure(3,1)
        self.assertEqual(result["cryptographic_assets"],3)
        self.assertGreaterEqual(result["median_seconds"],0)
        self.assertGreater(result["traced_peak_bytes"],0)

    def test_interoperability_fixture_expectations(self):
        entries = list(cases())
        self.assertEqual(len(entries),12)
        for name,doc,expected in entries:
            with self.subTest(name=name):
                if expected:
                    self.assertEqual(validate_bom(doc)["status"],"passed")
                else:
                    with self.assertRaises(ValueError):
                        validate_bom(doc)
