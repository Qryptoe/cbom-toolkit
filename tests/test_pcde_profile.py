import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.export import discover

STAGES = ("discovery_ns", "reconciliation_ns", "schema_validation_ns",
          "consumer_analysis_ns", "sidecar_assembly_ns")

@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional parser not installed")
class ProfileTests(unittest.TestCase):
    def test_profile_is_opt_in_and_preserves_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"a.py").write_text("RSA TLS\nRSA")
            normal, evidence = discover(root, 1)
            profiled, other = discover(root, 1, profile=True)
            self.assertEqual(normal, profiled)
            self.assertNotIn("pipeline_profile", evidence)
            timing = other.pop("pipeline_profile")
            self.assertEqual(evidence, other)
            self.assertTrue(all(type(timing[k]) is int and timing[k]>=0 for k in STAGES))
            self.assertGreaterEqual(timing["total_ns"], sum(timing[k] for k in STAGES))
    def test_profile_with_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"input"
            root.mkdir()
            (root/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}')
            cache=Path(tmp)/"cache.json"
            first,a=discover(root,1,cache_path=cache,profile=True)
            second,b=discover(root,1,cache_path=cache,profile=True)
            self.assertEqual(first,second)
            self.assertEqual(b["discovery_metrics"]["cache"]["hits"],1)
            self.assertEqual(a["by_bom_ref"],b["by_bom_ref"])
            self.assertEqual(a["cbom_canonical_json_sha256"],b["cbom_canonical_json_sha256"])
            self.assertTrue(all(k in b["pipeline_profile"] for k in STAGES))
