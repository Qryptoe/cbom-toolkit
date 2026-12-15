import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.export import discover
from qryptoe_pcde.readiness import build_review

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/"a.py").write_text("RSA RSA TLS X.509")
        (self.root/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}')
        (self.root/"sshd_config").write_text("HostKeyAlgorithms -ssh-rsa\nInclude sshd_config.d/*.conf")
        (self.root/"bad.pem").write_text("not an object")
        self.bom,self.evidence=discover(self.root,1,include_configuration=True)
    def test_review_categories_and_no_inference(self):
        result=build_review(self.bom,self.evidence)
        kinds={r["kind"] for r in result["reviews"]}
        self.assertTrue({"confirm_operational_use","confirm_library_installation",
                         "confirm_effective_configuration","review_coverage",
                         "confirm_inventory_scope","confirm_dependency_graph"}<=kinds)
        self.assertEqual(result["approved_tasks"],[])
        self.assertIsNone(result["forecast"])
        self.assertTrue(all(r["owner"] is None and r["operational_use"]=="not_verified" for r in result["reviews"]))
        self.assertTrue(all(r.get("coverage_reason")!="file_type_excluded" for r in result["reviews"]))
    def test_digest_mismatch_rejected(self):
        bom=copy.deepcopy(self.bom)
        bom["version"]=2
        with self.assertRaises(ValueError):
            build_review(bom,self.evidence)
    def test_missing_reference_rejected(self):
        evidence=copy.deepcopy(self.evidence)
        evidence["by_bom_ref"].pop(next(iter(evidence["by_bom_ref"])))
        with self.assertRaises(ValueError):
            build_review(self.bom,evidence)
    def test_grouping_preserves_distinct_occurrences(self):
        result=build_review(self.bom,self.evidence)
        refs=[r for r in result["reviews"] if r["kind"]=="confirm_operational_use" and r["observation_count"]==2]
        self.assertEqual(len(refs),1)
        self.assertEqual(len(refs[0]["observation_digests"]),2)
    def test_configuration_not_crypto_asset(self):
        result=build_review(self.bom,self.evidence)
        rows=[r for r in result["reviews"] if r["kind"]=="confirm_effective_configuration"]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["crypto_asset_refs"],[])
        self.assertIsNone(rows[0]["component_ref"])
    def test_deterministic_review_ids(self):
        self.assertEqual(build_review(self.bom,self.evidence),build_review(self.bom,self.evidence))
    def test_unknown_channel_rejected(self):
        evidence=copy.deepcopy(self.evidence)
        evidence["unexported_observations"][0]["channel"]="invented"
        with self.assertRaises(ValueError):
            build_review(self.bom,evidence)
