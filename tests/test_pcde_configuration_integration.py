import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde import engine
from qryptoe_pcde.configuration import scan_configuration
from qryptoe_pcde.shared import discover_shared
from qryptoe_pcde.export import discover

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class ConfigurationIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"input"
        self.root.mkdir()
        self.cache=Path(self.tmp.name)/"cache.json"
        (self.root/"nginx.conf").write_text("http { ssl_protocols TLSv1.2 TLSv1.3; }")
        (self.root/"sshd_config").write_text("KexAlgorithms +mlkem768x25519-sha256\nHostKeyAlgorithms -ssh-rsa")
        (self.root/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}')
        (self.root/"a.py").write_text("RSA TLS")
    def test_read_once_and_standalone_equivalence(self):
        with patch("qryptoe_pcde.shared.engine.read_bytes",wraps=engine.read_bytes) as reader:
            reports,metrics=discover_shared(self.root,1,include_configuration=True)
        self.assertEqual(reader.call_count,4)
        self.assertEqual(metrics["read_attempts"],4)
        self.assertEqual(metrics["routed_file_counts"],{"token":3,"public_object":0,"library":1,"configuration":2})
        standalone=scan_configuration(self.root)
        self.assertEqual(reports[3]["observations"],standalone["observations"])
        self.assertEqual(reports[3]["coverage_gaps"],standalone["coverage_gaps"])
    def test_sidecar_only_no_inferred_assets(self):
        normal,e=discover(self.root,1)
        integrated,f=discover(self.root,1,include_configuration=True)
        self.assertEqual(normal,integrated)
        self.assertEqual(e["cbom_canonical_json_sha256"],f["cbom_canonical_json_sha256"])
        rows=[r for r in f["unexported_observations"] if r["channel"]=="configuration"]
        self.assertEqual(len(rows),3)
        self.assertTrue(all(r["observation"]["operational_use"]=="not_verified" for r in rows))
        self.assertEqual(f["channel_observation_counts"]["configuration"],3)
        self.assertEqual(f["dependency_edge_count"],0)
    def test_parallel_and_warm_cache(self):
        a,e=discover(self.root,1,include_configuration=True)
        b,f=discover(self.root,2,cache_path=self.cache,include_configuration=True)
        c,g=discover(self.root,2,cache_path=self.cache,include_configuration=True)
        self.assertEqual(a,b)
        self.assertEqual(b,c)
        self.assertEqual(e["unexported_observations"],g["unexported_observations"])
        self.assertEqual(e["coverage_gaps"],g["coverage_gaps"])
        self.assertEqual(g["discovery_metrics"]["cache"]["hits"],4)
        self.assertEqual(g["discovery_metrics"]["cache"]["misses"],0)
        self.assertFalse(g["discovery_metrics"]["cache"]["pool_started"])
    def test_changed_configuration_and_route_toggle(self):
        discover(self.root,1,cache_path=self.cache)
        _,e=discover(self.root,1,cache_path=self.cache,include_configuration=True)
        self.assertEqual(e["discovery_metrics"]["cache"]["misses"],2)
        (self.root/"sshd_config").write_text("Include sshd_config.d/*.conf")
        a,f=discover(self.root,1,cache_path=self.cache,include_configuration=True)
        b,g=discover(self.root,1,include_configuration=True)
        self.assertEqual(a,b)
        self.assertEqual(f["unexported_observations"],g["unexported_observations"])
        self.assertEqual(f["coverage_gaps"],g["coverage_gaps"])
        self.assertEqual(f["discovery_metrics"]["cache"]["misses"],1)
        self.assertEqual(f["channel_observation_counts"]["configuration"],1)
        self.assertIn({"path":"sshd_config","reason":"sshd_include_not_resolved"},f["coverage_gaps"]["configuration"])
    def test_reject_unsupported_mode(self):
        with self.assertRaises(ValueError):
            discover(self.root,1,mode="independent",include_configuration=True)
