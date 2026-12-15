import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde import engine
from qryptoe_pcde.export import discover
from qryptoe_pcde.shared import discover_shared, routes

@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional parser not installed")
class SharedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "source.py").write_text("RSA TLS X.509")
        (self.root / "package.json").write_text(json.dumps({"dependencies":{"jose":"6.1.0"}, "note":"AES"}))
        (self.root / "pyproject.toml").write_text('[project]\ndependencies=["cryptography==51.0.1"]')
        (self.root / "bad.pem").write_bytes(b"not a certificate")
        (self.root / "broken.py").write_bytes(b"\xff")
        (self.root / "bad.json").write_text("MD5")
        (self.root / "ignored.bin").write_bytes(b"RSA")
    def test_shared_read_once(self):
        with patch("qryptoe_pcde.shared.engine.read_bytes", wraps=engine.read_bytes) as read:
            reports, metrics = discover_shared(self.root, 1)
        self.assertEqual(metrics["read_attempts"], 6)
        self.assertEqual(read.call_count, 6)
        self.assertEqual(metrics["routed_file_counts"], {"token":5,"public_object":1,"library":2})
        self.assertEqual(len(reports[2]["observations"]),2)
    def test_equivalence(self):
        a, ae = discover(self.root, 1, "independent")
        b, be = discover(self.root, 1, "shared")
        self.assertEqual(a,b)
        for field in ("by_bom_ref","unexported_observations","channel_observation_counts"):
            self.assertEqual(ae[field],be[field])
        for channel in ae["coverage_gaps"]:
            self.assertCountEqual(ae["coverage_gaps"][channel],be["coverage_gaps"][channel])
        self.assertEqual(ae["discovery_metrics"]["read_attempts"],8)
        self.assertEqual(be["discovery_metrics"]["read_attempts"],6)
    def test_parallel_equivalence(self):
        a, ae = discover(self.root, 1)
        b, be = discover(self.root, 2)
        self.assertEqual(a,b)
        self.assertEqual(ae["by_bom_ref"],be["by_bom_ref"])
        self.assertEqual(ae["coverage_gaps"],be["coverage_gaps"])
    def test_routes(self):
        self.assertEqual(routes("package.json"),("token","library"))
        self.assertEqual(routes("key.der"),("public_object",))
        self.assertEqual(routes("random.json"),("token",))
        self.assertEqual(routes(".secret.json"),())
    def test_bad_workers(self):
        for n in (True,0,9):
            with self.assertRaises(ValueError):
                discover_shared(self.root,n)
