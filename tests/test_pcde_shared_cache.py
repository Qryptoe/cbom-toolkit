import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde.export import discover
from qryptoe_pcde.shared import discover_shared

@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional parser not installed")
class SharedCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"input"
        self.root.mkdir()
        self.cache=Path(self.tmp.name)/"shared.json"
        (self.root/"a.py").write_text("RSA")
        (self.root/"package.json").write_text('{"dependencies":{"jose":"6.1.0"}}')
        (self.root/"bad.pem").write_text("not a certificate")
    def check(self,workers=1):
        bom,e=discover(self.root,workers,cache_path=self.cache)
        fresh,f=discover(self.root,1)
        self.assertEqual(bom,fresh)
        for k in ("by_bom_ref","coverage_gaps","channel_observation_counts","unexported_observations"):
            self.assertEqual(e[k],f[k])
        return e["discovery_metrics"]["cache"]
    def test_warm_reuse_all_channels(self):
        self.assertEqual(self.check()["misses"],3)
        with patch("qryptoe_pcde.shared._parse",side_effect=AssertionError("cache miss")):
            _,m=discover_shared(self.root,2,self.cache)
        self.assertEqual(m["cache"]["hits"],3)
        self.assertFalse(m["cache"]["pool_started"])
        self.assertEqual(m["read_attempts"],3)
    def test_modified_and_deleted(self):
        self.check()
        (self.root/"a.py").unlink()
        (self.root/"package.json").write_text('{"dependencies":{"node-forge":"1.3.1"}}')
        c=self.check()
        self.assertEqual((c["hits"],c["misses"],c["removed_entries"]),(1,1,1))
    def test_parser_invalidation(self):
        self.check()
        with patch("qryptoe_pcde.shared_cache.fingerprint",return_value="changed"):
            c=self.check()
        self.assertEqual(c["load_status"],"invalidated")
        self.assertEqual(c["misses"],3)
    def test_payload_corruption_recomputed(self):
        self.check()
        d=json.loads(self.cache.read_text())
        d["entries"]["a.py"]["payload"]["records"]["token"]=[]
        self.cache.write_text(json.dumps(d))
        c=self.check()
        self.assertEqual((c["hits"],c["misses"]),(2,1))
    def test_cache_inside_root_rejected(self):
        with self.assertRaises(ValueError):
            discover_shared(self.root,1,self.root/"cache.json")
    def test_parallel_cold_and_small_delta(self):
        for i in range(40):
            (self.root/f"{i}.txt").write_text("AES")
        c=self.check(2)
        self.assertTrue(c["pool_started"])
        (self.root/"0.txt").write_text("MD5")
        c=self.check(2)
        self.assertEqual(c["misses"],1)
        self.assertFalse(c["pool_started"])
    def test_public_object_change(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
        p=self.root/"key.pub"
        def write():
            p.write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        write()
        self.check()
        write()
        c=self.check()
        self.assertEqual((c["hits"],c["misses"]),(3,1))
    def test_worker_failure_preserves_cache(self):
        self.check()
        previous=self.cache.read_bytes()
        for i in range(40):
            (self.root/f"{i}.txt").write_text("AES")
        with patch("qryptoe_pcde.shared_cache.ProcessPoolExecutor",side_effect=RuntimeError("failed")):
            with self.assertRaises(RuntimeError):
                discover_shared(self.root,2,self.cache)
        self.assertEqual(self.cache.read_bytes(),previous)
