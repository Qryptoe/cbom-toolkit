import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde.cache import scan_incremental
from qryptoe_pcde.engine import scan

class IncrementalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "input"
        self.root.mkdir()
        self.cache = Path(self.tmp.name) / "cache.json"
        (self.root / "a.txt").write_text("RSA")
        (self.root / "b.txt").write_text("AES")
    def run_scan(self):
        r = scan_incremental(self.root, self.cache)
        self.assertEqual(r["observations"], scan(self.root)["observations"])
        return r
    def test_cold_and_warm(self):
        cold = self.run_scan()
        warm = self.run_scan()
        self.assertEqual((cold["cache"]["hits"], cold["cache"]["misses"]), (0, 2))
        self.assertEqual((warm["cache"]["hits"], warm["cache"]["misses"]), (2, 0))
        self.assertEqual(warm["read_attempts"], 2)
    def test_same_size_same_mtime_content_change(self):
        self.run_scan()
        p = self.root / "a.txt"
        st = p.stat()
        p.write_text("MD5")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        r = self.run_scan()
        self.assertEqual((r["cache"]["hits"], r["cache"]["misses"]), (1, 1))
    def test_deleted_added_and_renamed(self):
        self.run_scan()
        (self.root / "a.txt").unlink()
        (self.root / "b.txt").rename(self.root / "c.txt")
        (self.root / "d.txt").write_text("TLS")
        r = self.run_scan()
        self.assertEqual(r["cache"]["removed_entries"], 2)
        self.assertEqual(r["cache"]["misses"], 2)
    def test_rule_invalidation(self):
        self.run_scan()
        with patch("qryptoe_pcde.cache.rule_fingerprint", return_value="changed"):
            r = self.run_scan()
        self.assertEqual(r["cache"]["load_status"], "invalidated")
        self.assertEqual(r["cache"]["misses"], 2)
    def test_invalid_cache_rebuild(self):
        self.cache.write_text("{invalid")
        r = self.run_scan()
        self.assertEqual(r["cache"]["load_status"], "unusable")
        self.assertEqual(r["cache"]["misses"], 2)
    def test_malformed_rows_recomputed(self):
        self.run_scan()
        doc = json.loads(self.cache.read_text())
        doc["entries"]["a.txt"]["rows"] = [[1, 1, "bad", "RSA"]]
        self.cache.write_text(json.dumps(doc))
        r = self.run_scan()
        self.assertEqual(r["cache"]["misses"], 1)
    def test_cache_inside_root_rejected(self):
        with self.assertRaises(ValueError):
            scan_incremental(self.root, self.root / "cache.json")
    def test_no_reuse_after_file_invalid(self):
        self.run_scan()
        (self.root / "a.txt").write_bytes(b"\xff")
        r = self.run_scan()
        self.assertEqual(r["cache"]["removed_entries"], 1)
        self.assertEqual(r["cache"]["hits"], 1)
        self.assertEqual(r["skipped"][0]["reason"], "invalid_utf8")
