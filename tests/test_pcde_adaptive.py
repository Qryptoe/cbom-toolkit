import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde.cache import scan_incremental
from qryptoe_pcde.engine import scan

class AdaptiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "input"
        self.root.mkdir()
        self.cache = Path(self.tmp.name) / "cache.json"
        for i in range(70):
            (self.root / f"{i:03}.txt").write_text("RSA TLS")
    def check(self, workers=2):
        report = scan_incremental(self.root, self.cache, workers)
        self.assertEqual(report["observations"], scan(self.root)["observations"])
        self.assertEqual(report["read_attempts"], 70)
        return report["cache"]
    def test_cold_pool_and_warm_no_pool(self):
        cold = self.check()
        self.assertTrue(cold["pool_started"])
        self.assertEqual(cold["misses"], 70)
        warm = self.check()
        self.assertEqual(warm["hits"], 70)
        self.assertEqual(warm["misses"], 0)
        self.assertFalse(warm["pool_started"])
    def test_small_delta_serial_fallback(self):
        self.check()
        (self.root / "000.txt").write_text("AES")
        with patch("qryptoe_pcde.cache.ProcessPoolExecutor", side_effect=AssertionError("unexpected pool")):
            r = self.check()
        self.assertEqual(r["misses"], 1)
        self.assertEqual(r["serial_batches"], 1)
    def test_large_delta_pool(self):
        self.check()
        for i in range(40):
            (self.root / f"{i:03}.txt").write_text("ML-KEM-768")
        r = self.check()
        self.assertEqual(r["misses"], 40)
        self.assertEqual(r["hits"], 30)
        self.assertTrue(r["pool_started"])
    def test_cache_reuse_across_modes(self):
        self.check(workers=1)
        r = self.check(workers=2)
        self.assertEqual(r["hits"], 70)
        self.assertFalse(r["pool_started"])
    def test_invalid_workers(self):
        for workers in (0, 9, True):
            with self.assertRaises(ValueError):
                scan_incremental(self.root, self.cache, workers)
    def test_failed_worker_does_not_replace_cache(self):
        self.check(workers=1)
        previous = self.cache.read_bytes()
        for i in range(40):
            (self.root / f"{i:03}.txt").write_text("AES")
        with patch("qryptoe_pcde.cache.ProcessPoolExecutor", side_effect=RuntimeError("worker unavailable")):
            with self.assertRaises(RuntimeError):
                scan_incremental(self.root, self.cache, 2)
        self.assertEqual(self.cache.read_bytes(), previous)
