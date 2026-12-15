"""Phase 16I: deterministic, synthetic traversal and observation boundaries."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde import detectors, engine
from qryptoe_pcde.cache import scan_incremental


class ResourceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "source"
        self.root.mkdir()
        self.cache = Path(self.tmp.name) / "cache.json"

    def test_excluded_entries_count_toward_limit(self):
        for i in range(4):
            (self.root / f"{i}.bin").touch()
        with patch.object(engine, "MAX_VISITED_ENTRIES", 4):
            paths, gaps = engine.inventory(self.root)
            self.assertEqual(paths, [])
            self.assertEqual(len(gaps), 4)
        with patch.object(engine, "MAX_VISITED_ENTRIES", 3):
            with self.assertRaisesRegex(ValueError, "Visited entry"):
                engine.inventory(self.root)

    def test_directories_and_exclusions_share_budget(self):
        (self.root / "nested").mkdir()
        (self.root / "nested" / "a.py").write_text("RSA")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "not-visited.py").write_text("RSA")
        with patch.object(engine, "MAX_VISITED_ENTRIES", 3):
            paths, gaps = engine.inventory(self.root)
            self.assertEqual([rel for _, rel in paths], ["nested/a.py"])
            self.assertEqual(gaps, [(".git", "directory_excluded")])
        with patch.object(engine, "MAX_VISITED_ENTRIES", 2):
            with self.assertRaisesRegex(ValueError, "Visited entry"):
                engine.inventory(self.root)

    def test_relative_path_limit(self):
        (self.root / "four.txt").touch()
        with patch.object(engine, "MAX_RELATIVE_PATH_BYTES", 8):
            self.assertEqual(len(engine.inventory(self.root)[0]), 1)
        with patch.object(engine, "MAX_RELATIVE_PATH_BYTES", 7):
            with self.assertRaisesRegex(ValueError, "Relative path"):
                engine.inventory(self.root)

    def test_directory_depth_limit(self):
        (self.root / "a" / "b").mkdir(parents=True)
        with patch.object(engine, "MAX_DIRECTORY_DEPTH", 2):
            self.assertEqual(engine.inventory(self.root), ([], []))
        with patch.object(engine, "MAX_DIRECTORY_DEPTH", 1):
            with self.assertRaisesRegex(ValueError, "Directory depth"):
                engine.inventory(self.root)

    def test_streaming_entry_budget_stops_before_consuming_all(self):
        # A fake scandir iterator proves early stop rather than collecting the
        # whole directory before applying the bound.
        from contextlib import contextmanager
        from unittest.mock import Mock
        consumed = []
        @contextmanager
        def stream(_):
            def entries():
                for i in range(100):
                    consumed.append(i)
                    entry = Mock()
                    entry.name = f"{i}.bin"
                    entry.is_dir.return_value = False
                    yield entry
            yield entries()
        with patch.object(engine.os, "scandir", stream), patch.object(engine, "MAX_VISITED_ENTRIES", 3):
            with self.assertRaisesRegex(ValueError, "Visited entry"):
                engine.inventory(self.root)
        self.assertEqual(len(consumed), 4)

    def test_token_limit_boundary(self):
        with patch.object(detectors, "MAX_TOKEN_OBSERVATIONS", 3):
            self.assertEqual(len(detectors.detect("RSA RSA RSA")), 3)
            with self.assertRaisesRegex(ValueError, "Per-file token"):
                detectors.detect("RSA RSA RSA RSA")

    def test_actual_bytes_bound_each_reference_pass(self):
        (self.root / "a.py").write_text("RSA")
        with patch.object(engine, "MAX_TOTAL_BYTES", 3):
            self.assertEqual(engine.scan(self.root, "reference")["bytes_read"], 3 * len(detectors.GROUPS))
            with patch.object(engine, "read_text", return_value=(b"RSA ", "RSA ", None, 4)):
                for mode in ("serial", "reference"):
                    with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "Actual bytes"):
                        engine.scan(self.root, mode)

    def test_combined_gap_and_observation_budget(self):
        (self.root / "a.py").write_text("RSA AES")
        (self.root / "b.bin").touch()
        with patch.object(engine, "MAX_FINDINGS", 3):
            self.assertEqual(len(engine.scan(self.root)["observations"]), 2)
        with patch.object(engine, "MAX_FINDINGS", 2):
            with self.assertRaisesRegex(ValueError, "Report limit"):
                engine.scan(self.root)

    def test_incremental_oversize_does_not_replace_cache(self):
        (self.root / "a.py").write_text("RSA")
        scan_incremental(self.root, self.cache)
        before = self.cache.read_bytes()
        (self.root / "b.bin").touch()
        with patch.object(engine, "MAX_VISITED_ENTRIES", 1):
            with self.assertRaisesRegex(ValueError, "Visited entry"):
                scan_incremental(self.root, self.cache)
        self.assertEqual(self.cache.read_bytes(), before)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional parser not installed")
    def test_shared_cold_and_warm_reject_same_inventory(self):
        from qryptoe_pcde.shared import discover_shared
        (self.root / "a.py").write_text("RSA")
        discover_shared(self.root, 1, self.cache)
        before = self.cache.read_bytes()
        (self.root / "b.bin").touch()
        with patch.object(engine, "MAX_VISITED_ENTRIES", 1):
            for cache in (None, self.cache):
                with self.subTest(cache=cache), self.assertRaisesRegex(ValueError, "Visited entry"):
                    discover_shared(self.root, 1, cache)
        self.assertEqual(self.cache.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
