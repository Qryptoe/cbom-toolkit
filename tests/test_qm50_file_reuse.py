import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde.shared import discover_shared
from tools.benchmark_qm50_file_reuse import build,compare


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional parser not installed")
class QM50FileReuseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)

    def scan(self,reuse):
        return discover_shared(self.root,workers=1,include_configuration=True,experiment_content_reuse=reuse)

    def equal(self):
        a,am=self.scan(False)
        b,bm=self.scan(True)
        self.assertEqual(a,b)
        self.assertEqual(am["bytes_read"],bm["bytes_read"])
        self.assertEqual(am["read_attempts"],bm["read_attempts"])
        return b,bm["content_reuse"]

    def test_mixed_routes_identical_evidence(self):
        build(self.root,100,1)
        row=compare(self.root,trials=1)
        self.assertEqual(row["reuse_parse_calls"],5)
        self.assertEqual(row["reuse_hits"],95)

    def test_same_bytes_different_context_not_reused(self):
        data=b'{"dependencies":{"jose":"6.1.0"}}'
        (self.root/"package.json").write_bytes(data)
        (self.root/"other.json").write_bytes(data)
        reports,m=self.equal()
        self.assertEqual(m["misses"],2)
        self.assertEqual(len(reports[2]["observations"]),1)

    def test_identical_basename_distinct_locations(self):
        for name in ("a","b"):
            d=self.root/name
            d.mkdir()
            (d/"source.py").write_text("RSA")
        reports,m=self.equal()
        self.assertEqual(m["hits"],1)
        self.assertEqual({r["path"] for r in reports[0]["observations"]},{"a/source.py","b/source.py"})

    def test_invalid_utf8_gap_rebound(self):
        for name in ("a","b"):
            d=self.root/name
            d.mkdir()
            (d/"source.py").write_bytes(b"\xff")
        reports,m=self.equal()
        self.assertEqual(m["hits"],1)
        self.assertEqual({g["path"] for g in reports[0]["coverage_gaps"] if g["reason"]=="invalid_utf8"},
                         {"a/source.py","b/source.py"})

    def test_no_reuse_after_content_change(self):
        build(self.root,10,1)
        (self.root/"installation-00001"/"source.py").write_text("AES")
        _,m=self.equal()
        self.assertEqual(m["misses"],6)

    def test_bounded_admission_falls_back(self):
        build(self.root,10,1)
        with patch("qryptoe_pcde.qm50_file_reuse.MAX_MEMO_ENTRIES",0):
            _,m=self.equal()
        self.assertEqual(m["hits"],0)
        self.assertEqual(m["bypassed_admissions"],10)

    def test_experimental_mode_not_combined_with_cache_or_pool(self):
        with self.assertRaises(ValueError):
            discover_shared(self.root,workers=2,experiment_content_reuse=True)
        with self.assertRaises(ValueError):
            discover_shared(self.root,workers=1,cache_path=self.root/"cache.json",experiment_content_reuse=True)

    def test_hash_collision_does_not_merge_content(self):
        for name,content in (("a","RSA"),("b","AES")):
            d=self.root/name
            d.mkdir()
            (d/"source.py").write_text(content)
        with patch("qryptoe_pcde.qm50_file_reuse.hashlib.sha256") as h:
            h.return_value.digest.return_value=b"0"*32
            _,m=self.equal()
        self.assertEqual(m["misses"],2)
