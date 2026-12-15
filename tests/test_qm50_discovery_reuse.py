import unittest
from unittest.mock import patch
from qryptoe_pcde.qm50_discovery_reuse import analyze_installations
from tools.benchmark_qm50_discovery_reuse import corpus


class QM50DiscoveryReuseTests(unittest.TestCase):
    def test_duplicate_content_distinct_installations(self):
        data=corpus(100,5)
        a=analyze_installations(data)
        b=analyze_installations(data,reuse=True)
        for k in ("inventory","observations","coverage_gaps"):
            self.assertEqual(a[k],b[k])
        self.assertEqual(b["metrics"]["content_analysis_calls"],5)
        self.assertEqual(b["metrics"]["reuse_hits"],95)
        self.assertEqual(len({x["endpoint_id"] for x in b["observations"]}),100)
        self.assertEqual(len(b["observations"]),200)

    def test_all_unique_no_reuse(self):
        r=analyze_installations(corpus(100,100),reuse=True)
        self.assertEqual(r["metrics"]["reuse_hits"],0)

    def test_content_change_not_reused(self):
        data=corpus(3,1)
        data[1]["raw"]=data[1]["raw"].replace(b"RSA",b"AES")
        r=analyze_installations(data,reuse=True)
        self.assertEqual(r["metrics"]["content_analysis_calls"],2)
        self.assertTrue(any(x["label"]=="AES" and x["endpoint_id"]==data[1]["endpoint_id"] for x in r["observations"]))

    def test_invalid_utf8_gap_preserved_per_installation(self):
        data=corpus(2,1)
        for row in data:
            row["raw"]=b"\xff"
        r=analyze_installations(data,reuse=True)
        self.assertEqual(len(r["coverage_gaps"]),2)
        self.assertEqual(r["metrics"]["content_analysis_calls"],1)
        self.assertEqual(r["observations"],[])

    def test_hash_collision_does_not_reuse_other_bytes(self):
        data=corpus(2,2)
        data[1]["raw"]=b"AES"
        with patch("qryptoe_pcde.qm50_discovery_reuse.hashlib.sha256") as h:
            h.return_value.hexdigest.return_value="0"*64
            r=analyze_installations(data,reuse=True)
        self.assertEqual(r["metrics"]["content_analysis_calls"],2)
        self.assertTrue(any(x["label"]=="AES" for x in r["observations"]))

    def test_duplicate_identity_rejected(self):
        data=corpus(1,1)
        with self.assertRaises(ValueError):
            analyze_installations(data+data,reuse=True)

    def test_no_persistent_reuse_or_operational_claim(self):
        data=corpus(2,1)
        for _ in range(2):
            r=analyze_installations(data,reuse=True)
            self.assertEqual(r["metrics"]["content_analysis_calls"],1)
            self.assertFalse(r["execution_authorized"])
            self.assertEqual(r["operational_use"],"not_verified")

    def test_oversize_rejected(self):
        data=corpus(1,1)
        data[0]["raw"]=b"x"*65537
        with self.assertRaises(ValueError):
            analyze_installations(data,reuse=True)
