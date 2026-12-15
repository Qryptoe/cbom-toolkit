import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.detectors import detect, GROUPS
from qryptoe_pcde.engine import scan, MAX_FILE_BYTES

class PcdeTests(unittest.TestCase):
    def test_specialized_groups(self):
        self.assertTrue(all(1 <= len(x) <= 2 for x in GROUPS.values()))
        self.assertEqual(len({x for labels in GROUPS.values() for x in labels}),
                         sum(map(len, GROUPS.values())))

    def test_longest_token(self):
        self.assertEqual(detect("ML-KEM-768"), [(1, 1, "ml_kem", "ML-KEM-768")])
        self.assertEqual(detect("RSA-PSS"), [(1, 1, "rsa", "RSA-PSS")])

    def test_boundary_and_case(self):
        self.assertEqual(detect("notRSA RSAx my-RSA RSA_ rsa"), [(1, 25, "rsa", "RSA")])

    def test_line_and_column(self):
        self.assertEqual(detect("none\n  TLS SSH"), [(2, 3, "protocol", "TLS"), (2, 7, "protocol", "SSH")])

    def test_modes_identical_and_read_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("RSA AES\nML-KEM-768", encoding="utf-8")
            (root / "b.txt").write_text("TLS X.509", encoding="utf-8")
            ref, serial, parallel = [scan(root, mode, 2) for mode in ("reference", "serial", "parallel")]
            self.assertEqual(ref["observations"], serial["observations"])
            self.assertEqual(serial["observations"], parallel["observations"])
            self.assertEqual(ref["read_attempts"], 2 * len(GROUPS))
            self.assertEqual(serial["read_attempts"], 2)
            self.assertEqual(parallel["read_attempts"], 2)
            self.assertEqual(ref["bytes_read"], serial["bytes_read"] * len(GROUPS))
            self.assertEqual(serial["bytes_read"], parallel["bytes_read"])

    def test_exclusions_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "secret.txt").write_text("RSA")
            (root / "a.bin").write_bytes(b"RSA")
            (root / "bad.py").write_bytes(b"\xff")
            (root / "large.txt").write_bytes(b"x" * (MAX_FILE_BYTES + 1))
            r = scan(root)
            self.assertEqual(r["observations"], [])
            self.assertEqual({x["reason"] for x in r["skipped"]},
                             {"directory_excluded", "file_type_excluded", "invalid_utf8", "file_size_limit"})

    def test_symlink_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("RSA")
            try:
                (root / "link.txt").symlink_to(root / "a.txt")
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            r = scan(root)
            self.assertEqual(len(r["observations"]), 1)
            self.assertEqual(r["skipped"][0]["reason"], "non_regular_or_symlink")

    def test_no_source_line_in_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("SECRET_MARKER RSA")
            r = scan(root)
            self.assertNotIn("SECRET_MARKER", str(r))
            self.assertEqual(r["observations"][0]["status"], "source_reference_not_verified")

    def test_invalid_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            for kwargs in ({"mode":"wrong"}, {"workers":0}, {"workers":True}, {"workers":9}):
                with self.assertRaises(ValueError):
                    scan(tmp, **kwargs)
