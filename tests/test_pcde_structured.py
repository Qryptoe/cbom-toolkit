import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from qryptoe_pcde.structured import scan_structured

@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional structured parser not installed")
class StructuredTests(unittest.TestCase):
    def setUp(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.serialization = serialization
        self.ec = ec.generate_private_key(ec.SECP256R1())
        self.ed = ed25519.Ed25519PrivateKey.generate()
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "SYNTHETIC-SUBJECT-PRIVATE")])
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(1)
                     .not_valid_before(now).not_valid_after(now + timedelta(days=30))
                     .sign(self.key, hashes.SHA256()))
    def public(self, key, pem=True):
        s = self.serialization
        return key.public_key().public_bytes(s.Encoding.PEM if pem else s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
    def test_certificate_and_matching_spki(self):
        s = self.serialization
        (self.root / "cert.pem").write_bytes(self.cert.public_bytes(s.Encoding.PEM))
        (self.root / "key.pub").write_bytes(self.public(self.key))
        r = scan_structured(self.root)
        cert, key = r["observations"]
        self.assertEqual(cert["public_key_family"], "RSA")
        self.assertEqual(cert["key_size_bits"], 2048)
        self.assertEqual(cert["signature_algorithm_oid"], "1.2.840.113549.1.1.11")
        self.assertEqual(cert["subject_public_key_algorithm_oid"], "1.2.840.113549.1.1.1")
        self.assertEqual(cert["spki_sha256"], key["spki_sha256"])
        self.assertEqual(cert["trust_validation"], "not_performed")
        self.assertNotIn("SYNTHETIC-SUBJECT-PRIVATE", json.dumps(r))
        self.assertNotIn("-----BEGIN", json.dumps(r))
    def test_ec_and_ed_parameters(self):
        (self.root / "a.pub").write_bytes(self.public(self.ec))
        (self.root / "b.der").write_bytes(self.public(self.ed, pem=False))
        a, b = scan_structured(self.root)["observations"]
        self.assertEqual((a["public_key_family"], a["parameter_set"], a["key_size_bits"]), ("EC", "secp256r1", 256))
        self.assertEqual((b["public_key_family"], b["parameter_set"]), ("Ed25519", "Ed25519"))
    def test_der_certificate(self):
        (self.root / "a.cer").write_bytes(self.cert.public_bytes(self.serialization.Encoding.DER))
        a = scan_structured(self.root)["observations"][0]
        self.assertEqual((a["encoding"], a["asset_type"]), ("DER", "certificate"))
    def test_multiple_pem_blocks(self):
        raw = self.cert.public_bytes(self.serialization.Encoding.PEM)
        (self.root / "chain.pem").write_bytes(raw + raw)
        a, b = scan_structured(self.root)["observations"]
        self.assertEqual(a["certificate_sha256"], b["certificate_sha256"])
        self.assertGreater(b["line"], a["line"])
    def test_private_file_exclusion(self):
        s = self.serialization
        private = self.key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
        (self.root / "mixed.pem").write_bytes(self.public(self.key) + private)
        r = scan_structured(self.root)
        self.assertEqual(r["observations"], [])
        self.assertEqual(r["coverage_gaps"][0]["reason"], "private_key_marker_file_excluded")
        self.assertNotIn("-----BEGIN", json.dumps(r))
    def test_malformed_and_unsupported(self):
        (self.root / "bad.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")
        (self.root / "bad.der").write_bytes(b"not der")
        (self.root / "other.pem").write_bytes(b"-----BEGIN SOMETHING-----\nYWJj\n-----END SOMETHING-----\n")
        r = scan_structured(self.root)
        self.assertEqual(r["observations"], [])
        self.assertEqual({x["reason"] for x in r["coverage_gaps"]}, {"unparsed_public_object", "unsupported_or_unparsed_der", "unsupported_pem_label"})
    def test_trailing_der_rejected(self):
        (self.root / "extra.der").write_bytes(self.public(self.key, pem=False) + b"trailing")
        self.assertEqual(scan_structured(self.root)["observations"], [])
    def test_scope_exclusion(self):
        (self.root / "a.key").write_bytes(self.public(self.key))
        (self.root / "a.txt").write_bytes(self.public(self.key))
        r = scan_structured(self.root)
        self.assertEqual(r["read_attempts"], 0)
        self.assertEqual(len(r["coverage_gaps"]), 2)
