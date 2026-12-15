import importlib.util
import unittest
from qryptoe_pcde.qm50_tls_recipe import prepare,execute
from tools.benchmark_qm50_tls import benchmark

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional crypto library not installed")
class QM50TLSRecipeTests(unittest.TestCase):
    def test_actual_tls13_and_data_exchange(self):
        r=execute(prepare("none"))
        self.assertEqual(r["status"],"synthetic_tls_checks_passed")
        self.assertEqual(r["tls_version"],"TLSv1.3")
        self.assertTrue(all(r["checks"].values()))
        self.assertEqual(r["kem_group"],"not_observed")

    def test_untrusted_and_wrong_hostname(self):
        for fault in ("untrusted_peer","wrong_hostname"):
            r=execute(prepare(fault))
            self.assertEqual(r["status"],"not_accepted")
            self.assertEqual(r["failure"],"certificate_verification")

    def test_version_mismatch(self):
        r=execute(prepare("version_mismatch"))
        self.assertEqual(r["status"],"not_accepted")
        self.assertEqual(r["failure"],"tls_handshake")

    def test_fresh_certificates(self):
        a=execute(prepare("none"))
        b=execute(prepare("none"))
        self.assertNotEqual(a["certificate_sha256"],b["certificate_sha256"])

    def test_all_controls_and_no_authority(self):
        for r in benchmark()["results"]:
            self.assertFalse(r["execution_authorized"])
            self.assertFalse(r["operational_security_verified"])
            self.assertEqual(r["kem_group"],"not_observed")
