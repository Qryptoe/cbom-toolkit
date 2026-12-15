import importlib.util
import unittest
from unittest.mock import patch
from qryptoe_pcde.qm50_tls_policy import group_policy,probe_server_curve_api
from qryptoe_pcde.qm50_tls_recipe import prepare,execute
from tools.benchmark_qm50_tls_policy import benchmark

class QM50TLSPolicyTests(unittest.TestCase):
    def test_exact_hybrid_metadata(self):
        evidence={"status":"key_share_observed","group_code":4588,"group":"X25519MLKEM768",
                  "family":"hybrid_pqc_traditional","server_share_bytes":1120}
        self.assertTrue(group_policy(evidence,4588)["permitted"])
        for key,value in (("group_code",29),("status","no_final_server_hello"),
                          ("family","unknown"),("server_share_bytes",32),("group",None)):
            self.assertFalse(group_policy(dict(evidence,**{key:value}),4588)["permitted"])

    def test_unknown_never_permitted(self):
        for ev in (None,{},{"status":"parse_failed","group_code":4588}):
            self.assertFalse(group_policy(ev,4588)["permitted"])

    def test_invalid_policy_rejected(self):
        for value in (True,"4588",65000):
            with self.assertRaises(ValueError):
                group_policy({},value)

    def test_probe_unsupported_not_pass(self):
        with patch("qryptoe_pcde.qm50_tls_policy.ssl.SSLContext") as ctx:
            ctx.return_value.set_ecdh_curve.side_effect=ValueError("unsupported")
            result=probe_server_curve_api()
        self.assertEqual(result["status"],"unsupported_server_curve_api")
        self.assertFalse(result["hybrid_handshake_executed"])

    def test_probe_api_acceptance_not_handshake(self):
        with patch("qryptoe_pcde.qm50_tls_policy.ssl.SSLContext"):
            r=probe_server_curve_api()
        self.assertEqual(r["status"],"server_curve_api_accepted_unqualified")
        self.assertFalse(r["hybrid_handshake_executed"])

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional crypto library")
    def test_actual_classical_control_and_gate(self):
        r=benchmark()
        self.assertTrue(r["classical_control"]["application_data_exchanged"])
        self.assertFalse(r["hybrid_required_classical_peer"]["application_data_exchanged"])

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional crypto library")
    def test_parse_failure_blocks_application_data(self):
        from qryptoe_pcde.qm50_tls_group import ParseError
        fixture=prepare("none")
        with patch("qryptoe_pcde.qm50_tls_group.observe",side_effect=ParseError("invalid")):
            r=execute(fixture,required_group=4588)
        self.assertEqual(r["status"],"not_accepted")
        self.assertFalse(r["application_data_exchanged"])

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional crypto library")
    def test_trust_failure_not_accepted(self):
        r=execute(prepare("untrusted_peer"),required_group=4588)
        self.assertEqual(r["status"],"not_accepted")
        self.assertEqual(r["failure"],"certificate_verification")
