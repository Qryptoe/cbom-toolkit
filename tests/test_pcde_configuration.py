import json
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.configuration import nginx, sshd, scan_configuration

class ConfigTests(unittest.TestCase):
    def test_nginx_nested_multiline(self):
        rows,gaps=nginx("http {\n # ssl_protocols SSLv3;\n server {\n ssl_protocols\n TLSv1.2 TLSv1.3;\n }\n}")
        self.assertEqual([(r["line"],r["recognized_values"]) for r in rows],[(4,["TLSv1.2","TLSv1.3"])])
        self.assertEqual(gaps,[])
    def test_nginx_include(self):
        rows,gaps=nginx("include /private/SYNTHETIC-SECRET;\nssl_protocols TLSv1;")
        self.assertEqual(len(rows),1)
        self.assertEqual(gaps,["nginx_include_not_resolved"])
        self.assertNotIn("SYNTHETIC-SECRET",json.dumps([rows,gaps]))
    def test_nginx_unsupported_grammar(self):
        for text in ('set $x "ssl_protocols TLSv1;";','ssl_protocols TLSv1.3','http { ssl_protocols TLSv1.3;'):
            self.assertEqual(nginx(text)[0],[])
            self.assertTrue(nginx(text)[1])
    def test_nginx_unknown_values(self):
        rows,gaps=nginx("ssl_protocols TLSv1.3 UNKNOWN;")
        self.assertEqual(rows,[])
        self.assertEqual(gaps,["unsupported_tls_protocol_values"])
    def test_sshd_explicit_and_modifier(self):
        rows,gaps=sshd("# KexAlgorithms bad\nkexalgorithms +mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms -ssh-rsa")
        self.assertEqual([r["operation"] for r in rows],["append_to_defaults","remove_from_defaults"])
        self.assertEqual(rows[1]["recognized_values"],["ssh-rsa"])
        self.assertEqual(gaps,[])
    def test_sshd_match_and_repeat(self):
        rows,gaps=sshd("KexAlgorithms curve25519-sha256\nKexAlgorithms mlkem768x25519-sha256\nMatch User SYNTHETIC-SECRET\nHostKeyAlgorithms ssh-ed25519")
        self.assertEqual(rows[-1]["scope"],"match_context_unresolved")
        self.assertIn("repeated_sshd_directive_not_resolved",gaps)
        self.assertIn("sshd_match_not_evaluated",gaps)
        self.assertNotIn("SYNTHETIC-SECRET",json.dumps([rows,gaps]))
    def test_sshd_unknown_list_not_invented(self):
        rows,gaps=sshd("KexAlgorithms -diffie-hellman-*\nHostKeyAlgorithms UNKNOWN")
        self.assertEqual(rows,[])
        self.assertEqual(gaps,["unsupported_ssh_algorithm_list"]*2)
    def test_only_exact_filenames_and_suffixless(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"sshd_config").write_text("HostKeyAlgorithms ssh-ed25519")
            (root/"nginx.conf").write_text("ssl_protocols TLSv1.3;")
            (root/"other.conf").write_text("ssl_protocols TLSv1;")
            r=scan_configuration(root)
            self.assertEqual(r["read_attempts"],2)
            self.assertEqual(len(r["observations"]),2)
            self.assertTrue(all(o["operational_use"]=="not_verified" for o in r["observations"]))
    def test_symlink_and_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"sshd_config").write_bytes(b"\xff")
            (root/"target").write_text("ssl_protocols TLSv1.3;")
            try:
                (root/"nginx.conf").symlink_to(root/"target")
            except (OSError,NotImplementedError):
                self.skipTest("symlinks unavailable")
            r=scan_configuration(root)
            self.assertEqual(r["observations"],[])
            self.assertEqual({g["reason"] for g in r["coverage_gaps"]},{"invalid_utf8","non_regular_or_symlink"})
