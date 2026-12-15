import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_pcde.export import discover

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional parser not installed")
class ShadowTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/"source.py").write_text("RSA TLS")
    def test_default_does_not_use_shadow(self):
        with patch("qryptoe_pcde.validator_shadow.check_shadow",side_effect=AssertionError("unexpected shadow")):
            _,e=discover(self.root,1)
        self.assertNotIn("validator_shadow",e)
    def test_shadow_does_not_change_cbom_or_evidence(self):
        a,e=discover(self.root,1)
        marker={"status":"agreement_on_accepted_generated_bom"}
        with patch("qryptoe_pcde.validator_shadow.check_shadow",return_value=marker) as check:
            b,f=discover(self.root,1,validator_shadow=True)
        check.assert_called_once_with(b)
        self.assertEqual(a,b)
        self.assertEqual(f.pop("validator_shadow"),marker)
        self.assertEqual(e,f)
    def test_authority_rejects_before_shadow(self):
        with patch("qryptoe_pcde.export.validate_bom",side_effect=ValueError("authority rejected")):
            with patch("qryptoe_pcde.validator_shadow.check_shadow") as check:
                with self.assertRaises(ValueError):
                    discover(self.root,1,validator_shadow=True)
                check.assert_not_called()
    def test_shadow_disagreement_fails_closed(self):
        with patch("qryptoe_pcde.validator_shadow.check_shadow",side_effect=ValueError("shadow rejected")):
            with self.assertRaises(ValueError):
                discover(self.root,1,validator_shadow=True)
