"""End-to-end diagnostic privacy checks with synthetic marker values."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "SYNTHETIC-PRIVATE-REF-721"

class CliPrivacyTests(unittest.TestCase):
    def run_cli(self, document, *flags):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            return subprocess.run([sys.executable, "-m", "qryptoe_cbom", str(path), *flags],
                                  cwd=ROOT, capture_output=True, text=True, timeout=15)

    def duplicate_ref_document(self):
        return {"bomFormat":"CycloneDX","specVersion":"1.7",
                "components":[{"type":"application","name":"first","bom-ref":MARKER},
                              {"type":"application","name":"second","bom-ref":MARKER}]}

    def test_default_error_does_not_disclose_ref(self):
        r = self.run_cli(self.duplicate_ref_document())
        self.assertEqual(r.returncode,2)
        self.assertNotIn(MARKER,r.stderr)
        self.assertNotIn("Traceback",r.stderr)
        self.assertEqual(r.stdout,"")

    def test_verbose_error_is_explicit_opt_in(self):
        r = self.run_cli(self.duplicate_ref_document(),"--verbose-errors")
        self.assertEqual(r.returncode,2)
        self.assertIn(MARKER,r.stderr)

    def test_schema_error_redaction(self):
        doc = {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
               "components":[{"type":MARKER,"name":"synthetic"}]}
        r = self.run_cli(doc,"--validate")
        self.assertEqual(r.returncode,2)
        self.assertNotIn(MARKER,r.stderr)
        self.assertNotIn("Traceback",r.stderr)
