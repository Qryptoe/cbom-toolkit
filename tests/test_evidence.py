import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from qryptoe_cbom import inspect_bom

MARKER = "SYNTHETIC-PRIVATE-EVIDENCE-927"
def fixture(name="ML-KEM-768", **alg):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"name": MARKER, "type": "application"}]}},
            "components": [{"type": "cryptographic-asset", "name": name, "bom-ref": "algo",
                            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg},
                            "evidence": {"occurrences": [{"location": MARKER, "line": 1}]},
                            "properties": [{"name": "producer:status", "value": MARKER}]}]}

class EvidenceTests(unittest.TestCase):
    def test_default_unchanged(self):
        r = inspect_bom(fixture())
        self.assertNotIn("producer_evidence", r)
        self.assertNotIn("name_candidate", r["assets"][0])
        self.assertNotIn(MARKER, json.dumps(r))

    def test_summary_counts_without_values(self):
        r = inspect_bom(fixture(), evidence_summary=True)
        self.assertEqual(r["assets"][0]["producer_evidence"]["occurrence_count"], 1)
        self.assertEqual(r["assets"][0]["producer_evidence"]["property_count"], 1)
        self.assertEqual(r["assets"][0]["producer_evidence"]["source_pointer"], "/components/0")
        self.assertNotIn(MARKER, json.dumps(r))

    def test_opt_in_full_preservation_no_mutation(self):
        d = fixture()
        original = copy.deepcopy(d)
        r = inspect_bom(d, include_evidence=True)
        raw = r["assets"][0]["producer_evidence"]["reported_values"]
        self.assertEqual(raw["evidence"], original["components"][0]["evidence"])
        self.assertEqual(raw["properties"], original["components"][0]["properties"])
        self.assertEqual(r["producer_evidence"]["reported_values"]["metadata"]["tools"], original["metadata"]["tools"])
        raw["evidence"]["occurrences"][0]["location"] = "changed"
        self.assertEqual(d, original)

    def test_nested_pointer(self):
        d = fixture()
        d["metadata"]["component"] = {"type": "application", "name": "root", "components": d.pop("components")}
        a = inspect_bom(d, evidence_summary=True)["assets"][0]
        self.assertEqual(a["producer_evidence"]["source_pointer"], "/metadata/component/components/0")

    def test_candidate_does_not_promote(self):
        d = fixture(nistQuantumSecurityLevel=3)
        baseline = inspect_bom(d)
        r = inspect_bom(d, name_candidates=True)
        a = r["assets"][0]
        self.assertEqual(a["name_candidate"]["candidate_parameter_set"], "768")
        self.assertEqual(a["name_candidate"]["status"], "unverified_name_candidate")
        self.assertEqual(a["exposure"], baseline["assets"][0]["exposure"])
        self.assertEqual(r["dependency_analysis"], baseline["dependency_analysis"])

    def test_candidate_level_conflict(self):
        a = inspect_bom(fixture(nistQuantumSecurityLevel=5), name_candidates=True)["assets"][0]
        self.assertEqual(a["name_candidate"]["status"], "candidate_conflict")
        self.assertIn("name_level_disagreement", a["name_candidate"]["disagreements"])

    def test_candidate_oid_conflict(self):
        d = fixture()
        d["components"][0]["cryptoProperties"]["oid"] = "2.16.840.1.101.3.4.4.1"
        a = inspect_bom(d, name_candidates=True)["assets"][0]
        self.assertIn("name_oid_disagreement", a["name_candidate"]["disagreements"])
        self.assertEqual(a["exposure"]["identified_parameter_set"], "512")

    def test_generic_does_not_guess_parameter(self):
        a = inspect_bom(fixture("ML-KEM", nistQuantumSecurityLevel=3), name_candidates=True)["assets"][0]
        self.assertIsNone(a["name_candidate"]["candidate_parameter_set"])

    def test_no_substring_or_legacy_alias(self):
        for name in ("my-ML-KEM-768-config", "Kyber", "ML-KEM (Kyber)", "ML-DSA (Dilithium)"):
            a = inspect_bom(fixture(name), name_candidates=True)["assets"][0]
            self.assertEqual(a["name_candidate"]["status"], "no_exact_name_match")

    def test_malformed_evidence_summary_is_not_count_zero(self):
        d = fixture()
        d["components"][0]["evidence"] = {"occurrences": "wrong"}
        a = inspect_bom(d, evidence_summary=True)["assets"][0]
        self.assertIsNone(a["producer_evidence"]["occurrence_count"])

    def test_non_algorithm_name_not_matched(self):
        d = fixture()
        d["components"][0]["cryptoProperties"] = {"assetType": "certificate"}
        self.assertEqual(inspect_bom(d, name_candidates=True)["assets"][0]["name_candidate"]["status"], "not_applicable")

    def test_cli_privacy_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            path.write_text(json.dumps(fixture()), encoding="utf-8")
            for flags, expected in [(("--evidence-summary", "--name-candidates"), False), (("--include-evidence",), True)]:
                r = subprocess.run([sys.executable, "-m", "qryptoe_cbom", str(path), *flags],
                                   capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(MARKER in r.stdout, expected)
