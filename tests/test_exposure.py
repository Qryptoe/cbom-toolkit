import unittest
from qryptoe_cbom import inspect_bom

def asset(ref, family=None, parameter=None, level=None, primitive=None, oid=None, name=None):
    props = {"assetType": "algorithm", "algorithmProperties": {}}
    for key, value in (("algorithmFamily", family), ("parameterSetIdentifier", parameter),
                       ("nistQuantumSecurityLevel", level), ("primitive", primitive)):
        if value is not None:
            props["algorithmProperties"][key] = value
    if oid is not None:
        props["oid"] = oid
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name or ref, "cryptoProperties": props}

def report(*assets, dependencies=None):
    return inspect_bom({"bomFormat": "CycloneDX", "specVersion": "1.7",
                        "components": list(assets), "dependencies": dependencies or []})

def exposure(a):
    return report(a)["assets"][0]["exposure"]

class ExposureTests(unittest.TestCase):
    def test_rsa(self):
        self.assertEqual(exposure(asset("a", "RSASSA-PSS", level=0))["classification"],
                         "classical_public_key_exposure")

    def test_classical_conflicting_positive_level(self):
        r = report(asset("a", "ECDH", level=3))
        self.assertEqual(r["assets"][0]["exposure"]["classification"], "conflicting_evidence")
        self.assertEqual(len(r["dependency_analysis"]["review_candidates"]), 1)

    def test_pqc_exact(self):
        self.assertEqual(exposure(asset("a", "ML-KEM", "768", 3, "kem"))["classification"],
                         "standardized_pqc_identifier")

    def test_pqc_parameter_mismatch(self):
        self.assertEqual(exposure(asset("a", "ML-DSA", "65", 5))["classification"], "conflicting_evidence")

    def test_pqc_parameter_missing(self):
        self.assertEqual(exposure(asset("a", "ML-KEM", level=3))["classification"], "pqc_parameter_review")

    def test_no_name_guess(self):
        self.assertEqual(exposure(asset("a", level=3, name="ML-KEM-768"))["classification"], "unclassified")

    def test_oid_only(self):
        self.assertEqual(exposure(asset("a", oid="2.16.840.1.101.3.4.4.2"))["classification"],
                         "standardized_pqc_identifier")

    def test_oid_conflict(self):
        self.assertEqual(exposure(asset("a", "ML-DSA", oid="2.16.840.1.101.3.4.4.2"))["classification"],
                         "conflicting_evidence")

    def test_primitive_conflict(self):
        self.assertEqual(exposure(asset("a", "ML-KEM", "768", 3, "signature"))["classification"],
                         "conflicting_evidence")

    def test_symmetric_review(self):
        self.assertEqual(exposure(asset("a", "AES", "256", 5))["classification"], "symmetric_or_hash_review")

    def test_mixed_combiner(self):
        r = report(asset("c", primitive="combiner"), asset("p", "ML-KEM", "768", 3),
                   asset("x", "ECDH", level=0), dependencies=[{"ref": "c", "dependsOn": ["p", "x"]}])
        e = r["assets"][0]["exposure"]
        self.assertEqual(e["classification"], "reported_mixed_combiner_review")
        self.assertEqual(e["assurance"], "inventory_only")

    def test_provides_not_combiner_members(self):
        r = report(asset("c", primitive="combiner"), asset("p", "ML-KEM", "768", 3),
                   asset("x", "ECDH", level=0), dependencies=[{"ref": "c", "provides": ["p", "x"]}])
        self.assertEqual(r["assets"][0]["exposure"]["classification"], "combiner_review")

    def test_non_algorithm(self):
        a = asset("a")
        a["cryptoProperties"] = {"assetType": "certificate"}
        self.assertEqual(exposure(a)["classification"], "non_algorithm_review")

    def test_schema_level_six_not_nist_category(self):
        self.assertIn("schema_value_6_not_a_nist_category_1_to_5", exposure(asset("a", level=6))["issues"])
