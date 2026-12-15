import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.export import canonical, reconcile
from qryptoe_cbom import inspect_bom

def reports():
    t = {"format": "qryptoe-pcde-observations/0.1", "observations": [
        {"path":"a.py","line":1,"column":1,"detector":"rsa","label":"RSA","status":"source_reference_not_verified"},
        {"path":"a.py","line":2,"column":1,"detector":"rsa","label":"RSA","status":"source_reference_not_verified"},
        {"path":"a.py","line":3,"column":1,"detector":"protocol","label":"TLS","status":"source_reference_not_verified"},
        {"path":"a.py","line":4,"column":1,"detector":"certificate","label":"X.509","status":"source_reference_not_verified"}],
        "skipped":[]}
    common = {"spki_sha256":"a"*64,"public_key_family":"RSA","key_size_bits":2048,
              "parameter_set":None,"status":"parsed_public_object_not_operationally_verified"}
    o = {"format":"qryptoe-pcde-public-object-observations/0.1","observations":[
         {"path":"a.pem","line":1,"asset_type":"certificate","detector":"x509_certificate",
          "certificate_sha256":"b"*64,"not_before":"2026-01-01T00:00:00+00:00",
          "not_after":"2027-01-01T00:00:00+00:00","signature_algorithm_oid":"1.2.840.113549.1.1.11",
          "subject_public_key_algorithm_oid":"1.2.840.113549.1.1.1",**common},
         {"path":"b.pub","line":1,"asset_type":"public_key","detector":"spki_public_key",**common}],
         "coverage_gaps":[]}
    l = {"format":"qryptoe-pcde-library-observations/0.1","observations":[
         {"path":"pyproject.toml","detector":"python_crypto_manifest","package":"cryptography",
          "source_format":"pep621_pyproject","source_pointer":"/project/dependencies/0",
          "scope":"dependencies","status":"declared_name_not_resolved","exact_version_reported":"51.0.1"}],
         "coverage_gaps":[]}
    return t,o,l

class ExportTests(unittest.TestCase):
    def test_reconciliation_and_schema(self):
        bom, evidence = reconcile(*reports())
        self.assertEqual(evidence["component_count"], 5)
        self.assertEqual(evidence["cryptographic_asset_count"], 4)
        self.assertEqual(evidence["validation"]["status"], "passed")
        self.assertEqual(evidence["dependency_edge_count"], 0)
        self.assertNotIn("dependencies", bom)
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        self.assertEqual(len(evidence["unexported_observations"]), 1)
    def test_key_correlation(self):
        bom, evidence = reconcile(*reports())
        cert = next(c for c in bom["components"] if c.get("cryptoProperties",{}).get("assetType")=="certificate")
        key = next(c for c in bom["components"] if c.get("cryptoProperties",{}).get("assetType")=="related-crypto-material")
        self.assertEqual(cert["cryptoProperties"]["certificateProperties"]["relatedCryptographicAssets"],
                         [{"type":"publicKey","ref":key["bom-ref"]}])
        self.assertEqual(len(evidence["by_bom_ref"][key["bom-ref"]]),2)
        self.assertNotIn("fingerprint",cert["cryptoProperties"]["certificateProperties"])
    def test_token_never_promoted(self):
        bom, _ = reconcile(*reports())
        rsa = next(c for c in bom["components"] if c["name"] == "RSA (source reference)")
        self.assertEqual(rsa["cryptoProperties"], {"assetType":"algorithm"})
        self.assertEqual(len(rsa["evidence"]["occurrences"]),2)
        r = inspect_bom(bom)
        a = next(a for a in r["assets"] if a["bom_ref"] == rsa["bom-ref"])
        self.assertEqual(a["exposure"]["classification"], "unclassified")
    def test_determinism_and_digest(self):
        a = reports()
        b = copy.deepcopy(a)
        for report in b:
            report["observations"].reverse()
        bom, side = reconcile(*a)
        other, _ = reconcile(*b)
        self.assertEqual(bom, other)
        self.assertEqual(side["cbom_canonical_json_sha256"], hashlib.sha256(canonical(bom).encode("ascii")).hexdigest())
    def test_conflicting_spki_metadata_rejected(self):
        t,o,l=reports()
        o["observations"][1]["key_size_bits"]=4096
        with self.assertRaises(ValueError):
            reconcile(t,o,l)
    def test_empty_partial_inventory(self):
        r=reports()
        for channel in r:
            channel["observations"]=[]
        bom, evidence=reconcile(*r)
        self.assertEqual(evidence["component_count"],0)
        self.assertEqual(bom["compositions"],[{"aggregate":"incomplete"}])
    def test_library_distinct_occurrences(self):
        t,o,l=reports()
        row=copy.deepcopy(l["observations"][0])
        row["source_pointer"]="/project/dependencies/1"
        l["observations"].append(row)
        bom,_=reconcile(t,o,l)
        self.assertEqual(sum(c["type"]=="library" for c in bom["components"]),2)
    def test_duplicate_token_observation_dedup(self):
        t,o,l=reports()
        t["observations"].append(copy.deepcopy(t["observations"][0]))
        bom,e=reconcile(t,o,l)
        rsa=next(c for c in bom["components"] if c["name"]=="RSA (source reference)")
        self.assertEqual(len(e["by_bom_ref"][rsa["bom-ref"]]),2)
