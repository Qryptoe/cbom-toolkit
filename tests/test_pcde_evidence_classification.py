"""Keep lexical identity and reported classification separate from usage."""
import copy
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.export import reconcile
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.evidence_classification import classify_evidence,main
from test_pcde_registry_identity import reports
from test_pcde_export import reports as mixed_reports


class EvidenceClassificationTests(unittest.TestCase):
    def setUp(self):
        self.bom,self.evidence=reconcile(*reports(),registry_names=True)

    def row(self,report,label):
        return next(r for r in report["components"] if r["registry_identity"]
                    and r["registry_identity"]["source_label"]==label)

    def component(self,label):
        return next(c for c in self.bom["components"]
                    if any(e["observation"].get("label")==label for e in
                           self.evidence["by_bom_ref"][c["bom-ref"]]))

    def rebind(self):
        self.evidence["cbom_canonical_json_sha256"]=digest(self.bom)

    def test_all_tokens_have_independent_dimensions(self):
        result=classify_evidence(self.bom,self.evidence)
        self.assertEqual(result["component_count"],17)
        self.assertEqual(result["review_route_counts"],{
            "classical_reference_review":6,"protocol_configuration_review":2,
            "pqc_reference_review":5,"symmetric_or_hash_reference_review":4})
        self.assertEqual(result["unexported_observation_count"],1)
        for row in result["components"]:
            self.assertEqual(row["operational_usage"],"not_verified")
            self.assertEqual(row["migration_exposure"],"not_established")
            self.assertIsNone(row["migration_required"])
            self.assertEqual(row["evidence_provenance"]["authenticity"],"not_authenticated")
        self.assertEqual(result["approved_tasks"],[])
        self.assertIsNone(result["forecast"])

    def test_legacy_and_opt_in_review_routes_equal(self):
        old,side=reconcile(*reports())
        a=classify_evidence(old,side)
        b=classify_evidence(self.bom,self.evidence)
        self.assertEqual(a["review_route_counts"],b["review_route_counts"])
        self.assertEqual(a["legacy_exposure_counts"],b["legacy_exposure_counts"])
        self.assertEqual([(r["bom_ref"],r["registry_identity"]) for r in a["components"]],
                         [(r["bom_ref"],r["registry_identity"]) for r in b["components"]])

    def test_native_matching_identity_not_operational_usage(self):
        c=self.component("ML-KEM-768")
        c["cryptoProperties"]["algorithmProperties"]={
            "algorithmFamily":"ML-KEM","primitive":"kem","parameterSetIdentifier":"768"}
        self.rebind()
        r=self.row(classify_evidence(self.bom,self.evidence),"ML-KEM-768")
        self.assertEqual(r["legacy_document_classification"],"standardized_pqc_identifier")
        self.assertEqual(r["review_route"],"pqc_reference_review")
        self.assertEqual(r["operational_usage"],"not_verified")
        self.assertEqual(r["identity_issues"],[])

    def test_conflicting_native_parameter(self):
        c=self.component("ML-KEM-768")
        c["cryptoProperties"]["algorithmProperties"]={"algorithmFamily":"ML-KEM","parameterSetIdentifier":"512"}
        self.rebind()
        r=self.row(classify_evidence(self.bom,self.evidence),"ML-KEM-768")
        self.assertEqual(r["review_route"],"identity_conflict_review")
        self.assertIn("native_identity_conflict:parameterSetIdentifier",r["identity_issues"])

    def test_fabricated_oid_and_category_flagged(self):
        c=self.component("ML-DSA-65")
        c["cryptoProperties"]["oid"]="2.16.840.1.101.3.4.3.18"
        c["cryptoProperties"]["algorithmProperties"]={"nistQuantumSecurityLevel":3}
        self.rebind()
        r=self.row(classify_evidence(self.bom,self.evidence),"ML-DSA-65")
        self.assertIn("oid_not_supported_by_token",r["identity_issues"])
        self.assertIn("native_field_not_supported_by_token:nistQuantumSecurityLevel",r["identity_issues"])

    def test_forged_candidate_metadata_not_trusted(self):
        c=self.component("SHA-256")
        next(p for p in c["properties"] if p["name"].endswith("candidate_family"))["value"]="ML-KEM"
        self.rebind()
        r=self.row(classify_evidence(self.bom,self.evidence),"SHA-256")
        self.assertEqual(r["registry_identity"]["family"],"SHA-2")
        self.assertIn("registry_candidate_metadata_conflict",r["identity_issues"])

    def test_changed_bom_without_binding_rejected(self):
        self.component("SHA-256")["name"]="other"
        with self.assertRaises(ValueError):
            classify_evidence(self.bom,self.evidence)

    def test_sidecar_wrong_token_ref_rejected(self):
        c=self.component("SHA-256")
        self.evidence["by_bom_ref"][c["bom-ref"]][0]["observation"]["label"]="MD5"
        with self.assertRaisesRegex(ValueError,"Token reference"):
            classify_evidence(self.bom,self.evidence)

    def test_sidecar_wrong_occurrence_rejected(self):
        c=self.component("SHA-256")
        self.evidence["by_bom_ref"][c["bom-ref"]][0]["observation"]["line"]=999
        with self.assertRaisesRegex(ValueError,"Token occurrence"):
            classify_evidence(self.bom,self.evidence)

    def test_sidecar_claimed_verified_status_rejected(self):
        c=self.component("SHA-256")
        self.evidence["by_bom_ref"][c["bom-ref"]][0]["observation"]["status"]="verified"
        with self.assertRaisesRegex(ValueError,"Unsupported token status"):
            classify_evidence(self.bom,self.evidence)

    def test_non_token_provenance_not_deployment(self):
        bom,evidence=reconcile(*mixed_reports())
        r=classify_evidence(bom,evidence)
        for row in r["components"]:
            if row["evidence_provenance"]["kind"]!="reported_lexical_source_reference":
                self.assertIsNone(row["registry_identity"])
                self.assertEqual(row["operational_usage"],"not_verified")
        self.assertIn("public_object_role_review",r["review_route_counts"])
        self.assertIn("installed_library_review",r["review_route_counts"])

    def test_output_exclusive_and_private(self):
        import json,sys
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            bom,evidence,out=[root/x for x in ("bom.json","evidence.json","view.json")]
            bom.write_text(json.dumps(self.bom))
            evidence.write_text(json.dumps(self.evidence))
            with patch.object(sys,"argv",["classifier",str(bom),str(evidence),"--output",str(out)]):
                self.assertEqual(main(),0)
                original=out.read_bytes()
                self.assertEqual(out.stat().st_mode & 0o077,0)
                self.assertEqual(main(),2)
                self.assertEqual(out.read_bytes(),original)
