"""Synthetic cross-channel reference fixtures; no real deployed assets."""
import copy
import unittest
from qryptoe_pcde.export import reconcile
from qryptoe_pcde.identifier_reconciliation import reconcile_identifiers
from qryptoe_pcde.readiness import digest
from test_pcde_registry_identity import reports


def fixture():
    t,o,l=reports()
    common={"path":"synthetic.pem","line":1,"detector":"x509_certificate",
            "asset_type":"certificate","certificate_sha256":"b"*64,"spki_sha256":"a"*64,
            "public_key_family":"Ed25519","parameter_set":"Ed25519","key_size_bits":None,
            "not_before":"2026-01-01T00:00:00+00:00","not_after":"2027-01-01T00:00:00+00:00",
            "signature_algorithm_oid":"1.2.840.113549.1.1.11",
            "subject_public_key_algorithm_oid":"1.3.101.112",
            "status":"parsed_public_object_not_operationally_verified"}
    o["observations"]=[common,{"path":"second.pub","line":None,"detector":"spki_public_key",
        "asset_type":"public_key","spki_sha256":"c"*64,"public_key_family":"X25519",
        "parameter_set":"X25519","key_size_bits":None,"status":"parsed_public_object_not_operationally_verified"}]
    def config(line,directive,values,operation="replace_list"):
        return {"path":"sshd_config","line":line,"detector":"openssh_server_config","protocol":"ssh",
                "directive":directive,"recognized_values":values,"scope":"global_text","operation":operation,
                "status":"configuration_declaration_not_effective_verified","operational_use":"not_verified"}
    c={"format":"qryptoe-pcde-configuration-observations/0.1","observations":[
        config(1,"HostKeyAlgorithms",["ssh-ed25519"]),
        config(2,"KexAlgorithms",["curve25519-sha256","mlkem768x25519-sha256"]),
        config(3,"HostKeyAlgorithms",["ssh-ed25519"],"remove_from_defaults")],"coverage_gaps":[]}
    return t,o,l,c


class IdentifierReconciliationTests(unittest.TestCase):
    def setUp(self):
        t,o,l,c=fixture()
        self.bom,self.evidence=reconcile(t,o,l,configuration_report=c,registry_names=True)
        self.result=reconcile_identifiers(self.bom,self.evidence)

    def group(self,name):
        return next(g for g in self.result["groups"] if g["variant"]==name)

    def test_three_channels_agree_on_identifier_only(self):
        for name in ("Ed25519","x25519"):
            group=self.group(name)
            self.assertEqual(group["channels"],["configuration","public_object","token"])
            self.assertTrue(group["cross_channel_identifier_agreement"])
            self.assertEqual(group["independent_verification"],"not_established")
            self.assertEqual(group["same_deployed_asset"],"not_established")
            self.assertEqual(group["operational_usage"],"not_verified")
            self.assertIsNone(group["migration_required"])
        self.assertEqual(self.result["cross_channel_group_count"],2)

    def test_duplicate_certificate_row_preserves_refs(self):
        group=self.group("Ed25519")
        members=[m for m in group["members"] if m["channel"]=="public_object"]
        self.assertEqual(len(members),1)
        self.assertEqual(len(members[0]["component_refs"]),2)
        self.assertEqual(members[0]["relation"],"reported_subject_public_key_identity")

    def test_removal_and_composite_are_not_positive_members(self):
        self.assertEqual(self.group("Ed25519")["member_count"],3)
        self.assertEqual(self.group("x25519")["member_count"],3)
        self.assertTrue(any(r["reason"]=="removal_not_positive_reference" for r in self.result["unresolved"]))
        self.assertTrue(any(r["configuration_value"]=="mlkem768x25519-sha256" for r in self.result["unresolved"]))

    def test_ambiguous_generic_rsa_and_family_only_not_grouped(self):
        self.assertNotIn("RSA",{g["variant"] for g in self.result["groups"]})
        self.assertNotIn("ML-KEM",{g["variant"] for g in self.result["groups"]})
        self.assertEqual(self.group("RSA-PSS")["channels"],["token"])

    def test_no_edges_or_plan_created(self):
        self.assertEqual(self.result["dependency_edges_inferred"],0)
        self.assertEqual(self.result["approved_tasks"],[])
        self.assertIsNone(self.result["forecast"])
        self.assertEqual(self.result["cbom_sha256"],digest(self.bom))
        self.assertEqual(self.result["evidence_sha256"],digest(self.evidence))

    def test_wrong_public_object_reference_rejected(self):
        side=copy.deepcopy(self.evidence)
        for entries in side["by_bom_ref"].values():
            for entry in entries:
                if entry["channel"]=="public_object":
                    entry["observation"]["spki_sha256"]="d"*64
        with self.assertRaisesRegex(ValueError,"Public object reference"):
            reconcile_identifiers(self.bom,side)

    def test_conflicting_token_metadata_excluded(self):
        bom=copy.deepcopy(self.bom)
        side=copy.deepcopy(self.evidence)
        comp=next(c for c in bom["components"] if c["name"]=="Ed25519")
        next(p for p in comp["properties"] if p["name"].endswith("candidate_family"))["value"]="ECDH"
        side["cbom_canonical_json_sha256"]=digest(bom)
        result=reconcile_identifiers(bom,side)
        group=next(g for g in result["groups"] if g["variant"]=="Ed25519")
        self.assertNotIn("token",group["channels"])
        self.assertIn("identity_conflict_or_mixed_evidence",result["unresolved_reason_counts"])

    def test_deterministic_under_input_reordering(self):
        t,o,l,c=fixture()
        for report in (t,o,l,c):
            report["observations"].reverse()
        bom,side=reconcile(t,o,l,configuration_report=c,registry_names=True)
        self.assertEqual(self.result,reconcile_identifiers(bom,side))
