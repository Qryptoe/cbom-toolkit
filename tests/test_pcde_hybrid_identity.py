"""Synthetic protocol identity controls; no actual network negotiation."""
import copy
import unittest
from qryptoe_pcde.export import reconcile
from qryptoe_pcde.hybrid_identity import hybrid_identity,definition,MLKEM,NTRU
from qryptoe_pcde.readiness import digest
from test_pcde_identifier_reconciliation import fixture


class HybridIdentityTests(unittest.TestCase):
    def setUp(self):
        self.t,self.o,self.l,self.c=fixture()

    def add(self,values,operation="replace_list",directive="KexAlgorithms"):
        self.c["observations"].append({"path":"sshd_config","line":len(self.c["observations"])+10,
            "detector":"openssh_server_config","protocol":"ssh","directive":directive,
            "recognized_values":values,"scope":"global_text","operation":operation,
            "status":"configuration_declaration_not_effective_verified","operational_use":"not_verified"})

    def run_view(self):
        bom,evidence=reconcile(self.t,self.o,self.l,configuration_report=self.c,registry_names=True)
        return bom,evidence,hybrid_identity(bom,evidence)

    def test_mlkem_definition_distinct_roles(self):
        _,_,view=self.run_view()
        g=view["constructions"][0]
        self.assertEqual(g["method"],MLKEM)
        self.assertEqual({x["role"]:x["name"] for x in g["constituents"]},
            {"traditional_key_agreement":"x25519","post_quantum_kem":"ML-KEM-768","protocol_hash":"SHA-256"})
        self.assertEqual(g["constituents"][1]["parameter_set_identifier"],"768")
        self.assertTrue(all(x["evidence_kind"]=="protocol_definition_not_independent_observation" for x in g["constituents"]))

    def test_ntru_alias_preserves_original_names(self):
        self.add([NTRU,NTRU+"@openssh.com"])
        _,_,view=self.run_view()
        g=next(g for g in view["constructions"] if g["method"]==NTRU)
        self.assertEqual(g["declaration_count"],1)
        self.assertEqual({x["raw_method"] for x in g["observations"]},{NTRU,NTRU+"@openssh.com"})
        self.assertIsNone(g["constituents"][1]["registry_family"])
        self.assertEqual(g["constituents"][1]["registry_mapping"],"not_in_pinned_registry")

    def test_removal_not_positive_reference(self):
        self.add([NTRU],"remove_from_defaults")
        _,_,view=self.run_view()
        self.assertNotIn(NTRU,{g["method"] for g in view["constructions"]})
        self.assertEqual(view["unresolved_reason_counts"]["removal_not_positive_reference"],1)

    def test_unknown_hybrid_not_split(self):
        self.add(["mlkem999x25519-sha256"])
        _,_,view=self.run_view()
        self.assertEqual(view["unresolved_reason_counts"]["unsupported_hybrid_name"],1)
        self.assertEqual(view["construction_count"],1)
        with self.assertRaises(ValueError):
            definition("mlkem999x25519-sha256")

    def test_wrong_directive_not_hybrid(self):
        self.add([NTRU],directive="HostKeyAlgorithms")
        _,_,view=self.run_view()
        self.assertEqual(view["construction_count"],1)

    def test_duplicate_observations_not_independent(self):
        self.c["observations"].append(copy.deepcopy(self.c["observations"][1]))
        _,_,view=self.run_view()
        self.assertEqual(view["constructions"][0]["declaration_count"],1)

    def test_no_deployment_or_migration_assertions(self):
        bom,evidence,view=self.run_view()
        self.assertEqual(view["cbom_sha256"],digest(bom))
        self.assertEqual(view["evidence_sha256"],digest(evidence))
        self.assertEqual(view["new_independent_asset_count"],0)
        self.assertEqual(view["dependency_edges_inferred"],0)
        self.assertEqual(view["approved_tasks"],[])
        self.assertIsNone(view["forecast"])
        for g in view["constructions"]:
            self.assertIsNone(g["deployment_count"])
            self.assertIsNone(g["migration_completed"])
            self.assertIsNone(g["migration_required"])
            self.assertEqual(g["negotiation"],"not_verified")

    def test_binding_mismatch_rejected(self):
        bom,evidence,_=self.run_view()
        bom["version"]=2
        with self.assertRaises(ValueError):
            hybrid_identity(bom,evidence)

    def test_reordering_preserves_view(self):
        self.add([NTRU])
        _,_,a=self.run_view()
        for report in (self.t,self.o,self.l,self.c):
            report["observations"].reverse()
        _,_,b=self.run_view()
        self.assertEqual(a,b)
