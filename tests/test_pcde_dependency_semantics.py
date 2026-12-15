"""Separate reported dependency, provision, association and definition semantics."""
import copy
import unittest
from qryptoe_pcde.export import reconcile
from qryptoe_pcde.readiness import digest
from qryptoe_pcde.dependency_semantics import dependency_semantics
from test_pcde_identifier_reconciliation import fixture


class DependencySemanticsTests(unittest.TestCase):
    def setUp(self):
        t,o,l,c=fixture()
        self.bom,self.evidence=reconcile(t,o,l,configuration_report=c,registry_names=True)
        self.refs=sorted(c["bom-ref"] for c in self.bom["components"])

    def view(self,entries=None):
        bom=copy.deepcopy(self.bom)
        evidence=copy.deepcopy(self.evidence)
        if entries is not None:
            bom["dependencies"]=entries
        evidence["cbom_canonical_json_sha256"]=digest(bom)
        return dependency_semantics(bom,evidence)

    def test_collection_absence_and_empty_distinct(self):
        a,b=self.view(),self.view([])
        self.assertEqual(a["document_dependency_collection"],"not_reported")
        self.assertEqual(b["document_dependency_collection"],"explicit_empty")
        self.assertEqual(a["graph_completeness"],"not_established")
        self.assertEqual(a["node_states"],b["node_states"])

    def test_four_states_per_field(self):
        a,b,c,d=self.refs[:4]
        result=self.view([{"ref":b},{"ref":c,"dependsOn":[],"provides":[]},
                          {"ref":d,"dependsOn":[a],"provides":[a]}])
        rows={r["ref"]:r for r in result["node_states"]}
        for field in ("dependsOn","provides"):
            self.assertEqual([rows[r][field+"_state"] for r in (a,b,c,d)],
                ["entry_not_reported","field_not_reported","explicit_empty","targets_reported"])

    def test_depends_on_and_provides_not_collapsed(self):
        a,b=self.refs[:2]
        result=self.view([{"ref":a,"dependsOn":[b],"provides":[b]}])
        self.assertEqual(result["reported_edge_counts"],{"dependsOn":1,"provides":1})
        self.assertEqual({r["relation"] for r in result["reported_edges"]},{"dependsOn","provides"})
        self.assertTrue(all(r["migration_prerequisite"]=="not_established" for r in result["reported_edges"]))

    def test_unresolved_source_and_target_preserved(self):
        a=self.refs[0]
        result=self.view([{"ref":a,"dependsOn":["missing-target"]},{"ref":"missing-source","provides":[a]}])
        self.assertEqual(result["unresolved_refs"],["missing-source","missing-target"])
        self.assertTrue(all(r["reference_resolution"]=="unresolved" for r in result["reported_edges"]))

    def test_certificate_association_and_hybrid_roles_not_dependencies(self):
        result=self.view()
        self.assertEqual(result["reported_edges"],[])
        self.assertEqual(len(result["reported_certificate_associations"]),1)
        self.assertEqual(result["reported_certificate_associations"][0]["relation"],"publicKey")
        self.assertEqual(len(result["protocol_definition_relationships"]),3)
        self.assertTrue(all(r["deployed_component_ref"] is None for r in result["protocol_definition_relationships"]))

    def test_no_transitive_edges_or_migration_tasks(self):
        a,b,c=self.refs[:3]
        result=self.view([{"ref":a,"dependsOn":[b]},{"ref":b,"dependsOn":[c]}])
        self.assertEqual(len(result["reported_edges"]),2)
        self.assertNotIn((a,c),{(r["source"],r["target"]) for r in result["reported_edges"]})
        self.assertEqual(result["operational_dependency_edges_verified"],0)
        self.assertEqual(result["migration_prerequisites_inferred"],0)
        self.assertEqual(result["approved_tasks"],[])
        self.assertIsNone(result["forecast"])

    def test_binding_mismatch_rejected(self):
        self.bom["dependencies"]=[{"ref":self.refs[0],"dependsOn":[self.refs[1]]}]
        with self.assertRaises(ValueError):
            dependency_semantics(self.bom,self.evidence)

    def test_duplicate_entries_rejected(self):
        a=self.refs[0]
        with self.assertRaises(ValueError):
            self.view([{"ref":a},{"ref":a,"dependsOn":[]}])

    def test_relation_order_is_deterministic(self):
        a,b,c=self.refs[:3]
        first=self.view([{"ref":a,"dependsOn":[b,c]},{"ref":b,"provides":[c]}])
        second=self.view([{"ref":b,"provides":[c]},{"ref":a,"dependsOn":[c,b]}])
        # Raw content binding properly changes; semantic rows stay identical.
        self.assertNotEqual(first["cbom_sha256"],second["cbom_sha256"])
        for field in ("node_states","reported_edges","reported_edge_counts","field_state_counts",
                      "reported_certificate_associations","protocol_definition_relationships"):
            self.assertEqual(first[field],second[field])
