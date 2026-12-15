import json
import unittest
from pathlib import Path
from qryptoe_cbom.schema import validate_bom

ROOT = Path(__file__).resolve().parents[1] / "interop/fixtures/v0.1"


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class FixtureSpecDraftTests(unittest.TestCase):
    def test_dependency_document_states(self):
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                doc = load(f"CORE-07/missing-vs-empty/schema-probe-{version}.json")
                validate_bom(doc)
                entries = {r["ref"]: r for r in doc["dependencies"]}
                self.assertNotIn("omitted", entries)
                self.assertNotIn("dependsOn", entries["field_omitted"])
                self.assertEqual(entries["empty"]["dependsOn"], [])
                self.assertEqual(entries["reported"]["dependsOn"], ["target"])

    def test_pqc_mapping_and_version_fields(self):
        rows = load("pqc-mapping.json")["rows"]
        self.assertEqual(len(rows), 6)
        for version in ("1.6", "1.7"):
            doc = load(f"CORE-02/pqc-parameter-sets/schema-probe-{version}.json")
            validate_bom(doc)
            for component, row in zip(doc["components"], rows, strict=True):
                crypto = component["cryptoProperties"]
                props = crypto["algorithmProperties"]
                self.assertEqual(component["name"], row["name"])
                self.assertEqual(crypto["oid"], row["oid"])
                self.assertEqual(props["parameterSetIdentifier"], row["parameterSetIdentifier"])
                self.assertEqual(props["primitive"], row["primitive"])
                self.assertNotIn("nistQuantumSecurityLevel", props)
                if version == "1.7":
                    self.assertEqual(props["algorithmFamily"], row["family"])
                else:
                    self.assertNotIn("algorithmFamily", props)

    def test_family_only_unknown(self):
        for version in ("1.6", "1.7"):
            doc = load(f"CORE-03/family-only/schema-probe-{version}.json")
            validate_bom(doc)
            for component in doc["components"]:
                crypto = component["cryptoProperties"]
                props = crypto["algorithmProperties"]
                self.assertNotIn("oid", crypto)
                self.assertNotIn("parameterSetIdentifier", props)
                self.assertNotIn("nistQuantumSecurityLevel", props)
                if version == "1.7":
                    self.assertEqual(props["algorithmFamily"], component["name"])
                else:
                    self.assertNotIn("algorithmFamily", props)

    def test_source_spec_line_positions_not_scanner_results(self):
        folder = ROOT / "CORE-05/source-observation-vs-usage"
        lines = (folder / "source/example.py").read_text(encoding="utf-8").splitlines()
        spec = json.loads((folder / "expected.semantic.json").read_text(encoding="utf-8"))
        self.assertEqual(len(lines), 7)
        self.assertEqual([r["line"] for r in spec["expected_cryptoScan_v1_2_0_hits"]], [1, 2, 3, 6])
        self.assertTrue(lines[0].startswith("# rsa.generate_private_key"))
        self.assertIn("as unused_rsa", lines[1])
        self.assertIn("import rsa", lines[2])
        self.assertIn("return rsa.generate_private_key", lines[5])
        self.assertEqual(lines[6], "# RSA alone is a generic reference.")
        self.assertEqual(spec["unsupported_or_negative"][0]["line"], 7)
        self.assertEqual(spec["operational_usage"], "not_verified")

    def test_independent_source_assertion_contract(self):
        spec = load("CORE-05/source-observation-vs-usage/expected.semantic.json")
        groups = {row["id"]: row for row in spec["assertion_groups"]}
        self.assertEqual(groups["CORE-05-D01"]["expected"],
                         [{"line": line, "algorithm": "rsa"} for line in (1, 2, 3, 6)])
        self.assertEqual(groups["CORE-05-D02"]["expected"], 1)
        self.assertEqual(groups["CORE-05-D03"]["expected"], 4)
        self.assertEqual(groups["CORE-05-D04"]["expected"], 0)

    def test_per_row_source_record_consistency(self):
        mapping = load("pqc-mapping.json")
        for row in mapping["rows"]:
            check = row["source_check"]
            self.assertEqual(check["csor"]["resolved_oid"], row["oid"])
            self.assertEqual(check["registry"]["git_blob_sha1"], mapping["registry"]["git_blob_sha1"])
            self.assertEqual(check["registry"]["primitive"], row["primitive"])
            self.assertEqual(check["registry"]["family"], row["family"])
