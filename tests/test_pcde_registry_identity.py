"""Registry candidate naming is separate from strict exposure and raw evidence."""
import copy
import json
import unittest
from pathlib import Path
from qryptoe_pcde.detectors import GROUPS
from qryptoe_pcde.registry_identity import candidate, ROWS
from qryptoe_pcde.export import reconcile
from qryptoe_pcde.readiness import build_review, digest
from qryptoe_cbom import inspect_bom
from qryptoe_cbom.schema import validate_bom

ROOT=Path(__file__).resolve().parents[1]


def reports():
    tokens=[{"path":"synthetic.py","line":i,"column":1,"detector":detector,"label":label,
             "status":"source_reference_not_verified"}
            for i,(detector,label) in enumerate(ROWS,1)]
    return ({"format":"qryptoe-pcde-observations/0.1","observations":tokens,"skipped":[]},
            {"format":"qryptoe-pcde-public-object-observations/0.1","observations":[],"coverage_gaps":[]},
            {"format":"qryptoe-pcde-library-observations/0.1","observations":[],"coverage_gaps":[]})


class RegistryIdentityTests(unittest.TestCase):
    def test_every_detector_label_mapped(self):
        self.assertEqual(set(ROWS),{(group,label) for group,labels in GROUPS.items() for label in labels})

    def test_pinned_crosswalk_matches_finite_table(self):
        doc=json.loads((ROOT/"docs/registry-alignment/registry-token-crosswalk.json").read_text())
        schema=json.loads((ROOT/"schemas/cryptography-defs.schema.json").read_text())
        families=schema["definitions"]["algorithmFamiliesEnum"]["enum"]
        for row in doc["rows"]:
            record=candidate(row["detector"],row["label"])
            for key in ("family","variant","primitive"):
                self.assertEqual(record[key],row["candidate_registry_"+key] if key=="family" else row["candidate_"+key])
            self.assertEqual(record["parameter_set_identifier"],row["parameter_set_identifier"])
            self.assertEqual(record["status"],row["status"])
            self.assertEqual(record["registry_blob_sha1"],doc["registry"]["git_blob_sha1"])
            if record["family"] is not None:
                self.assertIn(record["family"],families)

    def test_ambiguous_and_unknown_remain_unknown(self):
        for pair in (("rsa","RSA"),("unknown","RSA-PSS"),("rsa","new-label")):
            r=candidate(*pair)
            self.assertIsNone(r["family"])
            self.assertIsNone(r["variant"])
            self.assertIsNone(r["primitive"])

    def test_exact_variant_and_family_only(self):
        self.assertEqual(candidate("curve25519","X25519")["variant"],"x25519")
        self.assertEqual(candidate("hash","SHA-256")["family"],"SHA-2")
        self.assertEqual(candidate("rsa","RSA-PSS")["family"],"RSASSA-PSS")
        for pair in (("ml_kem","ML-KEM"),("ml_dsa","ML-DSA"),("hash_signature","SLH-DSA"),("block_cipher","AES")):
            record=candidate(*pair)
            self.assertIsNone(record["variant"])
            self.assertIsNone(record["parameter_set_identifier"])
        self.assertIsNone(candidate("block_cipher","AES")["primitive"])

    def test_export_profile_preserves_observations_and_strict_exposure(self):
        legacy,old=reconcile(*reports())
        bom,evidence=reconcile(*reports(),registry_names=True)
        validate_bom(bom)
        self.assertEqual(old["by_bom_ref"],evidence["by_bom_ref"])
        self.assertEqual(old["unexported_observations"],evidence["unexported_observations"])
        self.assertEqual(old["coverage_gaps"],evidence["coverage_gaps"])
        self.assertEqual(inspect_bom(legacy)["exposure_counts"],inspect_bom(bom)["exposure_counts"])
        self.assertNotIn("dependencies",bom)
        for comp in bom["components"]:
            props=comp["cryptoProperties"]
            if props["assetType"]=="algorithm":
                self.assertEqual(props,{"assetType":"algorithm"})
                self.assertIn({"name":"qryptoe:pcde:evidence_status","value":"source_reference_not_verified"},comp["properties"])
        self.assertIn("x25519",{c["name"] for c in bom["components"]})
        self.assertIn("RSA (source reference)",{c["name"] for c in bom["components"]})

    def test_legacy_default_unchanged_and_profile_deterministic(self):
        self.assertEqual(reconcile(*reports()),reconcile(*reports(),registry_names=False))
        a=reports()
        b=copy.deepcopy(a)
        b[0]["observations"].reverse()
        self.assertEqual(reconcile(*a,registry_names=True),reconcile(*b,registry_names=True))
        self.assertEqual(reconcile(*a,registry_names=True),reconcile(*a,registry_names=True,optimize_tokens=False))

    def test_changed_content_requires_new_approval_binding(self):
        a,e=reconcile(*reports())
        b,f=reconcile(*reports(),registry_names=True)
        self.assertNotEqual(digest(a),digest(b))
        self.assertNotEqual(digest(build_review(a,e)),digest(build_review(b,f)))
        with self.assertRaises(ValueError):
            build_review(b,e)
