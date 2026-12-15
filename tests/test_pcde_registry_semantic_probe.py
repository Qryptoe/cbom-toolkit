import unittest
from qryptoe_pcde.registry_semantic_probe import identity_fields, probe_bom
from qryptoe_cbom.schema import validate_bom
from qryptoe_cbom import inspect_bom


class RegistrySemanticProbeTests(unittest.TestCase):
    def test_native_identity_fields(self):
        self.assertEqual(identity_fields("rsa","RSA-PSS","1.7"),
                         {"algorithmFamily":"RSASSA-PSS","primitive":"signature"})
        self.assertEqual(identity_fields("curve25519","X25519","1.7"),
                         {"algorithmFamily":"ECDH","primitive":"key-agree"})
        self.assertEqual(identity_fields("hash","SHA-256","1.7"),
                         {"algorithmFamily":"SHA-2","primitive":"hash"})
        self.assertEqual(identity_fields("ml_kem","ML-KEM-768","1.7"),
                         {"algorithmFamily":"ML-KEM","primitive":"kem","parameterSetIdentifier":"768"})
        self.assertEqual(identity_fields("ml_dsa","ML-DSA-65","1.7"),
                         {"algorithmFamily":"ML-DSA","primitive":"signature","parameterSetIdentifier":"65"})

    def test_unknown_and_family_only(self):
        self.assertEqual(identity_fields("rsa","RSA","1.7"),{})
        self.assertEqual(identity_fields("rsa","wrong","1.7"),{})
        self.assertEqual(identity_fields("block_cipher","AES","1.7"),{"algorithmFamily":"AES"})
        self.assertEqual(identity_fields("ml_kem","ML-KEM","1.7"),
                         {"algorithmFamily":"ML-KEM","primitive":"kem"})
        self.assertEqual(identity_fields("protocol","TLS","1.7"),{})

    def test_version_loss(self):
        for component in probe_bom("1.7")["components"]:
            crypto=component["cryptoProperties"]
            label=next(p["value"] for p in component["properties"] if p["name"].endswith("source_label"))
            corresponding=next(c for c in probe_bom("1.6")["components"] if c["bom-ref"]==component["bom-ref"])
            expected=dict(crypto.get("algorithmProperties",{}))
            expected.pop("algorithmFamily",None)
            self.assertEqual(corresponding["cryptoProperties"].get("algorithmProperties",{}),expected,label)
        with self.assertRaises(ValueError):
            probe_bom("2.0")

    def test_both_schemas_no_fabricated_fields(self):
        for version in ("1.6","1.7"):
            doc=probe_bom(version)
            self.assertEqual(len(doc["components"]),15)
            validate_bom(doc)
            self.assertNotIn("dependencies",doc)
            for c in doc["components"]:
                crypto=c["cryptoProperties"]
                self.assertNotIn("oid",crypto)
                self.assertNotIn("nistQuantumSecurityLevel",crypto.get("algorithmProperties",{}))

    def test_consumer_semantic_gap_explicit(self):
        doc=probe_bom("1.7")
        byname={a["name"]:a["exposure"]["classification"] for a in inspect_bom(doc)["assets"]}
        # Existing strict consumer does not interpret candidate provenance.
        # Native fields affect classification; do not use this projection for source export yet.
        self.assertEqual(byname["ML-KEM-768"],"standardized_pqc_identifier")
        self.assertEqual(byname["RSA"],"unclassified")
        self.assertEqual(byname["SHA-256"],"unclassified")
