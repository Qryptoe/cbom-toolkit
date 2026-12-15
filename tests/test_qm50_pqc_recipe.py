import importlib.util
import unittest
from qryptoe_pcde.qm50_pqc_recipe import (recipe,qualify,execute,run_batch,semantic_projection,
                                         KEMS,SIGNATURES,CHECKS,UnsupportedParameterSet)

def has_pqc():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem,mldsa
        return hasattr(mlkem,"MLKEM768PrivateKey") and hasattr(mldsa,"MLDSA65PrivateKey")
    except ImportError:
        return False

@unittest.skipUnless(has_pqc(),"optional PQC parser/backend API not installed")
class QM50PQCRecipeTests(unittest.TestCase):
    def row(self,fault="none"):
        return {"application_id":"synthetic-app","deployment_revision":"r1","fault":fault}

    def test_supported_parameter_sets(self):
        for k,s in (("ML-KEM-768","ML-DSA-44"),("ML-KEM-768","ML-DSA-65"),("ML-KEM-1024","ML-DSA-87")):
            r=execute(qualify(recipe(k,s)),self.row(),"run-1")
            self.assertEqual(r["kem"],k)
            self.assertEqual(r["signature_algorithm"],s)
            self.assertEqual(r["checks"],{i:True for i in CHECKS})

    def test_mlkem512_explicit_capability(self):
        from cryptography.hazmat.primitives.asymmetric import mlkem
        if hasattr(mlkem,"MLKEM512PrivateKey"):
            r=execute(qualify(recipe("ML-KEM-512")),self.row(),"run-1")
            self.assertEqual(r["kem"],"ML-KEM-512")
            self.assertEqual(r["checks"],{i:True for i in CHECKS})
        else:
            with self.assertRaises(UnsupportedParameterSet):
                qualify(recipe("ML-KEM-512"))

    def test_ciphertext_alteration_blocks_acceptance(self):
        r=execute(qualify(recipe()),self.row("altered_ciphertext"),"run-1")
        self.assertFalse(r["checks"]["kem_roundtrip"])
        self.assertTrue(r["checks"]["kem_altered_ciphertext_differs"])
        self.assertEqual(r["status"],"not_accepted")
        self.assertTrue(r["checks"]["signature_valid"])

    def test_message_alteration_blocks_acceptance(self):
        r=execute(qualify(recipe()),self.row("altered_message"),"run-1")
        self.assertFalse(r["checks"]["signature_valid"])
        self.assertTrue(r["checks"]["signature_altered_message_rejected"])
        self.assertTrue(r["checks"]["signature_wrong_context_rejected"])
        self.assertEqual(r["status"],"not_accepted")

    def test_reuse_preserves_semantics_and_fresh_runs(self):
        rows=[dict(self.row(f),application_id=str(i)) for i,f in enumerate(("none","altered_ciphertext","altered_message"))]
        a=run_batch(recipe(),rows)
        b=run_batch(recipe(),rows,reuse=True)
        self.assertEqual(semantic_projection(a),semantic_projection(b))
        self.assertNotEqual(a["run_id"],b["run_id"])
        self.assertEqual((a["qualification_calls"],b["qualification_calls"]),(3,1))
        self.assertEqual(a["checks_executed"],15)
        self.assertEqual(b["checks_executed"],15)
        for x,y in zip(a["results"],b["results"],strict=True):
            self.assertNotEqual(x["ciphertext_sha256"],y["ciphertext_sha256"])
            self.assertNotEqual(x["signature_sha256"],y["signature_sha256"])

    def test_revision_and_run_bind_message(self):
        q=qualify(recipe())
        a=execute(q,self.row(),"run-1")
        b=execute(q,dict(self.row(),deployment_revision="r2"),"run-1")
        c=execute(q,self.row(),"run-2")
        self.assertNotEqual(a["context_sha256"],b["context_sha256"])
        self.assertNotEqual(a["message_sha256"],b["message_sha256"])
        self.assertNotEqual(a["message_sha256"],c["message_sha256"])

    def test_no_export_of_secret_or_claim_of_authority(self):
        r=execute(qualify(recipe()),self.row(),"run-1")
        self.assertFalse(r["execution_authorized"])
        self.assertFalse(r["operational_security_verified"])
        for k in r:
            self.assertNotIn("secret",k)
            self.assertNotIn("private_key",k)

    def test_incomplete_recipe_rejected(self):
        spec=recipe()
        spec["checks"].pop()
        with self.assertRaises(ValueError):
            qualify(spec)

    def test_invalid_algorithm_and_context_rejected(self):
        with self.assertRaises(ValueError):
            qualify(recipe("unknown"))
        with self.assertRaises(ValueError):
            run_batch(recipe(),[self.row("unsupported")])

    def test_duplicate_identity_rejected(self):
        with self.assertRaises(ValueError):
            run_batch(recipe(),[self.row()]*2,reuse=True)
