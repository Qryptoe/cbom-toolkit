"""Synthetic ephemeral-key controls; no production keys or identity assertions."""
import copy
import hashlib
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

from qryptoe_pcde.authorization import (FORMAT,POLICY_FORMAT,PURPOSE,
    signing_bytes,verify_signed_authorization)
from qryptoe_pcde.generation import generate,load_verified_generation
from qryptoe_pcde.readiness import digest

AVAILABLE=(sys.platform=="linux" and importlib.util.find_spec("cryptography") is not None
           and importlib.util.find_spec("jsonschema") is not None)


@unittest.skipUnless(AVAILABLE,"Linux integrated cryptography dependencies required")
class SignedAuthorizationTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name)
        source=home/"source"
        source.mkdir()
        (source/"a.py").write_text("RSA TLS")
        target=home/"generation"
        generate(source,target,1)
        self.marker,self.documents=load_verified_generation(target)
        review=self.documents[2]
        row=next(r for r in review["reviews"] if r["crypto_asset_refs"])
        self.approval={"format":"qryptoe-pcde-plan-approval/0.1",
                       "review_sha256":digest(review),"approved_by":"synthetic-planner",
                       "approved_on":"2026-12-15","approval_basis":"Synthetic only",
                       "review_decisions":[{"review_id":row["id"],"disposition":"linked_to_plan",
                                            "task_ids":["confirm"],"basis":"Synthetic scope"}],
                       "plan":{"format":"qryptoe-migration-plan/0.1","tasks":[
                           {"id":"confirm","title":"Confirm role","asset_refs":row["crypto_asset_refs"]}]}}
        self.key=Ed25519PrivateKey.generate()
        public=self.key.public_key().public_bytes_raw()
        self.now=1797350400
        self.claims={"format":FORMAT,"algorithm":"Ed25519","purpose":PURPOSE,
                     "issuer":"synthetic-planner","audience":"pcde-research","scope_id":"scope-a",
                     "request_id":"request-a","key_id":hashlib.sha256(public).hexdigest(),
                     "generation_sha256":digest(self.marker),"approval_sha256":digest(self.approval),
                     "engine_commit":"a"*40,"issued_at":self.now-10,"expires_at":self.now+60}
        self.policy={"format":POLICY_FORMAT,
                     **{k:self.claims[k] for k in ("issuer","audience","scope_id","request_id","key_id","engine_commit")},
                     "public_key_hex":public.hex(),"not_before":self.now-100,
                     "not_after":self.now+100,"revoked":False}
        self.envelope=self.sign(self.claims)

    def sign(self,claims):
        return {"claims":copy.deepcopy(claims),
                "signature_hex":self.key.sign(signing_bytes(claims)).hex()}

    def check(self,*,envelope=None,policy=None,approval=None,marker=None,documents=None,now=None):
        return verify_signed_authorization(self.marker if marker is None else marker,
            self.documents if documents is None else documents,
            self.approval if approval is None else approval,
            self.envelope if envelope is None else envelope,
            self.policy if policy is None else policy,now=self.now if now is None else now)

    def test_valid_signature_no_pilot_authority(self):
        result=self.check()
        self.assertEqual(result["signature_status"],"verified_against_configured_key")
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["post_quantum"])
        self.assertEqual(result["pilot_gate"],"blocked")
        self.assertEqual(result["handoff"]["approval"]["status"],"local_assertion_not_authenticated")
        self.assertIsNone(result["handoff"]["forecast"])

    def test_bad_signature(self):
        altered=copy.deepcopy(self.envelope)
        altered["signature_hex"]="00"*64
        with self.assertRaisesRegex(ValueError,"signature"):
            self.check(envelope=altered)

    def test_changed_plan(self):
        approval=copy.deepcopy(self.approval)
        approval["plan"]["tasks"][0]["title"]="Changed"
        with self.assertRaisesRegex(ValueError,"content mismatch"):
            self.check(approval=approval)

    def test_changed_generation(self):
        marker=copy.deepcopy(self.marker)
        marker["scope"]="other"
        with self.assertRaisesRegex(ValueError,"content mismatch"):
            self.check(marker=marker)

    def test_changed_document_under_marker(self):
        documents=copy.deepcopy(self.documents)
        documents[2]["approved_tasks"]=["invented"]
        with self.assertRaisesRegex(ValueError,"Generation content"):
            self.check(documents=documents)

    def test_context_even_when_validly_signed(self):
        for field in ("issuer","audience","scope_id","request_id","engine_commit"):
            claims={**self.claims,field:"b"*40 if field=="engine_commit" else "other"}
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,"context mismatch"):
                self.check(envelope=self.sign(claims))

    def test_expired_or_future(self):
        for now in (self.now-11,self.now+60):
            with self.subTest(now=now),self.assertRaisesRegex(ValueError,"validity window"):
                self.check(now=now)

    def test_revoked_or_invalid_policy(self):
        for value in (True,0,None):
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,"revoked"):
                self.check(policy={**self.policy,"revoked":value})

    def test_wrong_trust_key(self):
        with self.assertRaisesRegex(ValueError,"fingerprint"):
            self.check(policy={**self.policy,"public_key_hex":"00"*32})

    def test_key_window(self):
        with self.assertRaisesRegex(ValueError,"validity window"):
            self.check(policy={**self.policy,"not_after":self.now+30})

    def test_strict_claims(self):
        for change in ({"algorithm":"none"},{"expires_at":self.now+86401},{"issued_at":True},
                       {"extra":"claim"},{"purpose":"execute"},{"scope_id":"contains space"}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                signing_bytes({**self.claims,**change})

    def test_signer_must_match_approval(self):
        approval={**self.approval,"approved_by":"someone-else"}
        claims={**self.claims,"approval_sha256":digest(approval)}
        with self.assertRaisesRegex(ValueError,"identity or review"):
            self.check(approval=approval,envelope=self.sign(claims))

    def test_replay_explicitly_not_enforced(self):
        self.assertEqual(self.check()["replay_status"],"not_enforced")
        self.assertEqual(self.check()["replay_status"],"not_enforced")
