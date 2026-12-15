import copy
import unittest
from qryptoe_pcde.qm50_recipe import qualify,execute,verify_result,run_batch
from tools.benchmark_qm50_recipe import recipe,contexts

class QM50RecipeTests(unittest.TestCase):
    def setUp(self):
        self.recipe=recipe()
        self.contexts=contexts(10)

    def test_reuse_preserves_every_execution(self):
        a=run_batch(self.recipe,self.contexts)
        b=run_batch(self.recipe,self.contexts,reuse=True)
        self.assertEqual(a["results"],b["results"])
        self.assertEqual((a["qualification_calls"],b["qualification_calls"]),(10,1))
        self.assertEqual(b["execution_calls"],10)
        self.assertEqual(b["checks_executed"],40)

    def test_failure_and_unknown_not_accepted(self):
        rows=run_batch(self.recipe,self.contexts,reuse=True)["results"]
        self.assertEqual(rows[0]["status"],"synthetic_checks_passed")
        self.assertEqual(rows[1]["status"],"not_accepted")
        self.assertEqual(rows[2]["status"],"not_accepted")
        self.assertEqual(rows[3]["status"],"not_accepted")
        self.assertIn("unknown",{x["status"] for x in rows[2]["checks"]})

    def test_other_application_cannot_reuse_evidence(self):
        r=execute(qualify(self.recipe),self.contexts[0])
        self.assertTrue(verify_result(self.recipe,self.contexts[0],r))
        self.assertFalse(verify_result(self.recipe,self.contexts[4],r))

    def test_stale_revision_run_and_observation_rejected(self):
        c=self.contexts[0]
        r=execute(qualify(self.recipe),c)
        for field,value in (("deployment_revision","r2"),("run_id","other-run"),("observed",{})):
            new=copy.deepcopy(c)
            new[field]=value
            self.assertFalse(verify_result(self.recipe,new,r))

    def test_recipe_revision_change_rejected(self):
        r=execute(qualify(self.recipe),self.contexts[0])
        self.recipe["revision"]="2"
        self.assertFalse(verify_result(self.recipe,self.contexts[0],r))

    def test_incomplete_or_altered_evidence_rejected(self):
        c=self.contexts[0]
        r=execute(qualify(self.recipe),c)
        r["checks"].pop()
        self.assertFalse(verify_result(self.recipe,c,r))
        r=execute(qualify(self.recipe),self.contexts[1])
        r["status"]="synthetic_checks_passed"
        self.assertFalse(verify_result(self.recipe,self.contexts[1],r))

    def test_required_checks_cannot_be_omitted(self):
        self.recipe["checks"].pop()
        with self.assertRaises(ValueError):
            qualify(self.recipe)

    def test_duplicate_check_and_run_rejected(self):
        self.recipe["checks"].append(copy.deepcopy(self.recipe["checks"][0]))
        with self.assertRaises(ValueError):
            qualify(self.recipe)
        with self.assertRaises(ValueError):
            run_batch(recipe(),[self.contexts[0]]*2,reuse=True)

    def test_boolean_not_integer(self):
        self.contexts[0]["observed"]["peer_verified"]=1
        with self.assertRaises(ValueError):
            run_batch(self.recipe,self.contexts)

    def test_no_operational_authority(self):
        r=run_batch(self.recipe,self.contexts,reuse=True)
        self.assertFalse(r["execution_authorized"])
        for row in r["results"]:
            self.assertFalse(row["execution_authorized"])
            self.assertFalse(row["operational_security_verified"])
