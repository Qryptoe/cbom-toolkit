import copy
import random
import unittest
from qryptoe_pcde.export import reconcile

def reports(rows):
    return ({"format":"qryptoe-pcde-observations/0.1","observations":rows,"skipped":[]},
            {"format":"qryptoe-pcde-public-object-observations/0.1","observations":[],"coverage_gaps":[]},
            {"format":"qryptoe-pcde-library-observations/0.1","observations":[],"coverage_gaps":[]})

def token(path,line,detector,label,column=1):
    return {"path":path,"line":line,"column":column,"detector":detector,"label":label,
            "status":"source_reference_not_verified"}

class OptimizationTests(unittest.TestCase):
    def test_dense_exact_equivalence(self):
        rows=[token(f"project-{i%10}/a.py",i+1,"rsa","RSA") for i in range(1000)]
        rows += [token("a.py",1,"protocol","TLS"),token("a.py",2,"certificate","X.509")]
        self.assertEqual(reconcile(*reports(rows),optimize_tokens=False),
                         reconcile(*reports(rows),optimize_tokens=True))
    def test_duplicates_order_and_distinct_locations(self):
        rows=[token('unicode-\u2603/quoted".py',1,"rsa","RSA"),
              token('unicode-\u2603/quoted".py',1,"rsa","RSA",8),
              token("a.py",10,"rsa","RSA-PSS"),
              token("a.py",2,"protocol","SSH"),
              token("a.py",3,"certificate","X.509")]
        rows.append(copy.deepcopy(rows[0]))
        a=reconcile(*reports(rows),optimize_tokens=False)
        random.Random(42).shuffle(rows)
        b=reconcile(*reports(rows),optimize_tokens=True)
        self.assertEqual(a,b)
    def test_empty(self):
        self.assertEqual(reconcile(*reports([]),optimize_tokens=False),
                         reconcile(*reports([]),optimize_tokens=True))
    def test_no_validation_bypass(self):
        from unittest.mock import patch
        rows=[token("a.py",1,"rsa","RSA")]*4
        for enabled in (True,False):
            with patch("qryptoe_pcde.export.validate_bom",side_effect=ValueError("schema rejected")) as validate:
                with self.assertRaises(ValueError):
                    reconcile(*reports(rows),optimize_tokens=enabled)
                validate.assert_called_once()
