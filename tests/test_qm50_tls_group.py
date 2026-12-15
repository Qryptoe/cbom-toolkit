import importlib.util
import unittest
from qryptoe_pcde.qm50_tls_group import observe,ParseError,HRR
from qryptoe_pcde.qm50_tls_recipe import execute,prepare

def u16(n):
    return n.to_bytes(2,"big")

def ext(kind,body):
    return u16(kind)+u16(len(body))+body

def hello(group,size=32,retry=False,duplicate=False):
    key=u16(group)+(b"" if retry else u16(size)+bytes(size))
    extensions=ext(43,b"\x03\x04")+ext(51,key)
    if duplicate:
        extensions+=ext(51,key)
    body=b"\x03\x03"+(HRR if retry else bytes(32))+b"\x00\x13\x02\x00"+u16(len(extensions))+extensions
    return b"\x02"+len(body).to_bytes(3,"big")+body

def record(body,kind=22):
    return bytes([kind])+b"\x03\x03"+u16(len(body))+body

class QM50TLSGroupTests(unittest.TestCase):
    def test_classical(self):
        r=observe(record(hello(29)))
        self.assertEqual((r["group_code"],r["group"],r["family"]),(29,"x25519","classical"))

    def test_hybrid_wire_fixture_not_runtime_proof(self):
        r=observe(record(hello(4588,1120)))
        self.assertEqual(r["group"],"X25519MLKEM768")
        self.assertEqual(r["server_share_bytes"],1120)
        self.assertFalse(r["operational_security_verified"])

    def test_fragmented_record(self):
        raw=hello(4588,1120)
        self.assertEqual(observe(record(raw[:3])+record(raw[3:]))["group_code"],4588)

    def test_retry_is_not_final(self):
        r=observe(record(hello(4588,retry=True)))
        self.assertEqual(r["status"],"no_final_server_hello")
        self.assertIsNone(r["group_code"])

    def test_retry_and_final_agree(self):
        raw=record(hello(4588,retry=True))+record(hello(4588,1120))
        self.assertTrue(observe(raw)["retry_seen"])
        with self.assertRaises(ParseError):
            observe(record(hello(4588,retry=True))+record(hello(29)))

    def test_invalid_lengths_and_duplicate(self):
        for raw in (record(hello(4588,32)),record(hello(29,duplicate=True)),record(hello(29))[:-1]):
            with self.assertRaises(ParseError):
                observe(raw)

    def test_unknown_group_not_guessed(self):
        r=observe(record(hello(65000)))
        self.assertEqual(r["group_code"],65000)
        self.assertIsNone(r["group"])
        self.assertEqual(r["family"],"unknown")

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional crypto library")
    def test_actual_completed_handshake(self):
        r=execute(prepare("none"),observe_group=True)
        self.assertEqual(r["status"],"synthetic_tls_checks_passed")
        self.assertEqual(r["key_share_evidence"]["status"],"key_share_observed")
        self.assertIsInstance(r["key_share_evidence"]["group_code"],int)
        self.assertFalse(r["operational_security_verified"])
