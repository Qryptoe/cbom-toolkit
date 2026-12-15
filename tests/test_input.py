import tempfile
import unittest
from pathlib import Path
from qryptoe_cbom.input import read_document
from qryptoe_cbom import inspect_bom

class InputTests(unittest.TestCase):
    def read(self, data, **kwargs):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.json"
            p.write_bytes(data)
            return read_document(p, **kwargs)

    def test_regular(self):
        self.assertEqual(self.read(b'{"a":1}'), {"a":1})

    def test_byte_limit(self):
        with self.assertRaisesRegex(ValueError,"byte limit"):
            self.read(b'{"a":1}',max_bytes=3)

    def test_depth(self):
        with self.assertRaisesRegex(ValueError,"structural limit"):
            self.read(b"["*70+b"0"+b"]"*70)

    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError,"Duplicate"):
            self.read(b'{"a":1,"a":2}')

    def test_overflow_float(self):
        with self.assertRaisesRegex(ValueError,"Nonfinite"):
            self.read(b'{"a":1e999}')

    def test_invalid_utf8(self):
        with self.assertRaises(UnicodeError):
            self.read(b'\xff')

    def test_malformed_asset_type(self):
        with self.assertRaises(ValueError):
            inspect_bom({"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                {"type":"cryptographic-asset","name":"a","cryptoProperties":{"assetType":[]}}]})
