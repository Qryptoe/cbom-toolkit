import os
from pathlib import Path
import tempfile
import unittest
from qryptoe_cbom.input import read_document

class PrivateInputTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def test_valid_regular_input(self):
        p=self.root/"input.json"
        p.write_text('{"a":1}',encoding="utf-8")
        self.assertEqual(read_document(p),{"a":1})
    def test_directory_rejected(self):
        with self.assertRaises((ValueError,OSError)):
            read_document(self.root)
    @unittest.skipUnless(hasattr(os,"mkfifo"),"POSIX FIFO test")
    def test_fifo_rejected(self):
        p=self.root/"pipe"
        os.mkfifo(p)
        with self.assertRaises((ValueError,OSError)):
            read_document(p)
    @unittest.skipUnless(os.name=="posix","POSIX symlink test")
    def test_final_symlink_rejected(self):
        target=self.root/"target.json"
        target.write_text("{}",encoding="utf-8")
        link=self.root/"link.json"
        link.symlink_to(target)
        with self.assertRaises((ValueError,OSError)):
            read_document(link)
