import os
import stat
from pathlib import Path
import tempfile
import unittest
from qryptoe_cbom.input import read_document
from qryptoe_pcde.private_io import open_private_output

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

class PrivateOutputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    @unittest.skipUnless(os.name == "posix", "POSIX permission test")
    def test_owner_only_under_permissive_umask(self):
        path = self.root / "output.json"
        prior = os.umask(0)
        try:
            with open_private_output(path) as stream:
                stream.write("{}")
                self.assertEqual(stat.S_IMODE(os.fstat(stream.fileno()).st_mode), 0o600)
        finally:
            os.umask(prior)
        self.assertEqual(path.read_text(encoding="utf-8"), "{}")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_existing_output_unchanged(self):
        path = self.root / "output.json"
        path.write_text("existing", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            open_private_output(path)
        self.assertEqual(path.read_text(encoding="utf-8"), "existing")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink test")
    def test_symlink_never_followed(self):
        target = self.root / "target.json"
        target.write_text("existing", encoding="utf-8")
        link = self.root / "link.json"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            open_private_output(link)
        self.assertEqual(target.read_text(encoding="utf-8"), "existing")
        dangling = self.root / "dangling.json"
        missing = self.root / "missing.json"
        dangling.symlink_to(missing)
        with self.assertRaises(OSError):
            open_private_output(dangling)
        self.assertFalse(missing.exists())
