"""Deterministic synthetic interruption controls for the completion protocol."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from qryptoe_pcde.generation import generate, verify_generation

AVAILABLE = (sys.platform == "linux"
             and importlib.util.find_spec("cryptography") is not None
             and importlib.util.find_spec("jsonschema") is not None)

# Fixed synthetic test program: interrupt at precise publication boundaries.
# Never pass external commands or source text to this program.
CHILD = """
import os
from pathlib import Path
import signal
import sys
from unittest.mock import patch
from qryptoe_pcde import generation as g
from qryptoe_pcde.private_io import write_private_json as write

source, dest, phase = sys.argv[1:]
def stop():
    os.kill(os.getpid(), signal.SIGKILL)
def first_only(a, bom, b, evidence):
    write(a, bom)
    stop()
def before_marker(path, value):
    if Path(path).name == g.MARKER:
        stop()
    write(path, value)
if phase == "first":
    with patch.object(g, "write_private_json_pair", first_only):
        g.generate(source, dest, 1)
else:
    with patch.object(g, "write_private_json", before_marker):
        g.generate(source, dest, 1)
"""


@unittest.skipUnless(AVAILABLE, "Linux integrated PCDE dependencies required")
class GenerationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.source = self.home / "source"
        self.source.mkdir()
        self.sample = self.source / "sample.txt"
        self.sample.write_text("RSA TLS ML-KEM-768")
        self.target = self.home / "generation"

    def test_complete_and_verified(self):
        result = generate(self.source, self.target, 1)
        self.assertEqual(result, verify_generation(self.target))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["authenticity"], "not_authenticated")
        self.assertEqual(self.sample.read_text(), "RSA TLS ML-KEM-768")
        self.assertEqual(set(p.name for p in self.target.iterdir()),
                         {"bom.json", "evidence.json", "review.json", "complete.json"})

    def test_interrupted_single_file_rejected(self):
        result = subprocess.run([sys.executable, "-c", CHILD, str(self.source),
                                 str(self.target), "first"], timeout=30, capture_output=True)
        self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
        self.assertTrue((self.target / "bom.json").is_file())
        self.assertFalse((self.target / "evidence.json").exists())
        with self.assertRaises((OSError, ValueError)):
            verify_generation(self.target)
        with self.assertRaises(FileExistsError):
            generate(self.source, self.target, 1)

    def test_interrupted_all_artifacts_before_marker_rejected(self):
        result = subprocess.run([sys.executable, "-c", CHILD, str(self.source),
                                 str(self.target), "marker"], timeout=30, capture_output=True)
        self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
        self.assertEqual(set(p.name for p in self.target.iterdir()),
                         {"bom.json", "evidence.json", "review.json"})
        with self.assertRaises((OSError, ValueError)):
            verify_generation(self.target)
        fresh = self.home / "retry"
        self.assertEqual(generate(self.source, fresh, 1)["status"], "completed")
        self.assertFalse((self.target / "complete.json").exists())

    def test_changed_artifact_rejected(self):
        generate(self.source, self.target, 1)
        path = self.target / "review.json"
        data = json.loads(path.read_text())
        data["approved_tasks"] = ["invented"]
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            verify_generation(self.target)

    def test_changed_marker_rejected(self):
        generate(self.source, self.target, 1)
        path = self.target / "complete.json"
        data = json.loads(path.read_text())
        data["status"] = "in_progress"
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            verify_generation(self.target)

    def test_missing_artifact_rejected(self):
        generate(self.source, self.target, 1)
        (self.target / "evidence.json").unlink()
        with self.assertRaises((OSError, ValueError)):
            verify_generation(self.target)

    def test_existing_directory_never_reused(self):
        generate(self.source, self.target, 1)
        marker = (self.target / "complete.json").read_bytes()
        with self.assertRaises(FileExistsError):
            generate(self.source, self.target, 1)
        self.assertEqual((self.target / "complete.json").read_bytes(), marker)

    def test_nonprivate_or_symlink_artifact_rejected(self):
        generate(self.source, self.target, 1)
        path = self.target / "review.json"
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            verify_generation(self.target)
        path.chmod(0o600)
        other = self.home / "review-copy.json"
        path.rename(other)
        path.symlink_to(other)
        with self.assertRaises(ValueError):
            verify_generation(self.target)

    def test_inside_source_rejected(self):
        with self.assertRaises(ValueError):
            generate(self.source, self.source / "new", 1)
        self.assertFalse((self.source / "new").exists())
