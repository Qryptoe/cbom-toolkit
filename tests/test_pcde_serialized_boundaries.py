"""Synthetic checks for reader-compatible, private bounded JSON publication."""
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptoe_cbom import input as reader
from qryptoe_pcde import cache
from qryptoe_pcde.private_io import (
    OutputLimitError, write_bounded_json, write_private_json, write_private_json_pair,
)


class SerializedBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.first = self.root / "first.json"
        self.second = self.root / "second.json"

    def assert_clean(self):
        self.assertEqual(list(self.root.glob(".pcde-stage-*")), [])
        self.assertEqual(list(self.root.glob(".pcde-*")), [])

    def test_exact_utf8_escaped_bytes_and_newline(self):
        value = {"name": "\u2603", "items": [1, 2]}
        expected = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        target = io.BytesIO()
        self.assertEqual(write_bounded_json(target, value, len(expected)), len(expected))
        self.assertEqual(target.getvalue(), expected)
        with self.assertRaises(OutputLimitError):
            write_bounded_json(io.BytesIO(), value, len(expected)-1)

    def test_private_output_round_trip(self):
        value = {"text": "\u2603", "nested": [{"flag": True}]}
        write_private_json(self.first, value)
        self.assertEqual(reader.read_document(self.first), value)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.first.stat().st_mode), 0o600)
        self.assert_clean()

    def test_oversized_single_not_published(self):
        with patch.object(reader, "MAX_BYTES", 16):
            with self.assertRaises(OutputLimitError):
                write_private_json(self.first, {"text": "x"*100})
        self.assertFalse(self.first.exists())
        self.assert_clean()

    def test_structural_limit_not_published(self):
        with patch.object(reader, "MAX_VALUES", 3):
            with self.assertRaises(ValueError):
                write_private_json(self.first, [1, 2, 3])
        self.assertFalse(self.first.exists())
        with patch.object(reader, "MAX_DEPTH", 1):
            with self.assertRaises(ValueError):
                write_private_json(self.first, [[1]])
        self.assertFalse(self.first.exists())
        self.assert_clean()

    def test_nonfinite_and_duplicate_key_rejected(self):
        for value in ({"bad": float("nan")}, {1: "a", "1": "b"}):
            with self.subTest(value=value), self.assertRaises((ValueError, TypeError)):
                write_private_json(self.first, value)
            self.assertFalse(self.first.exists())
        self.assert_clean()

    def test_pair_staged_before_first_publication(self):
        with patch.object(reader, "MAX_BYTES", 32):
            with self.assertRaises(OutputLimitError):
                write_private_json_pair(self.first, {"x": 1}, self.second, {"x": "y"*100})
        self.assertFalse(self.first.exists())
        self.assertFalse(self.second.exists())
        self.assert_clean()

    def test_pair_second_target_exists_rollback(self):
        self.second.write_text("existing")
        with self.assertRaises(FileExistsError):
            write_private_json_pair(self.first, {"x": 1}, self.second, {"x": 2})
        self.assertFalse(self.first.exists())
        self.assertEqual(self.second.read_text(), "existing")
        self.assert_clean()

    def test_pair_success_and_no_overwrite(self):
        write_private_json_pair(self.first, {"x": 1}, self.second, {"x": 2})
        with self.assertRaises(FileExistsError):
            write_private_json(self.first, {"x": 3})
        self.assertEqual(reader.read_document(self.first), {"x": 1})
        self.assertEqual(reader.read_document(self.second), {"x": 2})
        self.assert_clean()

    def test_cache_stream_limit_keeps_existing(self):
        self.first.write_bytes(b"old")
        with patch.object(cache, "MAX_CACHE_BYTES", 12):
            self.assertEqual(cache._save_cache(self.first, {"large": "x"*20}), "not_saved_size_limit")
        self.assertEqual(self.first.read_bytes(), b"old")
        self.assert_clean()

    def test_cache_structural_limit_keeps_existing(self):
        self.first.write_bytes(b"old")
        with patch.object(reader, "MAX_VALUES", 2):
            self.assertEqual(cache._save_cache(self.first, [1, 2]), "not_saved_size_limit")
        self.assertEqual(self.first.read_bytes(), b"old")
        self.assert_clean()

    def test_cache_rejects_duplicate_and_nonfinite(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}'):
            self.first.write_bytes(raw)
            self.assertEqual(cache._load_cache(self.first, "f", self.root), ({}, "unusable"))
