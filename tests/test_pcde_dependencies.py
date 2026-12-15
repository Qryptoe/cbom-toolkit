import json
import tempfile
import unittest
from pathlib import Path
from qryptoe_pcde.dependencies import scan_dependencies, python_detector, npm_lock_detector

class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
    def write_json(self, name, data):
        (self.root / name).write_text(json.dumps(data), encoding="utf-8")
    def scan(self):
        return scan_dependencies(self.root)

    def test_python_declarations_and_optional(self):
        (self.root / "pyproject.toml").write_text(
            '[project]\ndependencies=["Cryptography==51.0.1", "pycryptodome>=3.20", "cryptography-extra"]\n'
            '[project.optional-dependencies]\ntest=["cryptography; python_version > \'3.11\'"]\n')
        rows = self.scan()["observations"]
        self.assertEqual([r["package"] for r in rows], ["cryptography", "pycryptodome", "cryptography"])
        self.assertEqual([r["exact_version_reported"] for r in rows], ["51.0.1", None, None])
        self.assertEqual(rows[2]["scope"], "optional")
        self.assertTrue(all(r["operational_use"] == "not_verified" for r in rows))

    def test_python_direct_reference_not_exposed(self):
        rows, _ = python_detector({"project": {"dependencies": ["cryptography @ https://SYNTHETIC-SECRET@example.invalid/a"]}})
        self.assertEqual(rows[0]["qualifier"], "direct_reference_not_resolved")
        self.assertNotIn("SYNTHETIC-SECRET", json.dumps(rows))

    def test_dynamic_and_missing_project(self):
        self.assertEqual(python_detector({})[1], ["pep621_project_not_reported"])
        self.assertIn("dynamic_dependencies_not_resolved", python_detector({"project":{"dynamic":["dependencies"]}})[1])

    def test_npm_manifest_and_scopes(self):
        self.write_json("package.json", {"dependencies": {"jose": "6.1.0", "jose-extra": "1.0.0"},
                                         "devDependencies":{"node-forge":"^1.3.0"}})
        rows = self.scan()["observations"]
        self.assertEqual([(r["package"], r["scope"], r["exact_version_reported"]) for r in rows],
                         [("jose", "dependencies", "6.1.0"), ("node-forge", "devDependencies", None)])

    def test_npm_lock_nested_entries(self):
        self.write_json("package-lock.json", {"lockfileVersion":3,"packages":{
            "":{"name":"example"}, "node_modules/jose":{"version":"6.1.0"},
            "node_modules/example/node_modules/jose":{"version":"5.0.0"},
            "node_modules/node-forge":{"version":"1.3.1"},
            "node_modules/other":{"version":"1.0.0"}}})
        rows = self.scan()["observations"]
        self.assertEqual(len(rows), 3)
        self.assertEqual({r["exact_version_reported"] for r in rows}, {"6.1.0","5.0.0","1.3.1"})
        self.assertTrue(all(r["installation"] == "not_verified" for r in rows))

    def test_alias_link_rejected(self):
        rows, gaps = npm_lock_detector({"lockfileVersion":2,"packages":{
            "node_modules/jose":{"name":"other","version":"1.0.0"},
            "node_modules/node-forge":{"link":True,"resolved":"../local"}}})
        self.assertEqual(rows, [])
        self.assertEqual(len(gaps), 2)

    def test_unknown_lock_version(self):
        self.assertEqual(npm_lock_detector({"lockfileVersion":1})[1], ["unsupported_lockfile_version"])

    def test_malformed_and_duplicate_json(self):
        (self.root / "pyproject.toml").write_text("[broken")
        (self.root / "package.json").write_text('{"dependencies":{},"dependencies":{"jose":"1.0.0"}}')
        r = self.scan()
        self.assertEqual(r["observations"], [])
        self.assertEqual([g["reason"] for g in r["coverage_gaps"]], ["unparsed_manifest"]*2)

    def test_only_target_names_read(self):
        (self.root / "random.json").write_text('{"dependencies":{"jose":"1.0.0"}}')
        self.write_json("package.json", {"dependencies":{"jose":"https://SYNTHETIC-SECRET@example.invalid/a"}})
        r = self.scan()
        self.assertEqual(r["read_attempts"], 1)
        self.assertIsNone(r["observations"][0]["exact_version_reported"])
        self.assertNotIn("SYNTHETIC-SECRET", json.dumps(r))

    def test_symlink_not_followed(self):
        self.write_json("actual.json", {"dependencies":{"jose":"1.0.0"}})
        try:
            (self.root / "package.json").symlink_to(self.root / "actual.json")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        r = self.scan()
        self.assertEqual(r["read_attempts"], 0)
        self.assertEqual(r["observations"], [])
        self.assertEqual(r["coverage_gaps"][0]["reason"], "non_regular_or_symlink")
