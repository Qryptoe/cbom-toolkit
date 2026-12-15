"""Preflight classification tests; no namespace creation in unit tests."""
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools import qualify_pcde_pilot_environment as pilot


class PilotPreflightTests(unittest.TestCase):
    def check(self, namespace_rc):
        with patch.object(pilot.sys,"platform","linux"), \
             patch.object(pilot.sys,"version_info",(3,12,16)), \
             patch.object(pilot.platform,"machine",return_value="x86_64"), \
             patch.object(pilot.os,"geteuid",return_value=1000,create=True), \
             patch.object(pilot.shutil,"which",return_value="/usr/bin/tool"), \
             patch.object(Path,"is_file",return_value=True), \
             patch.object(Path,"read_text",return_value="cpu memory pids"), \
             patch.object(pilot,"available",return_value=(True,None)), \
             patch.object(pilot.subprocess,"run",return_value=SimpleNamespace(returncode=namespace_rc,stderr="denied" if namespace_rc else "")):
            return pilot.preflight()

    def test_namespace_denial_blocks(self):
        result=self.check(1)
        self.assertEqual(result["status"],"blocked")
        self.assertFalse(result["checks"]["namespace_creation"])
        self.assertEqual(result["combined_execution"],"not_run")

    def test_prerequisites_are_not_qualification(self):
        result=self.check(0)
        self.assertEqual(result["status"],"prerequisites_present_not_qualified")
        self.assertEqual(result["pilot_gate"],"blocked")
        self.assertEqual(result["combined_execution"],"not_run")
