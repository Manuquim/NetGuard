import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import security_check as gate

ROOT = Path(__file__).resolve().parents[1]


class GateTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((ROOT / "security/security-plan.json").read_text())

    def test_plan_and_negative_controls(self):
        self.assertEqual(gate.validate(self.plan, ROOT, False)[0], [])
        for field, value in (("reviewed_by", ""), ("status", "pending"),
                             ("evidence", ["../outside.md"]), ("evidence", [])):
            with self.subTest(field=field):
                plan = copy.deepcopy(self.plan)
                plan["controls"][0][field] = value
                self.assertTrue(gate.validate(plan, ROOT, False)[0])
        self.plan["owner"] = ""
        self.assertTrue(gate.validate(self.plan, ROOT, False)[0])

    def test_missing_check(self):
        self.plan["checks"].pop()
        self.assertTrue(gate.validate(self.plan, ROOT, False)[0])

    def test_command_failures_block(self):
        with patch.object(sys, "argv", ["security_check.py"]), patch.object(gate.subprocess, "run") as run:
            for failure in (FileNotFoundError(), subprocess.TimeoutExpired("scanner", 1)):
                run.side_effect = failure
                with patch("sys.stderr"), patch("sys.stdout"):
                    self.assertEqual(gate.main(), 1)
            run.side_effect = None
            run.return_value.returncode = 1
            with patch("sys.stderr"), patch("sys.stdout"):
                self.assertEqual(gate.main(), 1)
            self.assertEqual(run.call_count, 12)
