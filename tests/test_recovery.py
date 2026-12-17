"""Simulated nft state survives the agent, without any real system commands."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import agent
import system_tools as tools


class Recovery(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.rule = dict(target="host", direction="input", port="443", proto="tcp", ip="")
        self.table = None
        self.deleted = []
        self.now = 12
        for fixture in (
            patch.dict(os.environ, NG_ENFORCE="1"),
            patch.object(agent, "LEASE", Path(directory.name)/"lease", create=True),
            patch.object(agent, "active", None),
            patch.object(agent, "targets", {"host": ("Linux", None, None)}),
            patch.object(agent, "run", self.run_command),
            patch.object(agent.time, "monotonic", lambda: self.now),
        ):
            fixture.start()
            self.addCleanup(fixture.stop)

    def run_command(self, *args, **kwargs):
        if args == tools.CHECK:
            return
        if args == tools.APPLY:
            if "handle" in kwargs:
                self.deleted.append((kwargs["handle"], kwargs.get("fd")))
                self.table = None
            else:
                self.table = dict(family="inet", name="ng_guard_v1", handle=7,
                                  comment=kwargs.get("owner"))
            return
        self.assertEqual(args, tools.RULESET)
        chain = dict(name=self.table["comment"], family="inet", table="ng_guard_v1") if self.table else {}
        return json.dumps({"nftables": [{"table": self.table}, {"chain": chain}] if self.table else []})

    def test_guard_lost_browser_and_restart(self):
        agent.apply(self.rule,True)
        agent.active=None
        self.now+=61
        agent.reconcile()
        self.assertIsNone(self.table)

    def test_guard_bound_confirmation(self):
        agent.apply(self.rule,True)
        with self.assertRaises(ValueError):
            agent.confirm_trial("wrong")
        ticket=agent.active["trial"]
        agent.confirm_trial(ticket)
        agent.active=None
        self.now+=61
        agent.reconcile()
        self.assertIsNotNone(self.table)
        with self.assertRaises(ValueError):
            agent.confirm_trial(ticket)
        self.now+=240
        agent.reconcile()
        self.assertIsNone(self.table)

    def test_restart_clear_and_reapply(self):
        agent.apply(self.rule)
        agent.active = None
        agent.handle({"op":"clear"})
        self.assertEqual(self.deleted, [(7, None)])
        agent.apply(self.rule)
        self.assertIsNotNone(agent.active)

    def test_restart_expiry(self):
        agent.apply(self.rule)
        agent.active = None
        self.now += 120
        agent.reconcile()
        self.assertEqual(agent.active["until"], 312)
        self.now = 313
        agent.reconcile()
        self.assertEqual(self.deleted, [(7, None)])
        self.assertIsNone(agent.active)

    def test_foreign_replacement(self):
        agent.apply(self.rule)
        self.table["comment"] = "foreign"
        with self.assertRaises(ValueError):
            agent.clear()
        self.assertEqual(self.deleted, [])

    def test_missing_table(self):
        agent.apply(self.rule)
        self.table = None
        agent.clear()
        self.assertEqual(self.deleted, [])
        self.assertIsNone(agent.active)

    def test_invalid_operation_metadata(self):
        with patch.object(tools.os, "name", "posix"), patch.object(tools, "_binary") as binary:
            for kwargs in (dict(handle=True), dict(handle="7;"), dict(handle=-1),
                           dict(owner="bad", policy=(self.rule,None))):
                with self.assertRaises(ValueError):
                    tools.run(*tools.APPLY, **kwargs)
            binary.assert_not_called()

    def test_adapter_refuses_unowned_handle(self):
        with patch.object(tools.os, "name", "posix"), patch.object(tools, "_binary") as binary:
            with self.assertRaises(ValueError):
                tools.run(*tools.APPLY, handle=7)
            binary.assert_not_called()

    def test_missing_docker_pid_keeps_observation(self):
        cid = "docker:" + "b"*64
        agent.targets[cid] = ("Docker", None, ("40", 15))
        with patch.object(agent, "namespace", return_value=8) as ns, patch.object(agent.os,"fstat") as stat:
            stat.return_value.st_ino = 15
            agent.apply(dict(self.rule,target=cid))
            agent.active = None
            ns.side_effect = FileNotFoundError
            with patch.object(agent,"observe",side_effect=lambda: dict(warnings=[])):
                state = agent.handle({"op":"state"})
                self.assertFalse(state["enabled"])
                self.assertTrue(state["warnings"])
                with self.assertRaises(ValueError):
                    agent.clear()
                self.now = 500
                state = agent.handle({"op":"state"})
                self.assertTrue(state["warnings"])
                self.assertTrue(state["enabled"])
                self.assertFalse(agent.LEASE.exists())
                self.assertFalse(self.deleted)
                agent.apply(self.rule)
                self.assertTrue(agent.active)

    def test_reused_docker_pid(self):
        cid = "docker:" + "a"*64
        agent.targets[cid] = ("Docker", None, ("40", 15))
        with patch.object(agent, "namespace", return_value=8), patch.object(agent.os, "fstat") as stat, patch.object(agent.os, "close") as close:
            stat.return_value.st_ino = 15
            agent.apply(dict(self.rule, target=cid))
            agent.active = None
            stat.return_value.st_ino = 16
            with self.assertRaises(ValueError):
                agent.clear()
            close.assert_called_once_with(8)
            self.assertEqual(self.deleted, [])
            stat.return_value.st_ino = 15
            agent.clear()
            self.assertEqual(self.deleted, [(7, 8)])
