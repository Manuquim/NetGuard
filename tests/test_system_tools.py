"""Security contract for both platform adapters. Never invoke a firewall."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import system_tools as tools


class CommandBoundary(unittest.TestCase):
    def setUp(self):
        runner = patch.object(tools.subprocess, "run")
        self.launch = runner.start()
        self.addCleanup(runner.stop)
        self.launch.return_value.stdout = b"ok"
        binary = patch.object(tools, "_binary", side_effect=lambda n: str(ROOT / n))
        binary.start()
        self.addCleanup(binary.stop)

    def test_unknown_operations(self):
        for op in ("", "netstat.exe", "interfaces -File", "../tasklist", "sockets;exit"):
            with self.assertRaises(ValueError):
                tools.read_windows(op)
        with patch.object(tools.os, "name", "posix"):
            for command in [(), ("sh",), ("ss","-p"), ("docker","ps","--help"),
                            ("nft","flush","ruleset"), ("docker","inspect","-f","{{.State.Pid}}","-q"),
                            ("docker","inspect","-f","{{.Other}}","a"*64)]:
                with self.subTest(command=command), self.assertRaises(ValueError):
                    tools.run(*command)
        self.launch.assert_not_called()

    def test_namespace_restrictions(self):
        with patch.object(tools.os, "name", "posix"), patch.object(tools.os,"readlink",create=True,return_value="file"):
            for fd in (0,-1,"3",True,4):
                with self.assertRaises(ValueError):
                    tools.run(*tools.SOCKETS,fd=fd)
            with self.assertRaises(ValueError):
                tools.run("docker","ps","--no-trunc","-q",fd=4)
        self.launch.assert_not_called()

    def test_control_disabled(self):
        with patch.object(tools.os, "name", "posix"), patch.dict(os.environ,NG_ENFORCE="0"):
            for command in (tools.CHECK,tools.APPLY):
                with self.assertRaises(ValueError):
                    tools.run(*command,policy=({},None))
        self.launch.assert_not_called()

    def test_incus_private_configuration(self):
        with (patch.object(tools.os, "name", "posix"),
              patch.object(tools, "_execute", return_value=b"[]") as execute,
              patch.dict(os.environ, HOME="/root", INCUS_CONF="/root/.config/incus")):
            for cmd in (("incus", "list", "local:", "--format=json"),
                        ("incus", "network", "list", "local:", "--format=json"),
                        tools.SOCKETS):
                tools.run(*cmd)
                expected = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}
                if cmd[0] == "incus":
                    expected["INCUS_CONF"] = "/run/netguard/incus"
                self.assertEqual(execute.call_args.args[1], expected)

    @unittest.skipUnless(os.name=="posix","Linux")
    def test_linux_argv(self):
        for cmd in [*tools.READS,("docker","inspect","-f",tools.DOCKER_FIELDS,"b"*64)]:
            self.assertEqual(tools.run(*cmd),"ok")
            args,kw=self.launch.call_args
            self.assertEqual(args[0],[str(ROOT/cmd[0]),*cmd[1:]])
            self.assertFalse(kw["shell"])
            self.assertEqual(kw["pass_fds"],())
            self.assertEqual(kw["timeout"],5)
            keys = {"PATH", "LC_ALL"}
            if cmd[0] == "incus":
                keys.add("INCUS_CONF")
            self.assertEqual(set(kw["env"]), keys)

    @unittest.skipUnless(os.name=="posix","Linux")
    def test_compiled_policy_and_fd(self):
        rule=dict(target="host",proto="tcp",port="443",ip="",direction="input")
        with patch.dict(os.environ,NG_ENFORCE="1"),patch.object(tools.os,"readlink",return_value="net:[123]"):
            tools.run(*tools.CHECK,fd=7,policy=(rule,None))
            args,kw=self.launch.call_args
            self.assertEqual(args[0][:3],[str(ROOT/"nsenter"),"--net=/proc/self/fd/7","--"])
            self.assertEqual(kw["pass_fds"],(7,))
            self.assertIn(b"th dport 443",kw["input"])
            self.assertFalse(kw["shell"])
            with self.assertRaises(ValueError):
                tools.run(*tools.APPLY,policy=(dict(rule,port="443;"),None))
            self.assertEqual(self.launch.call_count,1)

    @unittest.skipUnless(os.name=="nt","Windows")
    def test_windows_argv(self):
        directory=tools._system_directory()
        with patch.dict(os.environ,SystemRoot="not-trusted",OPENAI_API_KEY="test"):
            for op in ("sockets","processes","interfaces"):
                tools.read_windows(op)
                args,kw=self.launch.call_args
                self.assertTrue(args[0][0].is_relative_to(directory))
                self.assertFalse(kw["shell"])
                self.assertEqual(kw["cwd"],directory)
                self.assertEqual(kw["timeout"],12)
                self.assertNotIn("OPENAI_API_KEY",kw["env"])
                self.assertEqual(kw["env"]["SystemRoot"],str(directory.parent))

    def test_exact_reviewed_exceptions(self):
        sites={(p.name,line.strip()) for p in (ROOT/"backend").rglob("*.py")
               for line in p.read_text(encoding="utf-8").splitlines() if "# nosec" in line.lower()}
        self.assertEqual(sites,{
            ("agent.py","os.chmod(SOCK,0o620)  # nosec B103"),
            ("system_tools.py","import subprocess  # nosec B404"),
            ("system_tools.py","return subprocess.run(  # nosec B603"),
        })
