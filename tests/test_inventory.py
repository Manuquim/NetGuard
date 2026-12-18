import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import web
from inventory import linux, annotate
from impact import preview
from journal import Journal
from policy import compile_rule


def policy(**override):
    return dict(dict(target="host",direction="input",proto="both",port="443",ip=""),**override)


class Modules(unittest.TestCase):
    def setUp(self):
        web.cache.clear()
        web.sample=None
        self.data=annotate(web.demo({"op":"state"}))

    def test_linux(self):
        mapping={
            "ip":json.dumps([dict(ifname="lan0",operstate="UP",addr_info=[dict(local="192.0.2.1")])]),
            "ufw":"192.0.2.2 443/tcp on lan0 ALLOW IN Anywhere\n192.0.2.1 80/tcp on lan0 ALLOW IN Anywhere",
            "nft":"table inet filter {}",
            "docker ps":json.dumps(dict(Names="app",Status="Up",Networks="demo",Ports="[::]:4566->4566/tcp, 0.0.0.0:4510-4559->4510-4559/tcp, 5432/tcp")),
            "incus list":json.dumps([dict(name="machine",status="Running",type="virtual-machine")]),
            "incus network":json.dumps([dict(name="br0",type="bridge")]),
            "docker network":"local bridge local",
        }
        def read(*cmd):
            if cmd[0]=="incus":
                self.assertIn(cmd, (("incus","list","local:","--format=json"),
                                    ("incus","network","list","local:","--format=json")))
            return mapping[" ".join(cmd[:2]) if cmd[0] in ("incus","docker") else cmd[0]]
        info=linux(read)
        self.assertEqual(len(info["networks"]),2)
        self.assertEqual(info["instances"][0][0],"machine")
        self.assertEqual(info["published"][0][1],"::")
        self.assertEqual(len(annotate(dict(rows=[],inventory=info,warnings=[]))["alerts"]),3)

    def test_missing(self):
        def absent(*args):
            raise FileNotFoundError
        self.assertEqual(len(linux(absent)["warnings"]),7)

    def test_impact(self):
        self.assertEqual(preview(self.data,policy(port="22"))["protected"],1)
        self.assertEqual(preview(self.data,policy(port="41641"))["protected"],1)
        self.assertEqual(preview(self.data,policy(port="8000"))["total"],0)
        self.assertEqual(preview(self.data,policy(target="docker:"+"a"*64,port="8000"))["total"],1)
        self.assertEqual(preview(self.data,policy(target="unit:nginx.service",port="",ip="203.0.113.17"))["total"],1)
        self.assertEqual(preview(self.data,policy(direction="output",target="docker:"+"a"*64))["total"],1)
        with self.assertRaises(ValueError):
            preview(self.data,policy(target="not-present"))

    def test_reserved(self):
        for port in ("22","8940","8941","41641"):
            with self.assertRaises(ValueError):
                compile_rule(policy(port=port))
        for way in ("input","output"):
            self.assertIn("tailscale0",compile_rule(policy(direction=way)))

    def test_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            j=Journal(Path(tmp)/"test.db")
            with patch("journal.time.time",return_value=100):
                j.capture("one",self.data)
            identifier=self.data["history"][0][0]
            self.assertTrue(j.detail("one",identifier))
            self.assertFalse(j.detail("two",identifier))
            self.data["inventory"]["interfaces"][0][2]="192.0.2.88"
            j.capture("one",self.data)
            self.assertIn("Cambio de IP",self.data["events"][0][2])
            self.assertEqual(len(self.data["history"]),2)

    @patch("web.DEMO",True)
    def test_isolation(self):
        for op in ("clear","apply"):
            with self.assertRaises(ValueError):
                web.action(dict(op=op,source="Windows",rule=policy()))
        with patch("web.DEMO",False),self.assertRaises(ValueError):
            web.action(dict(op="state",source="Windows"))

    @unittest.skipUnless(os.name=="nt" and os.getenv("NG_LOCAL_TEST")=="1","Windows real optativo")
    def test_windows(self):
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            sock.listen()
            state=web.action(dict(op="state",source="Windows"))
            found=[r for r in state["rows"] if r["lp"]==str(sock.getsockname()[1]) and r["pid"]==str(os.getpid())]
            self.assertTrue(found)
            self.assertTrue(found[0]["protected"])
            self.assertEqual(found[0]["direction"],"listen")
            self.assertFalse(state["enabled"])
            self.assertTrue(state["inventory"]["interfaces"])
