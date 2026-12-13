import http.client
import tempfile
import secrets
import json
import sys
import threading
import unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import web
import agent


class Web(unittest.TestCase):
    def setUp(self):
        web.DEMO=True
        web.cache.clear()
        web.sample=None
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        web.journal=web.Journal(Path(folder.name)/"history.db")
        self.addCleanup(setattr,web,"journal",None)
        web.access=web.Access(Path(folder.name)/"auth.json",True)
        self.token=""
        self.credentials=dict(user="admin",password=secrets.token_urlsafe(24))
        self.server=web.ThreadingHTTPServer(("127.0.0.1",0),web.Handler)
        threading.Thread(target=self.server.serve_forever,daemon=True).start()

        self.assertEqual(self.post("setup",**self.credentials)[0],200)
        self.token=self.post("login",**self.credentials)[1]["session"]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def post(self,op,rule=None,token=None,origin="http://"+web.HOST,**args):
        c=http.client.HTTPConnection(*self.server.server_address)
        c.request("POST","/api",json.dumps(dict(op=op,rule=rule,**args)),{"Host":web.HOST,"Authorization":"Bearer "+(self.token if token is None else token),"Origin":origin,"Content-Type":"application/json"})
        r=c.getresponse()
        return r.status,json.loads(r.read())

    def test_history(self):
        state=self.post("state")[1]
        self.assertIn("Acceso",str(state["events"]))
        data=self.post("detail",id=state["history"][0][0])[1]
        self.assertTrue(data["rows"])
        self.assertEqual(self.post("detail",token="",id=1)[0],401)
        self.assertEqual(self.post("preview",dict(target="host",direction="input",proto="tcp",port="22",ip=""))[1]["protected"],1)

    def test_auth(self):
        self.assertEqual(self.post("state",token="bad")[0],401)
        self.assertEqual(self.post("state",origin="https://invalid.example")[0],403)

    def test_logout(self):
        for op in ("state","apply","clear","summary"):
            self.assertEqual(self.post(op,token="")[0],401)
        self.assertEqual(self.post("logout")[0],200)
        self.assertEqual(self.post("state")[0],401)

    def test_expiry(self):
        web.access.last-=901
        self.assertEqual(self.post("state")[0],401)
        self.token=self.post("login",**self.credentials)[1]["session"]
        web.access.created-=28801
        self.assertEqual(self.post("activity")[0],401)

    def test_setup(self):
        self.assertEqual(self.post("setup",**self.credentials)[0],403)
        self.assertNotIn(self.credentials["password"],web.access.path.read_text())
        web.access=web.Access(web.access.path,False)
        self.assertEqual(self.post("state")[0],401)
        self.assertEqual(self.post("login",**self.credentials)[0],200)
        with self.assertRaises(FileNotFoundError):
            web.Access(web.access.path.with_suffix(".missing"),False)

    def test_limit(self):
        for _ in range(5):
            self.assertEqual(self.post("login",user="admin",password="invalid")[0],401)
        self.assertEqual(self.post("login",**self.credentials)[0],429)

    def test_rule(self):
        rule=dict(target="unit:nginx.service",ip="",proto="both",port="",direction="input")
        self.assertTrue(self.post("apply",rule)[1]["active"])
        self.assertEqual(self.post("apply",rule)[0],400)
        self.assertFalse(self.post("clear")[1]["active"])

    @patch.dict(web.os.environ,OPENAI_API_KEY="test")
    @patch("web.urllib.request.urlopen")
    def test_privacy(self,url):
        url.return_value.__enter__.return_value.read.return_value=b'{"output":[{"content":[{"type":"output_text","text":"ok"}]}]}'
        self.assertEqual(self.post("summary")[1]["summary"],"ok")
        body=json.loads(url.call_args.args[0].data)
        self.assertFalse(body["store"])
        self.assertNotIn("203.0.113",body["input"])
        self.assertNotIn("nginx",body["input"])

    @patch.dict(agent.os.environ,NG_ENFORCE="1")
    @patch("agent.run")
    def test_no_fallback(self,run):
        agent.targets={"unit:a.service":("a","system.slice/a.service",None)}
        run.side_effect=OSError
        with self.assertRaises(OSError):
            agent.apply(dict(target="unit:a.service",direction="input",proto="tcp",ip="",port=""))
        self.assertIsNone(agent.active)
        self.assertEqual(run.call_count,1)
        self.assertIn("socket cgroupv2",run.call_args.kwargs["data"])

    @patch("agent.run")
    def test_sockets(self,run):
        run.return_value="""tcp LISTEN 0 64 *:443 *:* users:(("nginx",pid=10,fd=5)) cgroup:/system.slice/nginx.service
tcp ESTAB 0 0 [::1]:443 [::1]:60000
udp UNCONN 0 0 *:53 *:*"""
        rows=list(agent.sockets(None,"host","Ubuntu",{}))
        self.assertEqual(rows[0]["target"],"unit:nginx.service")
        self.assertEqual(rows[1]["direction"],"input")
        self.assertEqual(rows[2]["direction"],"unknown")
