import hashlib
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
        record=json.loads(web.access.path.read_text())
        salt=bytes.fromhex(record["salt"])
        self.assertEqual(len(salt),16)
        second=web.access.path.with_name("second.json")
        from access import create
        create(second,**self.credentials)
        self.assertNotEqual(json.loads(second.read_text())["salt"],record["salt"])
        expected=hashlib.pbkdf2_hmac("sha256",self.credentials["password"].encode(),salt,600_000)
        self.assertEqual(record["digest"],expected.hex())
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
    @patch("web.http.client.HTTPSConnection")
    def test_privacy(self,url):
        web.next_ai=0
        response=url.return_value.getresponse.return_value
        response.status=200
        response.read.return_value=b'{"output":[{"content":[{"type":"output_text","text":"ok"}]}]}'
        self.assertEqual(self.post("summary")[1]["summary"],"ok")
        url.assert_called_once_with("api.openai.com",timeout=18)
        self.assertEqual(url.return_value.request.call_args.args[:2],("POST","/v1/responses"))
        body=json.loads(url.return_value.request.call_args.args[2])
        self.assertEqual(set(body),{"model","store","max_output_tokens","input"})
        self.assertIs(body["store"],False)
        self.assertIs(type(body["model"]),str)
        self.assertIs(type(body["max_output_tokens"]),int)
        self.assertIs(type(body["input"]),str)
        prompt="Resume en español esta muestra de sockets por sentido estimado. No infieras ataques. Sugiere dos revisiones defensivas. "
        self.assertTrue(body["input"].startswith(prompt))
        counts=json.loads(body["input"][len(prompt):])
        self.assertIs(type(counts),dict)
        self.assertEqual(set(counts),{"input","output","unknown","listen"})
        for value in counts.values():
            self.assertIs(type(value),int)
            self.assertGreaterEqual(value,0)

    @patch.dict(agent.os.environ,NG_ENFORCE="1")
    @patch("agent.run")
    def test_no_fallback(self,run):
        agent.targets={"unit:a.service":("a","system.slice/a.service",None)}
        run.side_effect=OSError
        with self.assertRaises(OSError):
            agent.apply(dict(target="unit:a.service",direction="input",proto="tcp",ip="",port=""))
        self.assertIsNone(agent.active)
        self.assertEqual(run.call_count,1)
        self.assertEqual(run.call_args.kwargs["policy"][1],"system.slice/a.service")

    @patch("agent.run")
    def test_sockets(self,run):
        run.return_value="""tcp LISTEN 0 64 *:443 *:* users:(("nginx",pid=10,fd=5)) cgroup:/system.slice/nginx.service
tcp ESTAB 0 0 [::1]:443 [::1]:60000
udp UNCONN 0 0 *:53 *:*"""
        rows=list(agent.sockets(None,"host","Ubuntu",{}))
        self.assertEqual(rows[0]["target"],"unit:nginx.service")
        self.assertEqual(rows[1]["direction"],"input")
        self.assertEqual(rows[2]["direction"],"unknown")

    def test_http_boundaries(self):
        for path,status in (("/",200),("/../security/security-plan.json",404),("/.env",404)):
            with self.subTest(path=path):
                conn=http.client.HTTPConnection(*self.server.server_address)
                conn.request("GET",path,headers={"Host":web.HOST})
                res=conn.getresponse()
                self.assertEqual(res.status,status)
                self.assertEqual(res.getheader("X-Content-Type-Options"),"nosniff")
                self.assertEqual(res.getheader("Referrer-Policy"),"no-referrer")
                self.assertEqual(res.getheader("Cache-Control"),"no-store")
                self.assertIn("frame-ancestors 'none'",res.getheader("Content-Security-Policy"))
                self.assertIsNone(res.getheader("Access-Control-Allow-Origin"))
                res.read()
                conn.close()

    def test_invalid_framing(self):
        for duplicate,body in ((True,b"{}"),(False,b"["),(False,b"x"*4097)):
            conn=http.client.HTTPConnection(*self.server.server_address)
            conn.putrequest("POST","/api",skip_host=True)
            conn.putheader("Host",web.HOST)
            conn.putheader("Origin","http://"+web.HOST)
            conn.putheader("Content-Type","application/json")
            conn.putheader("Content-Length",str(len(body)))
            if duplicate:
                conn.putheader("Content-Length",str(len(body)))
            conn.endheaders(body)
            res=conn.getresponse()
            self.assertEqual(res.status,400)
            self.assertNotIn(b"Traceback",res.read())
            conn.close()

    def test_rotation_and_redaction(self):
        old=self.token
        self.token=self.post("login",**self.credentials)[1]["session"]
        self.assertNotEqual(old,self.token)
        self.assertEqual(self.post("state",token=old)[0],401)
        events=str(self.post("state")[1]["events"])
        self.assertIn("inválida",events)
        for secret in (old,self.token,self.credentials["password"]):
            self.assertNotIn(secret,events)

    @patch.dict(web.os.environ,OPENAI_API_KEY="test")
    @patch("web.http.client.HTTPSConnection")
    def test_reject_redirect(self,client):
        web.next_ai=0
        client.return_value.getresponse.return_value.status=302
        self.assertEqual(self.post("summary")[0],400)
        self.assertEqual(client.call_count,1)
        client.return_value.close.assert_called_once()

    @patch.dict(agent.os.environ,NG_ENFORCE="0")
    @patch("agent.run")
    def test_default_observation(self,run):
        with self.assertRaises(ValueError):
            agent.apply({})
        run.assert_not_called()
