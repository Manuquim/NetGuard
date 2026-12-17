import base64
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from gateway import Managed
from membership import Members
from accounts import totp
from client.install import shortcut


class ManagedTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory=Path(tmp.name)
        self.a=Members(self.directory/"accounts.db")
        self.key=base64.b32encode(os.urandom(20)).decode()
        self.pw=secrets.token_urlsafe(27)
        self.pair,self.codes=self.a.founder("owner",self.pw,self.key,["local"])
        self.hub=Managed(self.directory/"accounts.db")
        self.grants={"local":["energy"]}

    def call(self,op,device="first",token="",**params):
        return self.hub.dispatch_managed(dict(op=op,**params),"127.0.0.1",device,"Bearer "+token)

    def founder(self):
        otp=totp(self.key,int(time.time())//30)
        status,data=self.call("login",user="owner",password=self.pw,otp=otp,pair=self.pair)
        self.assertEqual(status,200)
        return data["session"]

    def test_no_web_bootstrap(self):
        with self.assertRaises(ValueError):
            Managed(self.directory/"missing.db")

    def test_owner(self):
        with self.assertRaises(ValueError):
            self.a.founder("other",self.pw,self.key,self.hub.nodes)
        self.assertEqual(self.call("login",user="owner",password=self.pw,otp="")[0],401)
        token=self.founder()
        self.assertEqual(self.call("manage",token=token,action="remove",name="owner")[0],403)
        self.assertEqual(self.call("manage",device="stolen",token=token,action="list")[0],401)
        self.a.founder("owner",self.pw,self.key,self.hub.nodes,self.codes[0])
        self.assertEqual(self.call("manage",token=token,action="list")[0],401)
        with self.assertRaises(ValueError):
            self.a.founder("owner",self.pw,self.key,self.hub.nodes,self.codes[0])

    def test_recovery_scope_and_failed_attempt(self):
        token=self.founder()
        def invite(name):
            return self.call("manage", token=token, action="invite", name=name,
                             role="user", grants=self.grants, mfa=False)[1]["invite"]
        credentials=dict(user="reader",password=self.pw,otp="")
        self.assertEqual(self.call("redeem",invite=invite("reader"),**credentials)[0],200)
        ref=self.call("login","second",**credentials)[1]["error"].split()[-1]
        self.assertEqual(self.call("manage",token=token,action="approve",name="reader",id=ref)[0],200)
        reader=self.call("login","second",**credentials)[1]["session"]
        pending=invite("pending")
        new_key=base64.b32encode(os.urandom(20)).decode()
        new_pw=secrets.token_urlsafe(27)
        with self.assertRaises(ValueError):
            self.a.founder("wrong",new_pw,new_key,self.hub.nodes,self.codes[0])
        self.assertEqual(self.call("manage",token=token,action="list")[0],200)
        pair,codes=self.a.founder("owner",new_pw,new_key,self.hub.nodes,self.codes[0])
        self.assertEqual(len(set(codes)),8)
        self.assertFalse(set(codes).intersection(self.codes))
        with self.assertRaises(ValueError):
            self.a.founder("owner",new_pw,new_key,self.hub.nodes,self.codes[1])
        self.assertEqual(self.call("manage",token=token,action="list")[0],401)
        self.assertEqual(self.call("redeem",invite=pending,user="pending",password=self.pw,otp="")[0],400)
        self.assertEqual(self.call("activity","second",reader)[0],200)
        self.assertEqual(self.call("login",user="owner",password=self.pw,
                                   otp=totp(self.key,int(time.time())//30))[0],401)
        status,result=self.call("login","replacement",user="owner",password=new_pw,
                                otp=totp(new_key,int(time.time())//30),pair=pair)
        self.assertEqual(status,200)
        devices=self.call("manage","replacement",result["session"],action="list")[1]["devices"]
        self.assertEqual(sorted((name,approved) for _,name,approved in devices),
                         [("owner",1),("reader",1)])

    def test_invite_device_acl(self):
        token=self.founder()
        def admin(action,**params):
            return self.call("manage",token=token,action=action,**params)
        args=dict(name="reader",role="user",grants=self.grants,mfa=False)
        invite=admin("invite",**args)[1]["invite"]
        credentials=dict(user="reader",password=self.pw,otp="")
        self.assertEqual(self.call("redeem",invite=invite,**credentials)[0],200)
        self.assertEqual(self.call("redeem",invite=invite,**credentials)[0],400)
        status,data=self.call("login","second",**credentials)
        self.assertEqual(status,403)
        ref=data["error"].split()[-1]
        self.assertEqual(admin("approve",name="reader",id=ref)[0],200)
        user=self.call("login","second",**credentials)[1]["session"]
        def api(op,source="local"):
            return self.call(op,"second",user,source=source)[0]
        with patch.object(self.hub,"forward",return_value={}):
            self.assertEqual(api("energy"),200)
            for op in ("detail","route","apply","manage","preview"):
                self.assertEqual(api(op),403)
            self.assertEqual(api("energy","other"),403)
            self.assertEqual(admin("forget",name="reader",id=ref)[0],200)
            self.assertEqual(api("energy"),401)

    def test_expiry_admin(self):
        token=self.founder()
        invite=self.call("manage",token=token,action="invite",role="admin",name="boss",mfa=False)[1]["invite"]
        params=dict(user="boss",password=self.pw,invite=invite,otp="")
        self.assertEqual(self.call("redeem",**params)[0],400)
        with patch("time.time",return_value=time.time()+1801):
            params.update(secret=self.key,otp=totp(self.key,int(time.time())//30))
            self.assertEqual(self.call("redeem",**params)[0],400)

    def test_desktop(self):
        for platform in ("win32","linux","darwin"):
            path=shortcut("panel.example.org",self.directory,platform)
            self.assertIn(b"https://panel.example.org/",path.read_bytes())
            with self.assertRaises(ValueError):
                shortcut("example.org/unsafe",self.directory,platform)
