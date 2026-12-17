import base64
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from accounts import Accounts, totp
from central import Hub, address, payload, pinned


class Central(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.hub=Hub.__new__(Hub)
        self.hub.nodes={"uno":{}, "dos":{}, "tres":{}}
        self.db=self.hub.accounts=Accounts(Path(tmp.name)/"test.db")
        self.req=dict(op="login",user="ana",password="clave ficticia para prueba")
        secret=self.db.add("ana",self.req["password"],dict(uno="lectura",dos="operador"))
        self.req["otp"]=totp(secret,int(time.time())//30)
        self.peer="100.64.0.4"

    def login(self):
        code,data=self.hub.dispatch(self.req,self.peer,"")
        self.assertEqual(code,200)
        self.assertEqual(set(data["servers"]),{"uno","dos"})
        return "Bearer "+data["session"]

    def test_rfc6238(self):
        secret=base64.b32encode(b"12345678901234567890")
        self.assertEqual(totp(secret,1),"287082")

    def test_password_factor_replay(self):
        for req in (dict(self.req,otp="bad"),dict(self.req,password="wrong")):
            self.assertEqual(self.hub.dispatch(req,self.peer,"")[0],401)
        self.login()
        self.hub.accounts=Accounts(self.db.path)
        self.assertEqual(self.hub.dispatch(self.req,self.peer,"")[0],401)

    def test_authorization_and_revoke(self):
        token=self.login()
        with patch.object(self.hub,"forward",return_value=dict(enabled=True,active={"trial":"x"})) as call:
            for op in ("clear","confirm","apply","route","setup","summary"):
                self.assertEqual(self.hub.dispatch(dict(op=op,source="uno",role="operador"),self.peer,token)[0],403)
            self.assertEqual(self.hub.dispatch(dict(op="state",source="tres"),self.peer,token)[0],403)
            call.assert_not_called()
            state=self.hub.dispatch(dict(op="state",source="uno"),self.peer,token)[1]
            self.assertFalse(state["enabled"])
            self.assertNotIn("trial",state["active"])
            self.assertEqual(self.hub.dispatch(dict(op="clear",source="dos"),self.peer,token)[0],200)
            self.assertEqual(call.call_args.args[1],"ana")
            self.assertEqual(self.hub.dispatch(dict(op="state",source="dos"),"100.64.0.5",token)[0],401)
            self.db.revoke("ana")
            self.assertEqual(self.hub.dispatch(dict(op="state",source="dos"),self.peer,token)[0],401)

    def test_permissions_reset_session(self):
        token=self.login()
        self.db.permissions("ana",{"uno":"lectura"})
        self.assertEqual(self.hub.dispatch(dict(op="state",source="uno"),self.peer,token)[0],401)
        with self.assertRaises(ValueError):
            self.db.permissions("ana",{"uno":"root"})

    def test_expiry(self):
        token=self.login()
        with patch("accounts.time.monotonic",return_value=time.monotonic()+901):
            self.assertEqual(self.hub.dispatch(dict(op="activity"),self.peer,token)[0],401)

    def test_attempt_limit(self):
        for i in range(5):
            self.assertEqual(self.hub.dispatch(dict(self.req,otp="fail"),self.peer,"")[0],401)
        self.assertEqual(self.hub.dispatch(self.req,self.peer,"")[0],429)

    def test_no_retry_or_impersonation(self):
        req=dict(op="apply",rule={},actor="root",guard=False,source="dos")
        self.assertEqual(payload(req),dict(op="apply",rule={},guard=True))
        with patch.object(self.hub,"forward",side_effect=TimeoutError) as call:
            self.assertEqual(self.hub.dispatch(req,self.peer,self.login())[0],502)
            call.assert_called_once()

    def test_address_and_pin(self):
        with self.assertRaises(ValueError):
            address("127.0.0.1")
        class Connection:
            def getpeercert(self,binary_form):
                return b"other"
        with self.assertRaises(PermissionError):
            pinned(Connection(),"0"*64)
