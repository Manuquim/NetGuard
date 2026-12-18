"""Managed edition. Bound only to loopback behind a dedicated HTTPS reverse proxy."""
import copy
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing

import web
from central import Handler, Hub, payload
from accounts import fingerprint
from membership import Members
from journal import Journal

COOKIE = "__Host-ngdevice"
REQUIRED = {"energy":"energy","route":"route","detail":"history",
            "apply":"firewall","confirm":"firewall","clear":"firewall","preview":"firewall"}


class Managed(Hub):
    managed = True

    def __init__(self, path, remote=None):
        self.accounts = Members(path)
        with closing(sqlite3.connect(path)) as db:
            if not db.execute("SELECT 1 FROM profiles WHERE role='founder'").fetchone():
                raise ValueError("Inicializa el fundador antes de servir")
        self.remote = remote is not None
        self.nodes = {"local":{}}
        if remote is not None:
            hub = Hub(dict(remote,db=path))
            self.nodes, self.context = hub.nodes, hub.context
        self.admin_lock = threading.Lock()
        self.attempts = {}

    def request(self, handler, req):
        cookie = SimpleCookie()
        cookie.load(handler.headers.get("Cookie",""))
        device = cookie[COOKIE].value if COOKIE in cookie else ""
        if not re.fullmatch(r"[a-zA-Z0-9_-]{43}",device):
            device = secrets.token_urlsafe(32)
            handler.device = device
        peer = str(ipaddress.ip_address(handler.headers["X-NetGuard-IP"]))
        return self.dispatch_managed(req,peer,device,handler.headers.get("Authorization",""))

    def dispatch_managed(self, req, ip, device, header):
        peer = ip+"/"+fingerprint(device).hex()
        op = req["op"]
        source = req.get("source","")
        if not isinstance(source,str):
            raise ValueError
        if op=="redeem":
            try:
                return 200,self.accounts.redeem(req,self.nodes)
            except (ValueError,TypeError,KeyError,sqlite3.IntegrityError):
                return 400,{"error":"Comprueba invitación, usuario, contraseña y segundo factor."}
        if op=="login":
            with self.admin_lock:
                code,data = self.accounts.login(req,peer,self.nodes,limiter=ip)
                if code!=200:
                    return code,data
                try:
                    details = self.accounts.device(data["user"],device,req.get("pair",""))
                    if "error" in details:
                        return 403,details
                    data.update(details)
                    return code,data
                finally:
                    if "profile" not in data:
                        self.accounts.authorize("Bearer "+data["session"],peer,"logout","")
        if op in ("alerts","password","reset"):
            with self.admin_lock:
                if op!="reset":
                    code,identity=self.accounts.authorize(header,peer,"state",source)
                    if code!=200:
                        return code,{}
                    user=identity[0]
                    if op=="alerts":
                        return 200,{"notices":self.accounts.alerts(user,req.get("seen",0))}
                else:
                    user=req.get("user")
                now=time.monotonic()
                self.attempts={k:[t for t in v if now-t<300] for k,v in self.attempts.items()
                               if v and now-v[-1]<300}
                if len(self.attempts.get(ip,[]))>=5 or (ip not in self.attempts and len(self.attempts)>=2048):
                    return 429,{"error":"Espera cinco minutos."}
                try:
                    if not isinstance(user,str):
                        raise ValueError
                    self.accounts.password(user,device,req,reset=op=="reset")
                except (KeyError,ValueError,TypeError,AttributeError):
                    self.attempts.setdefault(ip,[]).append(now)
                    return 400,{"error":"Revisa dispositivo, código y contraseñas. Usa una nueva y poco frecuente."}
                return 200,{}
        if op=="manage":
            with self.admin_lock:
                code,identity = self.accounts.authorize(header,peer,"activity","")
                if code!=200:
                    return code,{}
                try:
                    result = self.accounts.manage(identity[0],req,self.nodes)
                except PermissionError:
                    return 403,{}
                except (ValueError,KeyError,TypeError,sqlite3.IntegrityError):
                    return 400,{"error":"Revisa usuario, permisos o invitación pendiente."}
                if req["action"]=="list":
                    try:
                        result["update"]=json.loads((Path(self.accounts.path).parent/"update.json").read_text())
                    except (ValueError,OSError):
                        result["update"]=None
                else:
                    print(json.dumps(dict(actor=identity[0],action=req["action"],target=req["name"])),flush=True)
                return 200,result
        if op in ("activity","logout"):
            return self.accounts.authorize(header,peer,op,source)[0],{}
        with self.admin_lock:
            code,identity = self.accounts.authorize(header,peer,op,source)
            if code!=200 or source not in self.nodes:
                return code if code!=200 else 403,{}
            with closing(sqlite3.connect(self.accounts.path)) as db:
                row = db.execute("SELECT grants FROM profiles WHERE name=?",(identity[0],)).fetchone()
            grants = json.loads(row[0]).get(source,[]) if row else []
            if not row or (op!="state" and REQUIRED.get(op) not in grants):
                return 403,{}
        status,data = super().dispatch(req,peer,header)
        if op=="state" and status==200 and "error" not in data:
            if "history" not in grants:
                data["history"]=[]
            if "audit" not in grants:
                data["events"]=[]
            if "certificates" not in grants:
                data.pop("crls",None)
            if "firewall" not in grants:
                data.update(enabled=False,role="lectura")
                if data.get("active"):
                    data["active"].pop("trial",None)
        return status,data

    def forward(self,name,user,req):
        if self.remote:
            return super().forward(name,user,req)
        return copy.deepcopy(web.action(payload(req),operator=user))


class LocalHandler(Handler):
    def end_headers(self):
        if hasattr(self,"device"):
            self.send_header("Set-Cookie",COOKIE+"="+self.device+
                "; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000")
        super().end_headers()

    def valid_host(self):
        return super().valid_host() and self.headers.get_all("X-Forwarded-Proto")==["https"]


class Server(ThreadingHTTPServer):
    request_queue_size = 24
    slots = threading.BoundedSemaphore(24)

    def process_request(self,request,address):
        if not self.slots.acquire(False):
            return self.shutdown_request(request)
        request.settimeout(12)
        super().process_request(request,address)

    def process_request_thread(self,request,address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()


if __name__=="__main__":
    os.umask(0o077)
    web.DEMO = False
    root = Path("/var/lib/netguard")
    web.journal = Journal(root/"history.sqlite3")
    config = Path("/opt/netguard/remote.json")
    with Server(("127.0.0.1",8950),LocalHandler) as server:
        server.host = os.environ["NG_PUBLIC_HOST"]
        server.hub = Managed(root/"members.db",json.loads(config.read_text()) if config.exists() else None)
        server.serve_forever()
