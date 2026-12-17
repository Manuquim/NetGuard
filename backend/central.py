"""Private HTTPS hub and single-node bridge. Run one mode per process."""
import hashlib
import time
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import web
from accounts import Accounts, NAME, READ, WRITE
from journal import Journal

FIELDS = {"apply": ("rule",), "preview": ("rule",), "confirm": ("ticket",), "detail": ("id",)}
MAX_REPLY = 8 * 1024 * 1024
ASSETS = {"/":("index.html","text/html"), "/style.css":("style.css","text/css"),
          "/app.js":("app.js","text/javascript"), "/modules.js":("modules.js","text/javascript"),
          "/manifest.webmanifest":("manifest.webmanifest","application/manifest+json"),
          "/netguard.svg":("netguard.svg","image/svg+xml")}


def address(value):
    ip = ipaddress.IPv4Address(value)
    if ip not in ipaddress.IPv4Network("100.64.0.0/10"):
        raise ValueError("Dirección de Tailscale requerida")
    return str(ip)


def tls(config, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(config["cert"],config["key"])
    if not server or "peer_pin" in config:
        ctx.load_verify_locations(cafile=config["ca"])
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        ctx.verify_mode = ssl.CERT_REQUIRED
    if "crl_dir" in config:
        from renewal import read
        ctx.crl_policy = Path(config["crl_dir"]), Path(config["crl_state"]), read(config["cert"])
    return ctx


def verify_crl(connection):
    if hasattr(connection.context, "crl_policy"):
        from revocation import check
        return check(connection.context, connection)


def valid_pin(value):
    return re.fullmatch(r"(?:spki:)?[a-f0-9]{64}",value)


def interface_ready(ip):
    # Linux SIOCGIFFLAGS and SIOCGIFADDR, using only the already allowed AF_INET.
    import fcntl
    import struct
    request = struct.pack("256s",b"tailscale0")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        flags = fcntl.ioctl(sock,0x8913,request)
        if not struct.unpack_from("H",flags,16)[0] & 1:
            return False
        addr = fcntl.ioctl(sock,0x8915,request)
        return socket.inet_ntoa(addr[20:24])==ip


def wait_interface(ip, timeout=90):
    end = time.monotonic()+timeout
    while True:
        try:
            if interface_ready(ip):
                return
        except OSError:
            pass
        if time.monotonic()>=end:
            raise TimeoutError("Tailscale no tiene la dirección configurada")
        time.sleep(1)


def pinned(conn, expected):
    der = conn.getpeercert(binary_form=True)
    if expected.startswith("spki:"):
        from renewal import pin
        actual = pin(der)
    else:
        actual = hashlib.sha256(der).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise PermissionError


def payload(req):
    op = req["op"]
    if op not in READ | WRITE:
        raise ValueError
    data = {field:req[field] for field in FIELDS.get(op,())}
    if op=="apply":
        data["guard"] = True
    return dict(data,op=op)


class Hub:
    def __init__(self, config, context=None):
        self.accounts = Accounts(config["db"])
        self.nodes = config["nodes"]
        self.context = context or tls(config["client"],False)
        if not self.nodes or any(not NAME.fullmatch(name) or name in ("Windows","Laboratorio")
                                 for name in self.nodes):
            raise ValueError
        peers = {address(node["ip"]) for node in self.nodes.values()}
        pins = {node["pin"] for node in self.nodes.values()}
        if len(peers)!=len(self.nodes) or len(pins)!=len(peers) or not all(
                valid_pin(pin) for pin in pins):
            raise ValueError

    def forward(self, name, user, req):
        node = self.nodes[name]
        conn = http.client.HTTPSConnection(node["ip"],9443,context=self.context,timeout=22)
        try:
            conn.connect()
            verify_crl(conn.sock)
            pinned(conn.sock,node["pin"])
            body = json.dumps(dict(payload(req),actor=user,node=name)).encode()
            conn.request("POST","/node",body,{"Content-Type":"application/json"})
            response = conn.getresponse()
            raw = response.read(MAX_REPLY+1)
            if response.status!=200 or len(raw)>MAX_REPLY:
                raise OSError
            data = json.loads(raw)
            if not isinstance(data,dict):
                raise ValueError
            return data
        finally:
            conn.close()

    def dispatch(self, req, peer, header):
        op = req["op"]
        if op=="login":
            status, data = self.accounts.login(req,peer,self.nodes)
            print(json.dumps(dict(event="login",status=status,peer=peer,user=data.get("user"))),flush=True)
            return status,data
        source = req.get("source","")
        code, identity = self.accounts.authorize(header,peer,op,source)
        if code!=200:
            print(json.dumps(dict(event="denied",status=code,peer=peer.split("/",1)[0])),flush=True)
            return code,{}
        if op in ("activity","logout"):
            return 200,{}
        if source not in self.nodes:
            return 403,{}
        user, role = identity
        try:
            if op in WRITE:
                print(json.dumps(dict(event=op,user=user,node=source,peer=peer.split("/",1)[0])),flush=True)
            result = self.forward(source,user,req)
        except (OSError,ValueError,http.client.HTTPException):
            return 502,{"error":"Nodo sin respuesta verificable. Comprueba el estado antes de repetir."}
        if op=="state" and "error" not in result:
            result.update(source=source, role=role, central=True, ai=False, windows=False,
                          enabled=role=="operador" and bool(result.get("enabled")))
            if role=="lectura" and result.get("active"):
                result["active"].pop("trial",None)
        return 200,result


class Handler(web.Handler):
    def log_message(self, fmt, *args):
        # Do not log request lines, including malformed requests.
        pass

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self.reply(code,b"{}")

    def end_headers(self):
        self.send_header("Strict-Transport-Security","max-age=86400")
        super().end_headers()

    def valid_host(self):
        return self.headers.get_all("Host")==[self.server.host]

    def do_GET(self):
        if not self.server.hub or not self.valid_host():
            return self.reply(403,b"{}")
        if self.path=="/status":
            return self.reply(200,json.dumps(dict(setup=False,central=True,demo=False,
                managed=bool(getattr(self.server.hub,"managed",False)))).encode())
        if self.path not in ASSETS:
            return self.reply(404,b"{}")
        file,kind = ASSETS[self.path]
        self.reply(200,(web.ROOT/file).read_bytes(),kind)

    def do_POST(self):
        hub = self.server.hub
        if (not self.valid_host() or self.headers.get_all("Transfer-Encoding") or
            len(self.headers.get_all("Content-Length",[]))!=1 or
            len(self.headers.get_all("Authorization",[]))>1 or
            self.headers.get_all("Content-Type")!=["application/json"] or
            self.path!=("/api" if hub else "/node")):
            return self.reply(403,b"{}")
        try:
            size = int(self.headers["Content-Length"])
            if not 0<size<=8192:
                raise ValueError
            raw = self.rfile.read(size)
            if len(raw)!=size:
                raise ValueError
            if hub and self.headers.get_all("Origin")!=["https://"+self.server.host]:
                return self.reply(403,b"{}")
            req = json.loads(raw)
            if not isinstance(req,dict) or not isinstance(req.get("op"),str):
                raise ValueError
            if hub and getattr(hub,"managed",False):
                status,data = hub.request(self,req)
            elif hub:
                status,data = hub.dispatch(req,self.client_address[0],self.headers.get("Authorization",""))
            else:
                pinned(self.connection,self.server.pin)
                if req["node"]!=self.server.name or not NAME.fullmatch(req["actor"]):
                    raise ValueError
                status,data = 200,web.action(payload(req),operator=req["actor"])
                if req["op"] == "state" and isinstance(data, dict):
                    data["crls"] = getattr(self.connection, "crl_status", None)
        except (ValueError,TypeError,KeyError,RecursionError):
            return self.reply(400,b'{"error":"Solicitud no valida."}')
        except Exception:
            return self.reply(503,b'{"error":"Servicio no disponible. Verifica el estado."}')
        self.reply(status,json.dumps(data).encode())


class PrivateServer(ThreadingHTTPServer):
    def __init__(self, config):
        self.hub = None
        self.peers = {address(p) for p in config["peers"]}
        ip = address(config["ip"])
        if not self.peers or ip in self.peers:
            raise ValueError
        self.subscribers = []
        self.next_refresh = 0
        self.state_path = Path(config["db"]).parent
        if os.environ.get("NG_REQUIRE_CRL") == "1" and "crl_dir" not in config:
            raise ValueError("CRL obligatoria")
        if "crl_dir" in config:
            config = dict(config, crl_state=self.state_path)
            if config["mode"] == "hub":
                config["client"] = dict(config["client"], crl_dir=config["crl_dir"], crl_state=self.state_path)
        if config["mode"]=="hub":
            client = self.credentials(config["client"],False,"client")
            self.hub = Hub(config,client)
            port = 8443
            if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+",config["dns"]):
                raise ValueError
            self.host = config["dns"]+":8443"
        elif config["mode"]=="node":
            port = 9443
            self.host = ip+":9443"
            self.name = config["name"]
            self.pin = config["peer_pin"]
            if not NAME.fullmatch(self.name) or not valid_pin(self.pin):
                raise ValueError
            web.DEMO = False
            web.journal = Journal(Path(config["db"]))
        else:
            raise ValueError
        self.context = self.credentials(config,True,config["mode"])
        self.capacity = threading.BoundedSemaphore(24)
        super().__init__((ip,port),Handler,bind_and_activate=False)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"tailscale0\0")
            self.server_bind()
            self.server_activate()
        except Exception:
            self.server_close()
            raise

    def credentials(self, config, server, name):
        if "renew_from" not in config:
            return tls(config,server)
        from renewal import Subscriber
        sub = Subscriber(config,self.state_path/(name+"-current.crt"),lambda cfg:tls(cfg,server))
        self.subscribers.append((server,sub))
        return sub.refresh()

    def service_actions(self):
        if time.monotonic()<self.next_refresh:
            return
        self.next_refresh = time.monotonic()+15
        for server,sub in self.subscribers:
            replacement = sub.refresh()
            if replacement is not None:
                if server:
                    self.context = replacement
                else:
                    self.hub.context = replacement

    def verify_request(self, request, client_address):
        return client_address[0] in self.peers

    def process_request(self, request, client_address):
        if not self.capacity.acquire(False):
            return self.shutdown_request(request)
        try:
            super().process_request(request,client_address)
        except Exception:
            self.capacity.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(8)
            with self.context.wrap_socket(request,server_side=True) as secure:
                secure.crl_status = verify_crl(secure)
                self.finish_request(secure,client_address)
        except (OSError,ValueError):
            pass
        finally:
            self.shutdown_request(request)
            self.capacity.release()


if __name__=="__main__":
    os.umask(0o077)
    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print("Esperando dirección de tailscale0",flush=True)
    wait_interface(address(config["ip"]))
    print("Dirección de tailscale0 disponible",flush=True)
    with PrivateServer(config) as server:
        if os.getenv("NOTIFY_SOCKET"):
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notify:
                target = os.environ["NOTIFY_SOCKET"]
                if target.startswith("@"):
                    target = chr(0)+target[1:]
                notify.sendto(b"READY=1",target)
        server.serve_forever()
