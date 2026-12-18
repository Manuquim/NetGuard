"""Private, read-only certificate delivery. No CSR or signing endpoints."""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import threading

from central import address, wait_interface
from renewal import read, parse, publish, validate, serialization

PORT = 9643
LIMIT = 65536
PUBLIC = Path("/var/lib/netguard-issuer")
INBOX = Path("/var/lib/netguard-pull")


def label(value):
    if not isinstance(value,str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}",value):
        raise ValueError("Nombre de certificado inválido")
    return value


def digest(der):
    return hashlib.sha256(der).digest()


def trusted(path):
    der = read(path).public_bytes(serialization.Encoding.DER)
    return digest(der), ssl.DER_cert_to_PEM_cert(der)


def transport(config, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(config["cert"],config["key"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


class Delivery(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def send_error(self,code,*args,**kwargs):
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Length","0")
        self.end_headers()

    def do_GET(self):
        pin,allowed = self.server.allowed[self.client_address[0]]
        actual = digest(self.connection.getpeercert(binary_form=True))
        if (not hmac.compare_digest(actual,pin) or self.headers.get_all("Host")!=[self.server.host]
                or self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length")
                or self.path not in allowed):
            return self.send_error(403)
        try:
            cert = read(PUBLIC/(allowed[self.path]+".crt"))
            data = cert.public_bytes(serialization.Encoding.PEM)
        except (OSError,ValueError):
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type","application/x-pem-file")
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.end_headers()
        self.wfile.write(data)


class Publisher(ThreadingHTTPServer):
    def __init__(self,config):
        ip = address(config["ip"])
        self.host = f"{ip}:{PORT}"
        self.allowed = {}
        self.ctx = transport(config,True)
        pins = set()
        for addr,peer in config["peers"].items():
            pin,pem = trusted(peer["cert"])
            if pin in pins or address(addr)==ip or not isinstance(peer["profiles"],list):
                raise ValueError("Identidad de entrega inválida")
            pins.add(pin)
            self.ctx.load_verify_locations(cadata=pem)
            self.allowed[addr] = pin,{"/v1/"+label(k):k for k in peer["profiles"]}
        if not pins:
            raise ValueError("Faltan pares")
        self.slots = threading.BoundedSemaphore(12)
        wait_interface(ip)
        super().__init__((ip,PORT),Delivery,bind_and_activate=False)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"tailscale0\0")
            self.server_bind()
            self.server_activate()
        except Exception:
            self.server_close()
            raise

    def verify_request(self,request,client_address):
        return client_address[0] in self.allowed

    def process_request(self,request,client_address):
        if not self.slots.acquire(False):
            return self.shutdown_request(request)
        try:
            super().process_request(request,client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            request.settimeout(6)
            with self.ctx.wrap_socket(request,server_side=True) as tls:
                self.finish_request(tls,client_address)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()


def fetch(config,name):
    ip = address(config["publisher"])
    ctx = transport(config,False)
    pin,pem = trusted(config["publisher_cert"])
    ctx.load_verify_locations(cadata=pem)
    conn = http.client.HTTPSConnection(ip,PORT,timeout=25,context=ctx)
    try:
        conn.connect()
        if not hmac.compare_digest(digest(conn.sock.getpeercert(binary_form=True)),pin):
            raise PermissionError
        conn.request("GET","/v1/"+label(name))
        res = conn.getresponse()
        if (res.status!=200 or res.getheader("Transfer-Encoding") is not None
                or res.getheader("Content-Type")!="application/x-pem-file"
                or not 0<int(res.getheader("Content-Length","0"))<=LIMIT):
            raise ValueError(f"Entrega rechazada ({res.status})")
        data = res.read(LIMIT+1)
        if len(data)!=int(res.getheader("Content-Length")):
            raise ValueError("Respuesta incompleta")
        return parse(data)
    finally:
        conn.close()


def accept(cert,template,ca,dest,now):
    validate(cert,template,ca,now)
    previous = read(dest) if dest.exists() else template
    previous.verify_directly_issued_by(ca)
    if cert==previous and dest.exists():
        return False
    if cert.not_valid_after_utc<previous.not_valid_after_utc or (
            cert.not_valid_after_utc==previous.not_valid_after_utc and cert!=previous):
        raise ValueError("Retroceso de vigencia")
    publish(dest,cert,0o644)
    return True


def pull(config):
    ca = read(config["ca"])
    wait_interface(address(config["ip"]),45)
    failed = False
    if not config["profiles"]:
        raise ValueError("Faltan perfiles")
    for name,path in config["profiles"].items():
        try:
            dest = INBOX/(label(name)+".crt")
            updated = accept(fetch(config,name),read(path),ca,dest,datetime.now(timezone.utc))
            print(name,"actualizado" if updated else "vigente",flush=True)
        except Exception as exc:
            failed = True
            print("Entrega fallida",name,type(exc).__name__,flush=True)
    if failed:
        raise SystemExit(1)


if __name__=="__main__":
    os.umask(0o077)
    config=json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    if sys.argv[1]=="publish":
        with Publisher(config) as server:
            server.serve_forever()
    elif sys.argv[1]=="pull":
        pull(config)
    else:
        raise SystemExit(2)
