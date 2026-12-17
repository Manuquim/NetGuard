from access import Access
import inventory
import secrets
from system_tools import probe_route, ToolError
from journal import Journal
from impact import preview
journal = None
cache = {}
import json
import os
import socket
import sqlite3
import threading
import time
import http.client
from contextlib import closing
from ipaddress import IPv4Address
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from policy import compile_rule

ROOT = Path(__file__).resolve().parents[1]/"frontend"

access = None
DEMO = os.getenv("NG_MODE","demo")=="demo"
HOST = "127.0.0.1:8940" if DEMO else "127.0.0.1:8941"
lock = threading.Lock()
sample = None
next_ai = 0
next_probe = 0
probe_lock = threading.Lock()


def demo(req):
    global sample
    if sample and sample.get("confirmBy",sample["until"])<=time.monotonic():
        sample = None
    targets = {"host":"Linux","unit:nginx.service":"nginx.service","docker:"+"a"*64:"Docker /api","docker:"+"b"*64:"Docker /datos","docker:"+"c"*64:"Docker /sandbox"}
    if req["op"]=="apply":
        r=req["rule"]
        if sample:
            raise ValueError
        compile_rule(r, "system.slice/nginx.service" if r["target"].startswith("unit:") else None)
        sample=dict(rule=r,label=targets[r["target"]],until=time.monotonic()+300)
        if req.get("guard") is True:
            sample.update(trial=secrets.token_hex(16), confirmBy=sample["until"]-240)
    if req["op"]=="confirm":
        if not sample or not sample.get("trial") or sample["trial"]!=req["ticket"]:
            raise ValueError
        del sample["trial"],sample["confirmBy"]
    if req["op"]=="clear":
        sample=None
    rows=[]
    for app,index,direction,lp,ip,rp in [
        ("nginx",1,"input","443","203.0.113.17","50412"),
        ("python3",2,"output","42158","198.51.100.26","443"),
        ("sshd",0,"input","22","192.0.2.44","55380"),
        ("nginx",1,"listen","443","*","*"),
        ("postgres",3,"input","5432","172.17.0.5","51801"),
        ("sandbox",4,"listen","4566","*","*"),
        ("tailscaled",0,"unknown","41641","198.51.100.70","41641"),
        ("python3",2,"listen","8000","*","*"),
        *[("nginx",1,"input","443","203.0.113.20",str(41000+i)) for i in range(int(time.time()/5)%4)]]:
        key=list(targets)[index]
        addr="100.88.0.9" if app=="sshd" else str(IPv4Address(0)) if rp=="*" else "192.0.2.33" if index<2 else "172.17.0."+str(index+3)
        rows.append(dict(app=app,pid=str(810+index),scope="Linux" if index<2 else targets[key][8:],target=key,
                         direction=direction,lp=lp,ip=ip if rp!="*" else "",rp=rp,proto="udp" if app=="tailscaled" else "tcp",
                         local=addr+":"+lp,remote=ip+":"+rp,state="LISTEN" if rp=="*" else "ESTAB"))
    return dict(inventory=inventory.example(),rows=rows,targets=targets,enabled=True,total=len(rows),warnings=[],
                active=dict(sample,seconds=int(sample.get("confirmBy",sample["until"])-time.monotonic())) if sample else None)


def agent(req):
    if DEMO:
        return demo(req)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(20)
        s.connect("/run/netguard/control")
        s.sendall(json.dumps(req).encode()+b"\n")
        return json.load(s.makefile("rb"))


def log(source,message):
    if journal:
        journal.log(source,message)


def snapshot(source):
    previous=cache.get(source)
    if previous and time.monotonic()-previous[0]<2:
        return previous[1]
    result=inventory.windows() if source=="Windows" else agent({"op":"state"})
    if "error" in result:
        raise ValueError
    inventory.annotate(result)
    if journal:
        try:
            journal.capture(source,result)
        except sqlite3.Error:
            result.update(history=[],events=[])
            result["warnings"].append("Historial no disponible. Estado obtenido del agente.")
    result.update(source=source,demo=DEMO,ai=bool(os.getenv("OPENAI_API_KEY")),
                  windows=DEMO and os.name=="nt",stamp=int(time.time()))
    cache[source]=(time.monotonic(),result)
    return result


def action(req, operator=None):
    global next_ai, next_probe
    source=req.get("source","Laboratorio" if DEMO else "Linux")
    if source not in (("Windows","Laboratorio") if DEMO else ("Linux",)):
        raise ValueError
    if req["op"]=="energy":
        if source=="Laboratorio":
            return {"demo": True}
        from energy import device
        return device.snapshot()
    if req["op"]=="route":
        if source=="Laboratorio":
            return dict(route="DERP (demo)",ms=24)
        if source!="Linux":
            raise ValueError
        with probe_lock:
            if time.monotonic()<next_probe:
                return {"error":"Espera 15 s entre pruebas."}
            next_probe=time.monotonic()+15
        try:
            return probe_route()
        except (KeyError,ValueError,OSError,ToolError):
            return {"error":"Sin ruta verificable. Revisa NG_TS_PEER y el servicio Tailscale."}
    with lock:
        op=req["op"]
        if op=="state":
            return snapshot(source)
        if op=="detail":
            return dict(rows=journal.detail(source,int(req["id"])))
        if op=="preview":
            result=preview(snapshot(source),req["rule"])
            log(source,"Simulación · "+str(result["total"])+" coincidencias")
            return result
        if op!="summary":
            if source=="Windows":
                raise ValueError
            warning = "Registro incompleto. Comprueba el estado antes de repetir la operación."
            audit_failed = False
            actor = {"user":operator} if operator else getattr(access,"record",None) or {}
            event = op+" · "+(actor["user"] if isinstance(actor,dict) and "user" in actor else "admin")+" · "+secrets.token_hex(4)
            if op=="apply":
                rule=req["rule"]
                values = [rule[k] for k in ("target","direction","proto","ip","port")]
                if any(type(v) is not str or len(v)>256 or not v.isprintable() for v in values):
                    raise ValueError
                event+=" · "+" ".join(v or "*" for v in values)
                if req.get("guard") is True:
                    event+=" · prueba 60 s"
            try:
                log(source,event+" · solicitado")
            except sqlite3.Error:
                if op != "clear":
                    return {"error":"Registro no disponible. No se envió la operación."}
                audit_failed = True  # Never prevent removal solely for a journal outage.
            cache.pop(source,None)
            if op=="apply":
                impact=preview(snapshot(source),req["rule"])
                if impact["protected"] or impact["management"]:
                    log(source,event+" · protegido")
                    raise ValueError
            cache.pop(source,None)
            try:
                result=agent(req)
            except (OSError, json.JSONDecodeError):
                try:
                    log(source,event+" · desconocido")
                except sqlite3.Error:
                    audit_failed=True
                return {"error":"Resultado desconocido. Consulta el estado antes de repetir."}
            try:
                log(source,event+" · "+("rechazado" if "error" in result else "aceptado"))
            except sqlite3.Error:
                audit_failed = True
            if audit_failed:
                result["auditWarning"]=warning
            result.update(demo=DEMO,ai=bool(os.getenv("OPENAI_API_KEY")))
            return result
        if time.monotonic()<next_ai or not os.getenv("OPENAI_API_KEY"):
            raise ValueError
        rows=snapshot(source)["rows"]
        log(source,"Solicitud de análisis · cuatro recuentos")
        counts={k:sum(r["direction"]==k for r in rows) for k in ("input","output","unknown","listen")}
        next_ai=time.monotonic()+60
    body=dict(model=os.getenv("OPENAI_MODEL","gpt-4.1-mini"),store=False,max_output_tokens=350,
              input="Resume en español esta muestra de sockets por sentido estimado. No infieras ataques. Sugiere dos revisiones defensivas. "+json.dumps(counts))
    with closing(http.client.HTTPSConnection("api.openai.com",timeout=18)) as client:
        client.request("POST","/v1/responses",json.dumps(body).encode(),
                       {"Content-Type":"application/json","Authorization":"Bearer "+os.environ["OPENAI_API_KEY"]})
        response=client.getresponse()
        if response.status != 200:
            raise ValueError
        raw=response.read(262145)
        if len(raw)>262144:
            raise ValueError
        return {"summary":" ".join(c["text"] for item in json.loads(raw)["output"]
                                    for c in item.get("content",[]) if c["type"]=="output_text")}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_request(self,code="-",size="-"):
        # Never record the URL, request body or credentials.
        self.log_message("HTTP %s",code)


    def reply(self,code,body,kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type",kind+"; charset=utf-8")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Cross-Origin-Opener-Policy","same-origin")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        files={"/modules.js":("modules.js","text/javascript"),"/":("index.html","text/html"),"/app.js":("app.js","text/javascript"),"/style.css":("style.css","text/css")}
        if self.path=="/status" and self.headers.get("Host")==HOST:
            return self.reply(200,json.dumps(dict(setup=access.record is None,demo=DEMO)).encode())
        if self.path not in files or self.headers.get("Host")!=HOST:
            return self.reply(404,b"{}")
        name,kind=files[self.path]
        self.reply(200,(ROOT/name).read_bytes(),kind)

    def do_POST(self):
        if (self.headers.get("Transfer-Encoding") is not None or
            any(len(self.headers.get_all(k,[])) != 1 for k in ("Host","Origin","Content-Length","Content-Type")) or
            len(self.headers.get_all("Authorization",[])) > 1):
            return self.reply(400,b"{}")
        try:
            self.connection.settimeout(8)
            size=int(self.headers["Content-Length"])
            if not 0<size<=4096:
                raise ValueError
            raw=self.rfile.read(size)
            if len(raw)!=size:
                raise ValueError
            # Consume only bounded frames to avoid a TCP reset on Windows.
            # Reject the origin before parsing JSON or authorizing any action.
            if (self.path!="/api" or self.headers.get("Host")!=HOST or
                self.headers.get("Origin")!="http://"+HOST or
                self.headers.get_content_type()!="application/json"):
                return self.reply(403,b"{}")
            req=json.loads(raw)
            if not isinstance(req,dict) or not isinstance(req.get("op"),str):
                raise ValueError
            op=req["op"]
            if op in ("setup","login"):
                code,result=access.login(req)
                log("Acceso",op+" · "+{200:"correcto",401:"fallido",403:"denegado",429:"límite alcanzado"}.get(code,"error"))
                return self.reply(code,json.dumps(result).encode())
            if not access.authorized(self.headers.get("Authorization",""),op):
                log("Acceso","Sesión ausente, inválida o caducada")
                return self.reply(401,b'{"error":"Sesion finalizada. Vuelve a entrar."}')
            if op=="logout":
                log("Acceso","Sesión cerrada")
            if op in ("logout","activity"):
                return self.reply(200,b"{}")
            if op not in ("apply","confirm","route","energy","clear","state","summary","preview","detail"):
                raise ValueError
            result=action(req)
        except Exception:
            return self.reply(400,b'{"error":"Solicitud no valida. Revisa los datos o el servicio."}')
        self.reply(200,json.dumps(result).encode())


if __name__=="__main__":
    if os.getenv("NG_MODE","demo") not in ("demo","live"):
        raise SystemExit("NG_MODE inválido")
    access=Access(ROOT.parent/".runtime"/"demo-admin.json" if DEMO else Path(os.environ["CREDENTIALS_DIRECTORY"])/"admin.json", DEMO)
    journal=Journal((ROOT.parent/".runtime" if DEMO else Path("/var/lib/netguard"))/"history.sqlite3")
    server=ThreadingHTTPServer(("127.0.0.1",8940),Handler)
    print("http://"+HOST,flush=True)
    server.serve_forever()
